"""Validation runner that orchestrates Validator calls and dispositions."""

from __future__ import annotations

import hashlib
import heapq
import json
from contextlib import nullcontext
from contextvars import copy_context
from ...common.io_timing import WindowTiming
from ...common.scan_profile import bind_profile, current_profile, measure, timed
import logging
import sqlite3
import time
from collections import OrderedDict
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from copy import deepcopy
from dataclasses import dataclass, field, replace
from pathlib import Path
from threading import Event, Lock
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, cast

from ...agents.validator_agent.agent import ValidatorAgent
from ...common.cancellation import (
    CancellationError,
    CancellationToken,
    bind_cancellation_token,
    current_cancellation_token,
)
from ...common.defect_cwe_map import merge_cwes
from ...reporting.issue_aggregation import same_repair_site
from ...common.issue_identity import canonical_issue_key, deduplicate_issues, issue_build_context_id
from .execution_context import (
    EMPTY_EXECUTION_CONTEXT,
    ExecutionContext,
    rebound_execution_context,
)
from ...config.config import balanced_investigation_budget
from ...config.function_entry import FunctionEntry
from ...framework.llm_client import LLMClient
from ...framework.base import AgentResponse
from ...orchestration.scheduler import VALIDATOR_ROLE, ScanScheduler
from ...orchestration.candidate_envelope import (
    CANDIDATE_SCHEMA_VERSION,
    DECISION_CONTEXT_VERSION,
)
from ...rules.validation_obligations import attach_obligation_binding
from .evidence import (
    VALIDATOR_EVIDENCE_SLICE_V3,
    VALIDATOR_MISSING_FACT_KINDS,
    build_validator_evidence_slice_v3,
    build_validation_evidence_pack,
    compact_validation_evidence_pack,
    compact_validation_finding,
    is_entry_root_dead_code_rejection,
    normalize_missing_fact_kinds,
    trim_code,
    validation_verdict,
)
from ...common.validator_protocol import (
    VALIDATOR_PROTOCOL_VERSION as VALIDATOR_PROTOCOL_V3,
    VALIDATOR_RESULT_VERSION,
    VALIDATION_POLICY_VERSION,
    ValidatorResultV3,
    current_input_fact_records,
)


def _as_dict(value: Any) -> Dict[str, Any]:
    """Narrow dynamic validation payloads while preserving their identity."""
    return cast(Dict[str, Any], value) if isinstance(value, dict) else {}


from .pipeline import ValidationOutcome, ValidationPipeline
from .indexed_evidence import (
    FORMAT_RULES, TARGETED_KINDS, UNLINK_RULES, format_call_site, indexed_facts, indexed_ref, requires_object_scope,
)
from .evidence_completion import EvidenceCompletionQueue
from .explanation import apply_decision_explanations
from .dynamic_reproduction import (
    DynamicReproductionError,
    SANITIZER_FAMILY_TOKENS,
    attempt_dynamic_reproduction,
    families_match,
    make_dynamic_reproduction_policy,
    release_issue_dynamic_reproduction_authority,
)
from .proofs import deterministic_decision_proof
from .initial_reuse import (
    INITIAL_REUSE_PROTOCOL,
    INITIAL_REUSE_RECORD,
    initial_request_view,
    initial_reuse_metrics,
    merge_initial_reuse_metrics,
    parse_initial_response,
    rebind_initial_response,
    reusable_initial_response,
)
from . import investigation_reuse
from .condition_tasks import refuted_positive_conditions, supports_verified_fact

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class _PreparedValidation:
    index: int
    raw_issue: Dict[str, Any]
    issue_func: str
    issue_code: str
    evidence_pack: Dict[str, Any]
    allow_v3: bool = False
    v3_max_iterations: int = 0
    v3_soft_tokens: int = 0


@dataclass
class _ValidationWorkerResult:
    index: int
    raw_issue: Dict[str, Any]
    issue_func: str
    success: bool
    val_data: Dict[str, Any] = field(default_factory=dict)
    error: Any = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    evidence_pack: Dict[str, Any] = field(default_factory=dict)


_SCOPE_LIST_KEYS = frozenset(
    {
        "issues",
        "observations",
        "suppressed",
        "notes",
        "evidence_completion_requests",
        "review_memory_matches",
        "review_related_candidates",
        "deep_investigation_leads",
    }
)
_SCOPE_SHARED_KEYS = frozenset(
    {
        "candidate_ledger",
        "_validation_checkpoint_stats",
        "agent_context",
        "entry_func",
        "entry_identity",
        "run_id",
        "review_memory_scan_id",
        "budget_exhaustion_policy",
        "_validating_review_appendix",
    }
)


def _make_scope_state(state: Dict[str, Any]) -> Dict[str, Any]:
    """Create a lightweight per-scope staging state for deterministic streaming merge."""
    scoped: Dict[str, Any] = {key: [] for key in _SCOPE_LIST_KEYS}
    for key in _SCOPE_SHARED_KEYS:
        if key in state:
            scoped[key] = state[key]
    if "_validation_checkpoint_stats" in state:
        scoped["_validation_checkpoint_bucket_starts"] = {
            "issues": 0,
            "observations": 0,
            "suppressed": 0,
        }
    return scoped


def _merge_nested_numeric_dict(dest: Dict[str, Any], delta: Mapping[str, Any]) -> None:
    for key, value in delta.items():
        if isinstance(value, bool):
            dest[key] = value
        elif isinstance(value, (int, float)):
            existing = dest.get(key, 0)
            dest[key] = (existing if isinstance(existing, (int, float)) and not isinstance(existing, bool) else 0) + value
        elif isinstance(value, Mapping):
            child = dest.get(key)
            if not isinstance(child, dict):
                child = {}
                dest[key] = child
            _merge_nested_numeric_dict(child, value)
        else:
            dest[key] = value


def _merge_scope_state(target: Dict[str, Any], scoped: Dict[str, Any]) -> None:
    """Merge one completed scope's staged state into ``target`` in deterministic scope order."""
    skip = _SCOPE_SHARED_KEYS | {
        "_validation_checkpoint_bucket_starts",
        "pending_new_issues",
        "validation_queue_drained",
    }
    for key, value in scoped.items():
        if key in skip:
            continue
        if key in _SCOPE_LIST_KEYS or isinstance(value, list):
            if value:
                target.setdefault(key, []).extend(value)
        elif key == "validator_query_reuse" and isinstance(value, Mapping):
            target[key] = investigation_reuse.merge_metrics([target.get(key, {}), dict(value)])
        elif key == "validator_initial_reuse" and isinstance(value, Mapping):
            merge_initial_reuse_metrics(target.setdefault(key, {}), dict(value))
        elif key == "wiki_telemetry":
            target[key] = value
        elif isinstance(value, Mapping):
            dest = target.get(key)
            if not isinstance(dest, dict):
                dest = {}
                target[key] = dest
            _merge_nested_numeric_dict(dest, value)
        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            existing = target.get(key, 0)
            base = existing if isinstance(existing, (int, float)) and not isinstance(existing, bool) else 0
            target[key] = base + value
        else:
            target[key] = value


@dataclass
class _ActiveStreamingScope:
    index: int
    runner: "ValidationRunner"
    issues: List[Dict[str, Any]]
    require_current: Callable[[], None]
    primary: List[_PreparedValidation]
    partners: Dict[int, List[_PreparedValidation]]
    scope_state: Dict[str, Any]
    wave1_results: Dict[int, _ValidationWorkerResult] = field(default_factory=dict)
    wave2_items: List[_PreparedValidation] = field(default_factory=list)
    wave2_results: Dict[int, _ValidationWorkerResult] = field(default_factory=dict)
    phase: str = "wave1"
    closed: bool = False


# Explicit local rule equivalences. Proximity or an engine priority cannot create a pair.
_FAST_MIRRORS = {
    "clang_cfg_return_with_lock_held": "return_while_lock_held",
    "clang_cfg_callback_while_lock_held": "callback_while_lock_held",
    "clang_cfg_stack_address_passed_to_thread": "stack_address_to_thread",
    "clang_cfg_negative_length_cast_to_size_t": "negative_length_cast_to_size_t",
    "clang_cfg_partial_aggregate_sent_with_sizeof": "partial_struct_sent",
    "clang_cfg_unchecked_strchr_result": "unchecked_strchr_result",
    "clang_cfg_global_state_not_restored_on_error": "global_state_not_restored_on_error",
    "clang_cfg_recv_retry_loop_without_timeout_or_budget": "recv_retry_without_backoff",
    "clang_cfg_unaligned_integer_pointer_cast": "unaligned_integer_pointer_cast",
    "clang_cfg_same_object_released_twice": "clang_ast_same_argument_released_twice",
    "clang_cfg_nonliteral_format_string": "clang_ast_format_string_control",
    "clang_cfg_registry_unlink_free_after_unlock": "container_unlink_free_after_unlock",
    "clang_cfg_protocol_units_length_reaches_copy_without_packet_bound": "derived_protocol_length_reaches_copy_without_input_bound",
    "clang_cfg_header_length_reaches_copy_without_wire_bound": "header_length_subtraction_reaches_copy",
}
_FAST_MIRROR_PRIMARY = {alias: rule for rule, alias in _FAST_MIRRORS.items()}

_FAST_MIRROR_PRIMARY["nonliteral_format_string"] = "clang_cfg_nonliteral_format_string"


def _same_validation_site(first: _PreparedValidation, second: _PreparedValidation) -> bool:
    left, right = first.raw_issue, second.raw_issue
    rules = {left.get("rule_id") or left.get("rule"), right.get("rule_id") or right.get("rule")}
    if rules <= FORMAT_RULES and ("format_call_site" in left or "format_call_site" in right):
        return bool(left.get("format_call_site") and left["format_call_site"] == right.get("format_call_site"))
    if {left.get("rule_id") or left.get("rule"), right.get("rule_id") or right.get("rule")} == {
        "container_unlink_free_after_unlock", "clang_cfg_registry_unlink_free_after_unlock"
    }:
        def endpoints(issue: Dict[str, Any]) -> tuple[Any, ...]:
            pack = _as_dict(issue.get("evidence_pack"))
            path = _as_dict(pack.get("path"))
            source, sink = path.get("source_line"), path.get("sink_line")
            for event in _as_dict(pack.get("ast_cfg")).get("events", ()):
                if event.get("kind") == "registry_unlink":
                    source = event.get("line")
                if event.get("kind") == "post_unlock_release":
                    sink = event.get("line")
            file = str(issue.get("location") or "").rpartition(":")[0]
            subject = "".join(str(issue.get("source") or "").split())
            return (file, subject, source, sink) if file and subject and source and sink else ()
        key = endpoints(left)
        return bool(key and key == endpoints(right))
    return same_repair_site(left, right, mirror=True)


def _fast_mirror_partners(prepared: List[_PreparedValidation]) -> Dict[int, List[_PreparedValidation]]:
    buckets: Dict[tuple[str, str, str], List[_PreparedValidation]] = {}
    for item in prepared:
        issue = item.raw_issue
        rule = str(issue.get("rule") or issue.get("rule_id") or "")
        primary_rule = _FAST_MIRROR_PRIMARY.get(rule, rule)
        build = issue_build_context_id(issue)
        if (
            primary_rule not in _FAST_MIRRORS
            or not build
            or issue.get("decision_proof")
            or issue.get("analysis_scope") == "conditional_source_branch"
            or issue.get("rollout_visibility") == "shadow"
        ):
            continue
        expected = (
            {"clang_ast_cfg"}
            if rule == primary_rule
            else (
                {"clang_native_fact", "clang_ast_matcher"}
                if rule.startswith("clang_ast_")
                else {"graph_rule"} if rule == "container_unlink_free_after_unlock" else {"regex", "regex_local_rule"}
            )
        )
        sources = {
            s
            for s in (
                issue.get("candidate_source"),
                _as_dict(issue.get("evidence_pack")).get("candidate_source"),
            )
            if s
        }
        if sources and sources <= expected:
            key = (primary_rule, build, item.issue_func)
            buckets.setdefault(key, []).append(item)
    partners: Dict[int, List[_PreparedValidation]] = {}
    for (rule, _, _func), items in buckets.items():
        def rank(entry: _PreparedValidation) -> tuple[bool, bool, int]:
            rid = entry.raw_issue.get("rule") or entry.raw_issue.get("rule_id")
            return rid != rule, rid != _FAST_MIRRORS[rule], entry.index

        pending = sorted(items, key=rank)
        while pending:
            primary = pending.pop(0)
            matches = [entry for entry in pending if _same_validation_site(primary, entry)]
            group = [primary, *matches]
            ids = [entry.raw_issue.get("rule") or entry.raw_issue.get("rule_id") for entry in group]
            if len(group) < 2 or len(set(ids)) != len(ids):
                continue
            if any(
                other is not member and other is not primary and (
                    (other in matches) != _same_validation_site(member, other)
                )
                for member in matches for other in items
            ):
                continue
            partners[primary.index] = matches
            pending = [entry for entry in pending if entry not in matches]
    return partners


def _attach_mirror_evidence(primary: _PreparedValidation, alias: _PreparedValidation) -> None:
    issue, other = primary.raw_issue, alias.raw_issue
    source = {
        k: other[k]
        for k in (
            "candidate_uid",
            "occurrence_uid",
            "candidate_id",
            "validation_cluster_uid",
            "evidence_hash",
            "candidate_source",
            "rule",
            "rule_id",
            "location",
            "call_path",
            "source",
            "sink",
        )
        if k in other
    }
    issue["validation_mirror_source"] = source
    pack = issue.setdefault("evidence_pack", {})
    for field in (
        "positive_evidence",
        "negative_evidence",
        "evidence_refs",
        "duplicate_sources",
        "merged_rules",
    ):
        union: List[Any] = []
        for record in (
            issue,
            pack,
            primary.evidence_pack,
            other,
            other.get("evidence_pack") or {},
            alias.evidence_pack,
        ):
            for value in record.get(field) or []:
                if value not in union:
                    union.append(value)
        extra: List[Any] = (
            [source]
            if field == "duplicate_sources"
            else ([issue.get("rule"), other.get("rule")] if field == "merged_rules" else [])
        )
        union.extend(value for value in extra if value and value not in union)
        issue[field] = pack[field] = primary.evidence_pack[field] = union
    cwes = merge_cwes(
        issue.get("cwe"),
        issue.get("cwes"),
        pack.get("cwes"),
        other.get("cwe"),
        other.get("cwes"),
        alias.evidence_pack.get("cwes"),
        _as_dict(other.get("evidence_pack")).get("cwes"),
    )
    issue["cwes"] = pack["cwes"] = primary.evidence_pack["cwes"] = cwes


class ValidationResultCache:
    """Bounded scan-level cache with in-flight coalescing.

    A cache instance belongs to one immutable scan.  Concurrent entry analyzers
    that produce the same semantic validation-group key share one Validator
    call. Occurrence-only entry wrappers are excluded; decision constraints,
    code, model, prompt, tool policy, and revision remain isolated.
    """

    def __init__(self, max_entries: int = 4096) -> None:
        self.max_entries = max(0, int(max_entries or 0))
        self.enabled = self.max_entries > 0
        self._values: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
        self._inflight: Dict[str, Event] = {}
        self._lock = Lock()

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        if not self.enabled or not key:
            return None
        with self._lock:
            value = self._values.get(key)
            if value is not None:
                self._values.move_to_end(key)
            return deepcopy(value) if isinstance(value, dict) else None

    def reserve(self, key: str) -> bool:
        """Return True to the single owner responsible for computing ``key``."""
        if not self.enabled or not key:
            return True
        with self._lock:
            if key in self._values or key in self._inflight:
                return False
            self._inflight[key] = Event()
            return True

    def wait(self, key: str, timeout: Optional[float] = None) -> Optional[Dict[str, Any]]:
        if not self.enabled or not key:
            return None
        with self._lock:
            event = self._inflight.get(key)
        if event is not None:
            deadline = time.monotonic() + max(0.0, float(timeout)) if timeout is not None else None
            while not event.is_set():
                token = current_cancellation_token()
                if token is not None:
                    token.raise_if_cancelled()
                wait_seconds = 0.05
                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    wait_seconds = min(wait_seconds, remaining)
                event.wait(timeout=wait_seconds)
        return self.get(key)

    def put(self, key: str, value: Dict[str, Any]) -> None:
        if not self.enabled or not key or not isinstance(value, dict):
            return
        with self._lock:
            self._values[key] = deepcopy(value)
            self._values.move_to_end(key)
            while len(self._values) > self.max_entries:
                self._values.popitem(last=False)
            event = self._inflight.pop(key, None)
        if event is not None:
            event.set()

    def abandon(self, key: str) -> None:
        if not self.enabled or not key:
            return
        with self._lock:
            event = self._inflight.pop(key, None)
        if event is not None:
            event.set()

    def discard(self, key: str) -> None:
        """Remove a non-reusable value and release any coalesced waiters."""

        if not self.enabled or not key:
            return
        with self._lock:
            self._values.pop(key, None)
            event = self._inflight.pop(key, None)
        if event is not None:
            event.set()

    def clear(self) -> None:
        """Release all cached values and wake any waiters."""
        with self._lock:
            self._values.clear()
            events = list(self._inflight.values())
            self._inflight.clear()
        for event in events:
            event.set()


class ValidationRunner:
    """Owns validation-stage orchestration around ``ValidationPipeline``."""

    # v5 invalidates v4 entries after source-centric validation groups stopped
    # carrying occurrence-only reachability projections.
    # v17 keeps the audit-preserving envelope, removes occurrence-runner
    # identity, and fingerprints only the declarative ToolPolicy. Runtime
    # locks, audit events, and callable memory addresses must not make a hot
    # validation cache look stale. The exact candidate BuildContext remains in
    # the cache key.
    # v19 invalidates records whose physical Linux source path may have been
    # case-folded while assembling the Validator evidence context.
    _VALIDATION_CACHE_PROTOCOL = "zscope.validator-cache.v22"
    _VALIDATION_CACHE_RECORD_SCHEMA = "zscope.validator-cache-record.v1"
    _DEFAULT_VALIDATION_CACHE_SIZE = 4096
    _TRANSIENT_VALIDATOR_STOP_REASONS = frozenset(
        {
            "fact_timeout",
            "investigation_error",
            "malformed_output",
            "output_truncated",
        }
    )

    def __init__(
        self,
        *,
        config: Any,
        llm_clients: Dict[str, LLMClient],
        validation_pipeline: ValidationPipeline,
        code_index: Any,
        snapshot_store: Any,
        get_tools: Callable[[Optional[str]], List[Any]],
        tool_policy_for_agent: Callable[[Optional[str]], Any],
        attach_agent_contract: Callable[[Dict[str, Any], str], None],
        remember_validation_result: Callable[[Dict[str, Any], str], None],
        issue_key_fn: Callable[[Dict[str, Any]], str] = canonical_issue_key,
        deduplicate_issues_fn: Callable[
            [List[Dict[str, Any]]], List[Dict[str, Any]]
        ] = deduplicate_issues,
        validator_agent_factory: Callable[..., Any] = ValidatorAgent,
        result_cache: Optional[ValidationResultCache] = None,
        scheduler: Optional[ScanScheduler] = None,
        project_knowledge_service: Optional[Any] = None,
        get_contract_registry: Optional[Callable[[], Any]] = None,
        reproduction_service: Any = None,
        instance_scope: Optional[Any] = None,
        input_current_guard: Optional[Callable[[], None]] = None,
        instance_semantics_digest: str = "",
        initial_reuse_enabled: bool = True,
    ):
        self.config = config
        self.llm_clients = llm_clients
        self.validation_pipeline = validation_pipeline
        self.code_index = code_index
        self.snapshot_store = snapshot_store
        self.get_tools = get_tools
        self.tool_policy_for_agent = tool_policy_for_agent
        self.attach_agent_contract = attach_agent_contract
        self.remember_validation_result = remember_validation_result
        self._input_current_guard = input_current_guard
        self._instance_semantics_digest = instance_semantics_digest
        self._initial_reuse_enabled = bool(initial_reuse_enabled)
        self.issue_key_fn = issue_key_fn
        self.deduplicate_issues = deduplicate_issues_fn
        self.validator_agent_factory = validator_agent_factory
        self.scheduler = scheduler
        # Optional read-only Wiki/source resolver.  It is intentionally
        # injected rather than constructed inside Validator threads so one
        # scan pins a single manifest/revision and cache identity.
        self.project_knowledge_service = project_knowledge_service
        self.get_contract_registry = get_contract_registry
        self.reproduction_service = reproduction_service
        self._review_checker_instance: Any = None
        self._review_init_lock = Lock()
        self._review_memory_stores: Dict[tuple[str, str], Any] = {}
        self._review_memory_advisory_cache: Dict[
            tuple[str, str, Any, Any], tuple[List[Dict[str, Any]], Dict[str, set[str]]]
        ] = {}
        # The exact build instance this runner validates for: an explicit
        # scope, or the ScopedCodeIndex facade's pinned instance.  None means
        # the runner is not instance-scoped and binds an empty scope so it
        # never inherits another variant's leftover binding.
        self._instance_scope = (
            instance_scope if instance_scope is not None else getattr(code_index, "scope", None)
        )
        # Validator verdicts are contextual.  Keeping this cache on the runner
        # scopes it to one immutable scan instead of leaking decisions between
        # projects, revisions, entries, or long-lived service requests.
        self._validator_result_cache_size = self._validation_cache_size()
        self._owns_result_cache = result_cache is None
        self._validator_result_cache = result_cache or ValidationResultCache(
            self._validator_result_cache_size
        )
        self._validation_environment_fingerprint = self._build_validation_environment_fingerprint()
        self._decision_explanations_used = 0
        self._closed = False
        self._evidence_completion_queue = EvidenceCompletionQueue(
            code_index=code_index,
            enabled=True,
            max_workers=config.concurrency.evidence_completion_workers,
            enable_v11_providers=True,
            enable_v12_providers=True,
        )

    def close(self) -> None:
        if getattr(self, "_closed", False):
            return
        self._closed = True
        queue = getattr(self, "_evidence_completion_queue", None)
        if queue is not None:
            queue.close(wait=False)
            self._evidence_completion_queue = cast(Any, None)
        if getattr(self, "_owns_result_cache", False):
            cache = getattr(self, "_validator_result_cache", None)
            clear_cache = getattr(cache, "clear", None)
            if callable(clear_cache):
                clear_cache()
        index = getattr(self, "code_index", None)
        if index is not None and callable(getattr(index, "base_index", None)):
            clear_index = getattr(index, "clear_caches", None)
            if callable(clear_index):
                clear_index()
        self._review_checker_instance = None
        stores = getattr(self, "_review_memory_stores", None)
        if isinstance(stores, dict):
            stores.clear()
        advisory_cache = getattr(self, "_review_memory_advisory_cache", None)
        if isinstance(advisory_cache, dict):
            advisory_cache.clear()
        # Break Analyzer <-> ValidationRunner callback reference cycles so
        # short-lived scoped helpers reclaim immediately without waiting for Gen-2 GC.
        self.get_tools = cast(Any, None)
        self.tool_policy_for_agent = cast(Any, None)
        self.attach_agent_contract = cast(Any, None)
        self.remember_validation_result = cast(Any, None)
        self.issue_key_fn = cast(Any, None)
        self.deduplicate_issues = cast(Any, None)
        self.get_contract_registry = None
        self._input_current_guard = None
        self.__dict__.pop("input_current_guard", None)
        self.validation_pipeline = cast(Any, None)
        self.code_index = None

    @property
    def _scoped_build_id(self) -> str:
        scope = self._instance_scope
        return str(getattr(scope, "build_context_id", "") or "") if scope is not None else ""

    @property
    def _scoped_usr(self) -> str:
        scope = self._instance_scope
        return str(getattr(scope, "usr", "") or "") if scope is not None else ""

    @property
    def _execution_context(self) -> ExecutionContext:
        """This runner's precise build/entry scope as a portable context.

        Scoped runners pin their instance's build id and the analyzed
        function's own ``(name, usr)`` entry symbol; unscoped runners carry
        the empty context so their workers never inherit an ambient variant
        binding from the submitting thread.
        """
        scope = self._instance_scope
        if scope is None:
            return EMPTY_EXECUTION_CONTEXT
        names = getattr(scope, "function_names", ()) or ()
        entry_name = str(names[0]) if names else ""
        return ExecutionContext(
            build_context_id=str(getattr(scope, "build_context_id", "") or ""),
            entry_symbol=(entry_name, str(getattr(scope, "usr", "") or "")),
        )

    def _bind_validation_scope(self):
        """Bind this runner's exact execution context for the current thread.

        The portable :class:`ExecutionContext` is also what inner workers
        (the evidence-completion fact-provider pool) capture at submit time
        and rebind on their own threads, so the whole validation chain runs
        under one precise, finally-restored scope.
        """
        return rebound_execution_context(self._execution_context)

    def _scoped_validate_with_deadline(
        self,
        item: _PreparedValidation,
        *,
        parent_token: Optional[CancellationToken],
        validator_agent: Optional[Any] = None,
    ) -> _ValidationWorkerResult:
        """Worker entry: explicitly bind this runner's scope, then validate.

        Pool and scheduler threads are reused across tasks and scans; each
        task states its own precise build context and restores the thread's
        previous value on the way out (including on cancellation/error paths,
        via the context manager's finally).
        """
        with self._bind_validation_scope(), bind_profile(getattr(getattr(self.config, "scan_token_usage_ledger", None), "profile", None)):
            return self._validate_with_deadline(
                item, parent_token=parent_token, validator_agent=validator_agent
            )

    def run(self, state: Dict[str, Any]) -> None:
        self._require_current_inputs()
        with self._bind_validation_scope():
            self._run_validation(state)
        self._require_current_inputs()

    def _require_current_inputs(self) -> None:
        guard = getattr(self, "_input_current_guard", None)
        if guard is not None:
            guard()

    def _run_validation(self, state: Dict[str, Any]) -> None:
        new_issues = state.get("pending_new_issues", [])
        if not new_issues:
            state["validation_queue_drained"] = True
            return

        new_issues, prepared = self._prepare_validation_group(
            state, new_issues, fast=self._fast_group()
        )
        if prepared is None:
            state["pending_new_issues"] = []
            state["validation_queue_drained"] = True
            return
        primary, partners = self._plan_validation_group(prepared)
        self._validate_prepared_batch(state, primary)
        retries = self._resolve_mirrors(state, primary, partners)
        if retries:
            self._validate_prepared_batch(state, retries)
        self._finish_validation_group(state, new_issues)
        state["pending_new_issues"] = []
        state["validation_queue_drained"] = True

    def _fast_group(self) -> bool:
        return self._is_fast_precision_lane() and getattr(
            getattr(self.config, "project", None), "language", ""
        ) != "java"

    def _plan_validation_group(
        self, prepared: List[_PreparedValidation]
    ) -> tuple[List[_PreparedValidation], Dict[int, List[_PreparedValidation]]]:
        prepared = self._assign_v3_investigation_budget(prepared)
        share = self._fast_group() or (
            self._scan_depth() in {"balanced", "deep"}
            and getattr(getattr(self.config, "project", None), "language", "") == "c_cpp"
        )
        partners = _fast_mirror_partners(prepared) if share else {}
        deferred = {alias.index for group in partners.values() for alias in group}
        for item in prepared:
            for alias in partners.get(item.index, []):
                _attach_mirror_evidence(item, alias)
        return [item for item in prepared if item.index not in deferred], partners

    def _resolve_mirrors(
        self,
        state: Dict[str, Any],
        prepared: List[_PreparedValidation],
        partners: Dict[int, List[_PreparedValidation]],
    ) -> List[_PreparedValidation]:
        retries: List[_PreparedValidation] = []
        for primary in prepared:
            for alias in partners.get(primary.index, []):
                if primary.raw_issue.get("candidate_disposition") == "confirmed":
                    alias.raw_issue.update(
                        candidate_disposition="deduplicated_alias",
                        status="deduplicated_alias",
                        validation_status="deduplicated_alias",
                        validation_mirror_primary_uid=primary.raw_issue.get("candidate_uid"),
                    )
                    self._update_candidate_ledger(state, alias.raw_issue)
                    release_issue_dynamic_reproduction_authority(alias.raw_issue)
                    state["validation_mirror_shared_count"] = (
                        state.get("validation_mirror_shared_count", 0) + 1
                    )
                else:
                    # A rejection, uncertainty or failed request for one representation must
                    # not take away the mirror's independent chance to confirm.
                    retries.append(alias)
        return retries

    def _prepare_validation_group(
        self, state: Dict[str, Any], new_issues: List[Dict[str, Any]], *, fast: bool
    ) -> tuple[List[Dict[str, Any]], Optional[List[_PreparedValidation]]]:
        deduped_issues = new_issues if fast else self._coalesce_validation_groups(new_issues)
        state["validation_group_count"] = int(state.get("validation_group_count", 0) or 0) + len(
            deduped_issues
        )
        if len(deduped_issues) != len(new_issues):
            merged_count = len(new_issues) - len(deduped_issues)
            state["validation_group_merged_count"] = (
                int(state.get("validation_group_merged_count", 0) or 0) + merged_count
            )
            logger.info("Merged %d duplicate candidate issue(s) before validation.", merged_count)
            state["notes"].append(
                f"Merged {merged_count} duplicate candidate issue(s) before validation."
            )
        new_issues = deduped_issues

        if not self._validator_enabled():
            self._mark_unvalidated(state, new_issues)
            return new_issues, None
        return new_issues, self._prepare_batch(state, new_issues)

    def _finish_validation_group(
        self, state: Dict[str, Any], new_issues: List[Dict[str, Any]]
    ) -> None:
        before = dict(state.get("decision_explanations") or {})
        self._supplement_decision_explanations(state)
        checkpoint_stats = state.get("_validation_checkpoint_stats")
        if checkpoint_stats is not None and new_issues and state.get("decision_explanations"):
            checkpoint_stats.setdefault(id(new_issues[0]), {})["_decision_explanations"] = {
                key: value - before.get(key, 0)
                for key, value in state["decision_explanations"].items()
            }
        if self._review_facts_enabled() and not state.get("_validating_review_appendix"):
            self._validate_related_candidates(state, new_issues)
        if self._review_enabled():
            for issue in new_issues:
                self._review_checkpoint(issue, "final_disposition")

    @staticmethod
    def run_scheduled_scopes(
        state: Dict[str, Any],
        scopes: Iterable[tuple[ValidationRunner, List[Dict[str, Any]], Callable[[], None]] | None],
        scheduler: ScanScheduler,
        *,
        require_window_current: Callable[[], None] | None = None,
        on_window_committed: Callable[[], None] | None = None,
        window_size: int = 32,
        timing: WindowTiming | None = None,
        streaming: bool = False,
        max_active_scopes: Callable[[], int] | int | None = None,
        max_active_obligations: Callable[[], int] | int | None = None,
        require_admitted_current: Callable[[List[int]], None] | None = None,
        on_scope_settled: Callable[[int, List[Dict[str, Any]], Dict[str, Any]], None] | None = None,
        should_flush_commit: Callable[[], bool] | None = None,
        on_flush_commit: Callable[[bool], None] | None = None,
        on_scope_closed: Callable[[int], None] | None = None,
        on_wave_elapsed: Callable[[str, float], None] | None = None,
    ) -> None:
        """A None from a polling producer lets the coordinator service pending work."""
        token = CancellationToken(parent=current_cancellation_token())
        state["validation_queue_drained"] = False
        if streaming:
            ValidationRunner._run_streaming_scopes(
                state,
                scopes,
                scheduler,
                token,
                max_active_scopes=max_active_scopes,
                max_active_obligations=max_active_obligations,
                require_admitted_current=require_admitted_current,
                on_scope_settled=on_scope_settled,
                should_flush_commit=should_flush_commit,
                on_flush_commit=on_flush_commit,
                on_scope_closed=on_scope_closed,
                on_wave_elapsed=on_wave_elapsed,
            )
            state["pending_new_issues"] = []
            state["validation_queue_drained"] = True
            return

        from itertools import islice

        remaining = (scope for scope in scopes if scope is not None)
        batch_limit = max(1, int(window_size))
        while True:
            token.raise_if_cancelled()
            window = list(islice(remaining, batch_limit))
            if not window:
                break
            ValidationRunner._run_scheduled_scope_window(
                state, window, scheduler, token, require_window_current, on_window_committed, timing
            )
            del window
        state["pending_new_issues"] = []
        state["validation_queue_drained"] = True

    @staticmethod
    def _run_streaming_scopes(
        state: Dict[str, Any],
        scopes: Iterable[tuple[ValidationRunner, List[Dict[str, Any]], Callable[[], None]] | None],
        scheduler: ScanScheduler,
        token: CancellationToken,
        *,
        max_active_scopes: Callable[[], int] | int | None = None,
        max_active_obligations: Callable[[], int] | int | None = None,
        require_admitted_current: Callable[[List[int]], None] | None = None,
        on_scope_settled: Callable[[int, List[Dict[str, Any]], Dict[str, Any]], None] | None = None,
        should_flush_commit: Callable[[], bool] | None = None,
        on_flush_commit: Callable[[bool], None] | None = None,
        on_scope_closed: Callable[[int], None] | None = None,
        on_wave_elapsed: Callable[[str, float], None] | None = None,
    ) -> None:
        """Bounded streaming coordinator: decouples per-scope Wave 1 -> Wave 2 without cross-scope barriers.

        Preserves all five fail-closed invariants:
        1. Rechecks currentness before dispatch, before Wave 2 / scope settlement, and before WAL commit.
        2. Never settles or commits incomplete/cancelled scopes.
        3. Cancellation immediately cancels in-flight futures, stops dispatch, and skips uncommitted publication.
        4. Releases per-scope runners/indexes immediately upon scope settlement while retaining commit
           payloads until ``on_flush_commit`` succeeds.
        5. Merges per-scope staged ``state`` mutations strictly in deterministic planned ``scope_index`` order.
        """
        remaining = iter(scopes)
        exhausted = False
        next_scope_index = 0
        active_scopes: Dict[int, _ActiveStreamingScope] = {}
        pending_futures: Dict[Future[Any], tuple[int, str, int]] = {}
        # Keep unsent work as references into the active wave. Both waves share
        # one priority queue and one budget for submitted, unfinished futures.
        ready: list[tuple[int, tuple[int, ...], int, int]] = []
        ordered_merge: Dict[int, Dict[str, Any]] = {}
        next_merge_idx = 0

        def scope_cap() -> int:
            if callable(max_active_scopes):
                return max(1, int(max_active_scopes()))
            if isinstance(max_active_scopes, int):
                return max(1, max_active_scopes)
            return 32

        def obligation_cap() -> int:
            if callable(max_active_obligations):
                return max(1, int(max_active_obligations()))
            if isinstance(max_active_obligations, int):
                return max(1, max_active_obligations)
            return 192

        def drain_ordered_merge() -> None:
            nonlocal next_merge_idx
            while next_merge_idx in ordered_merge:
                _merge_scope_state(state, ordered_merge.pop(next_merge_idx))
                next_merge_idx += 1

        def close_scope(active: _ActiveStreamingScope) -> None:
            if not active.closed:
                active.closed = True
                try:
                    active.runner.close()
                finally:
                    if on_scope_closed is not None:
                        on_scope_closed(active.index)

        def queue_wave(active: _ActiveStreamingScope) -> None:
            items = active.primary if active.phase == "wave1" else active.wave2_items
            for slot, item in enumerate(items):
                token.raise_if_cancelled()
                priority = ValidationRunner._queue_score(item, getattr(active.runner, "config", None))
                rank = ValidationRunner._validation_length_rank(item)
                heapq.heappush(ready, (-priority, tuple(-v for v in rank), active.index, slot))

        def submit_ready() -> None:
            if not ready:
                return
            # When memory pressure lowers the cap, let existing futures drain.
            free = obligation_cap() - len(pending_futures)
            if free <= 0:
                return
            batch = [heapq.heappop(ready) for _ in range(min(free, len(ready)))]
            token.raise_if_cancelled()
            if require_admitted_current is not None:
                require_admitted_current(list(dict.fromkeys(entry[2] for entry in batch)))
            for neg_priority, _, scope_idx, slot in batch:
                token.raise_if_cancelled()
                active = active_scopes[scope_idx]
                wave = active.phase
                item = (active.primary if wave == "wave1" else active.wave2_items)[slot]
                future = scheduler.submit(
                    VALIDATOR_ROLE,
                    active.runner._scoped_validate_with_deadline,
                    item,
                    parent_token=token,
                    priority=-neg_priority,
                )
                pending_futures[future] = (scope_idx, wave, slot)

        def flush_if_due() -> None:
            if (
                should_flush_commit is not None
                and on_flush_commit is not None
                and should_flush_commit()
            ):
                token.raise_if_cancelled()
                on_flush_commit(False)
                token.raise_if_cancelled()

        def appendix_capacity() -> int:
            # The coordinator is finishing a scope synchronously. Other scopes'
            # futures can finish here, but their results are collected later.
            token.raise_if_cancelled()
            flush_if_due()
            outstanding = [future for future in pending_futures if not future.done()]
            free = obligation_cap() - len(outstanding)
            if free <= 0:
                wait(
                    outstanding,
                    timeout=ValidationRunner._cancellation_poll_seconds(token),
                    return_when=FIRST_COMPLETED,
                )
            return max(0, free)

        def collect_appendix(
            runner: ValidationRunner, prepared: List[_PreparedValidation]
        ) -> List[_ValidationWorkerResult]:
            return ValidationRunner._collect_validation_results(
                [(runner, item) for item in prepared],
                token,
                scheduler=scheduler,
                capacity=appendix_capacity,
            )

        def settle_scope(active: _ActiveStreamingScope, *, already_finished: bool = False) -> None:
            token.raise_if_cancelled()
            if not already_finished:
                active.require_current()
                with active.runner._bind_validation_scope():
                    active.scope_state["_collect_streaming_appendix"] = collect_appendix
                    try:
                        active.runner._finish_validation_group(active.scope_state, active.issues)
                    finally:
                        active.scope_state.pop("_collect_streaming_appendix", None)
                    active.runner._require_current_inputs()
            active.require_current()
            active.phase = "settled"
            active_scopes.pop(active.index, None)
            close_scope(active)
            if on_scope_settled is not None:
                on_scope_settled(active.index, active.issues, active.scope_state)
            ordered_merge[active.index] = active.scope_state
            drain_ordered_merge()
            flush_if_due()

        def admit_burst() -> None:
            nonlocal exhausted, next_scope_index
            cur_scope_cap = scope_cap()
            cur_obligation_cap = obligation_cap()
            while (
                not exhausted
                and len(active_scopes) < cur_scope_cap
                and len(pending_futures) + len(ready) < cur_obligation_cap
            ):
                token.raise_if_cancelled()
                try:
                    scope = next(remaining)
                except StopIteration:
                    exhausted = True
                    break
                if scope is None:
                    break
                runner, issues, require_current = scope
                scope_idx = next_scope_index
                next_scope_index += 1
                scope_state = _make_scope_state(state)
                active: Optional[_ActiveStreamingScope] = None
                try:
                    require_current()
                    runner._require_current_inputs()
                    with runner._bind_validation_scope():
                        issues, prepared = runner._prepare_validation_group(
                            scope_state, issues, fast=runner._fast_group()
                        )
                        if prepared is None:
                            primary: List[_PreparedValidation] = []
                            partners: Dict[int, List[_PreparedValidation]] = {}
                        else:
                            primary, partners = runner._plan_validation_group(prepared)
                    active = _ActiveStreamingScope(
                        index=scope_idx,
                        runner=runner,
                        issues=issues,
                        require_current=require_current,
                        primary=primary,
                        partners=partners,
                        scope_state=scope_state,
                    )
                    active_scopes[scope_idx] = active
                    if prepared is None:
                        settle_scope(active, already_finished=True)
                        continue
                    if not primary:
                        # Zero primary obligations (e.g., all deterministic); settle immediately.
                        with runner._bind_validation_scope():
                            retries = runner._resolve_mirrors(scope_state, primary, partners)
                        if retries:
                            active.phase = "wave2"
                            active.wave2_items = retries
                        else:
                            settle_scope(active)
                            continue
                    queue_wave(active)
                except BaseException:
                    if active is not None:
                        active_scopes.pop(scope_idx, None)
                        close_scope(active)
                    else:
                        try:
                            runner.close()
                        finally:
                            if on_scope_closed is not None:
                                on_scope_closed(scope_idx)
                    raise

        try:
            while True:
                token.raise_if_cancelled()
                flush_if_due()
                # Refill existing waves before waiting for another prewarmed group.
                submit_ready()
                admit_burst()
                flush_if_due()
                submit_ready()
                if not pending_futures:
                    if exhausted and not active_scopes:
                        break
                    continue
                has_wave2 = any(wave == "wave2" for _idx, wave, _slot in pending_futures.values())
                wait_started = time.monotonic()
                completed, _ = wait(
                    pending_futures.keys(),
                    timeout=ValidationRunner._cancellation_poll_seconds(token),
                    return_when=FIRST_COMPLETED,
                )
                if on_wave_elapsed is not None:
                    on_wave_elapsed("wave2_s" if has_wave2 else "wave1_s", time.monotonic() - wait_started)
                token.raise_if_cancelled()
                for future in completed:
                    scope_idx, wave, slot = pending_futures.pop(future)
                    if future.cancelled():
                        raise CancellationError("validation_task_cancelled")
                    active = active_scopes[scope_idx]
                    item_list = active.primary if wave == "wave1" else active.wave2_items
                    try:
                        worker_result = future.result()
                    except CancellationError:
                        raise
                    except Exception as exc:
                        item = item_list[slot]
                        logger.exception(
                            "Validation worker crashed for issue %s in function %s.",
                            item.raw_issue.get("id"),
                            item.issue_func,
                        )
                        worker_result = _ValidationWorkerResult(
                            index=item.index,
                            raw_issue=item.raw_issue,
                            issue_func=item.issue_func,
                            success=False,
                            error=str(exc),
                        )
                    if wave == "wave1":
                        active.wave1_results[slot] = worker_result
                        if len(active.wave1_results) == len(active.primary):
                            token.raise_if_cancelled()
                            active.require_current()
                            with active.runner._bind_validation_scope():
                                for idx in range(len(active.primary)):
                                    active.runner._apply_validation_worker_result(
                                        active.scope_state, active.wave1_results[idx]
                                    )
                                retries = active.runner._resolve_mirrors(
                                    active.scope_state, active.primary, active.partners
                                )
                            active.wave1_results.clear()
                            if retries:
                                active.require_current()
                                active.phase = "wave2"
                                active.wave2_items = retries
                                queue_wave(active)
                            else:
                                settle_scope(active)
                    else:
                        active.wave2_results[slot] = worker_result
                        if len(active.wave2_results) == len(active.wave2_items):
                            token.raise_if_cancelled()
                            active.require_current()
                            with active.runner._bind_validation_scope():
                                for idx in range(len(active.wave2_items)):
                                    active.runner._apply_validation_worker_result(
                                        active.scope_state, active.wave2_results[idx]
                                    )
                            active.wave2_results.clear()
                            settle_scope(active)
            drain_ordered_merge()
            if on_flush_commit is not None:
                token.raise_if_cancelled()
                on_flush_commit(True)
        except CancellationError as exc:
            token.cancel(str(exc))
            ValidationRunner._cancel_validation_futures(
                {future: slot for future, (_idx, _wave, slot) in pending_futures.items()}
            )
            raise
        except BaseException:
            ValidationRunner._cancel_validation_futures(
                {future: slot for future, (_idx, _wave, slot) in pending_futures.items()}
            )
            raise
        finally:
            for active in list(active_scopes.values()):
                close_scope(active)
            active_scopes.clear()
            close_iter = getattr(remaining, "close", None)
            if callable(close_iter):
                close_iter()

    @staticmethod
    def _run_scheduled_scope_window(
        state: Dict[str, Any],
        scopes: list[tuple[ValidationRunner, List[Dict[str, Any]], Callable[[], None]]],
        scheduler: ScanScheduler,
        token: CancellationToken,
        require_window_current: Callable[[], None] | None,
        on_window_committed: Callable[[], None] | None = None,
        timing: WindowTiming | None = None,
    ) -> None:
        """Commit both waves on the coordinator in the supplied scope order."""
        batches = []
        tasks: List[tuple[ValidationRunner, _PreparedValidation]] = []
        try:
            for runner, issues, require_current in scopes:
                token.raise_if_cancelled()
                require_current()
                runner._require_current_inputs()
                with runner._bind_validation_scope():
                    issues, prepared = runner._prepare_validation_group(
                        state, issues, fast=runner._fast_group()
                    )
                    if prepared is None:
                        require_current()
                        continue
                    primary, partners = runner._plan_validation_group(prepared)
                batches.append((runner, issues, require_current, primary, partners))
                tasks.extend((runner, item) for item in primary)

            def collect(wave: List[tuple[ValidationRunner, _PreparedValidation]]):
                return iter(
                    ValidationRunner._collect_validation_results(
                        wave, token, scheduler=scheduler, longest_first=True
                    )
                )

            if require_window_current is not None:
                require_window_current()
            if timing is not None:
                timing.prepared()
            with timing.phase("wave1_s") if timing is not None and tasks else nullcontext():
                results = collect(tasks)
            if require_window_current is not None:
                require_window_current()
            retry_tasks: List[tuple[ValidationRunner, _PreparedValidation]] = []
            retry_counts = []
            for runner, issues, require_current, primary, partners in batches:
                token.raise_if_cancelled()
                require_current()
                with runner._bind_validation_scope():
                    for _ in primary:
                        runner._apply_validation_worker_result(state, next(results))
                    retries = runner._resolve_mirrors(state, primary, partners)
                    retry_tasks.extend((runner, item) for item in retries)
                    retry_counts.append(len(retries))

            if retry_tasks and require_window_current is not None:
                require_window_current()
            with timing.phase("wave2_s") if timing is not None and retry_tasks else nullcontext():
                results = collect(retry_tasks)
            if retry_tasks and require_window_current is not None:
                require_window_current()
            for (runner, issues, require_current, _, _), count in zip(batches, retry_counts):
                token.raise_if_cancelled()
                require_current()
                with runner._bind_validation_scope():
                    for _ in range(count):
                        runner._apply_validation_worker_result(state, next(results))
                    runner._finish_validation_group(state, issues)
                    runner._require_current_inputs()
                require_current()
            if require_window_current is not None:
                require_window_current()
            if on_window_committed is not None:
                token.raise_if_cancelled()
                on_window_committed()
        finally:
            for runner, _issues, _require_current in scopes:
                runner.close()

    @staticmethod
    def _validation_length_rank(item: _PreparedValidation) -> tuple[bool, int, bool, int]:
        issue = item.raw_issue
        severity = str(issue.get("impact_level") or issue.get("severity") or "").lower()
        return (
            item.allow_v3,
            {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(severity, 0),
            bool(issue.get("missing_fact_kinds")),
            len(item.issue_code),
        )

    @staticmethod
    def _queue_score(item: _PreparedValidation, config: Any) -> int:
        return ValidationRunner._issue_queue_score(item.raw_issue, config)

    @staticmethod
    def _issue_queue_score(issue: Dict[str, Any], config: Any) -> int:
        severity = str(issue.get("impact_level") or issue.get("severity") or "").lower()
        impact = {"critical": 8, "high": 4, "medium": 2}.get(severity, 1)
        facts = issue.get("decision_fact_slice") or {}
        strong = isinstance(facts, dict) and bool(facts.get("facts") or facts.get("program_facts"))
        source = str(issue.get("candidate_source") or issue.get("engine") or "")
        strength = 3 if strong else 2 if source in {"clang_ast_cfg", "deterministic_rule", "graph", "project_fact_pass"} else 1
        relevance = issue.get("diff_relevance_granularity")
        focus = getattr(getattr(config, "project", None), "entry_diff_focus", None)
        if not relevance and isinstance(focus, dict) and focus.get("mode") == "diff_impact":
            from ...orchestration.parallel_analyzer import ParallelAnalyzer

            relevance = ParallelAnalyzer._diff_granularity(issue, focus)
        return impact * strength * (2 if relevance == "changed_line" else 1)

    def _validate_prepared_batch(
        self, state: Dict[str, Any], prepared: List[_PreparedValidation]
    ) -> None:
        collect = state.get("_collect_streaming_appendix")
        if collect is not None:
            for result in collect(self, prepared):
                self._apply_validation_worker_result(state, result)
            return
        validation_workers = self._validation_worker_count(len(prepared))
        parent_token = current_cancellation_token()
        if parent_token is not None:
            parent_token.raise_if_cancelled()
        if validation_workers <= 1 and self.scheduler is None:
            validator_agent = self._build_validator_agent() if prepared else None
            for item in sorted(prepared, key=lambda item: self._queue_score(item, self.config), reverse=True):
                if parent_token is not None:
                    parent_token.raise_if_cancelled()
                result = self._validate_with_deadline(
                    item,
                    parent_token=parent_token,
                    validator_agent=validator_agent,
                )
                self._apply_validation_worker_result(state, result)
        elif prepared:
            for result in self._collect_validation_results(
                [(self, item) for item in prepared],
                parent_token,
                scheduler=self.scheduler,
                workers=validation_workers,
            ):
                self._apply_validation_worker_result(state, result)

    @staticmethod
    def _collect_validation_results(
        tasks: List[tuple[ValidationRunner, _PreparedValidation]],
        token: Optional[CancellationToken],
        *,
        scheduler: Optional[ScanScheduler],
        workers: int = 1,
        longest_first: bool = False,
        capacity: Callable[[], int] | None = None,
    ) -> List[_ValidationWorkerResult]:
        if not tasks:
            return []
        order = list(range(len(tasks)))
        order.sort(
            key=lambda slot: (
                ValidationRunner._queue_score(tasks[slot][1], getattr(tasks[slot][0], "config", None)),
                ValidationRunner._validation_length_rank(tasks[slot][1]) if longest_first else (),
            ), reverse=True,
        )
        results: Dict[int, _ValidationWorkerResult] = {}
        executor = (
            ThreadPoolExecutor(max_workers=workers, thread_name_prefix="zscope-validator")
            if scheduler is None
            else None
        )
        hard_cancelled = False
        future_to_slot: Dict[Future[Any], int] = {}
        cursor = 0

        def refill() -> None:
            nonlocal cursor
            limit = capacity() if capacity is not None else len(order)
            while cursor < len(order) and len(future_to_slot) < limit:
                if token is not None:
                    token.raise_if_cancelled()
                slot = order[cursor]
                cursor += 1
                runner, item = tasks[slot]
                if scheduler is not None:
                    priority = (
                        ValidationRunner._queue_score(item, getattr(runner, "config", None))
                    )
                    future = scheduler.submit(
                        VALIDATOR_ROLE,
                        runner._scoped_validate_with_deadline,
                        item,
                        parent_token=token,
                        priority=priority,
                    )
                else:
                    assert executor is not None
                    future = executor.submit(
                        runner._scoped_validate_with_deadline, item, parent_token=token
                    )
                future_to_slot[future] = slot

        try:
            while cursor < len(order) or future_to_slot:
                if token is not None:
                    token.raise_if_cancelled()
                refill()
                if not future_to_slot:
                    continue
                completed, _ = wait(
                    future_to_slot.keys(),
                    timeout=ValidationRunner._cancellation_poll_seconds(token),
                    return_when=FIRST_COMPLETED,
                )
                for future in completed:
                    slot = future_to_slot.pop(future)
                    if future.cancelled():
                        raise CancellationError("validation_task_cancelled")
                    try:
                        results[slot] = future.result()
                    except CancellationError:
                        raise
                    except Exception as exc:
                        _, item = tasks[slot]
                        logger.exception(
                            "Validation worker crashed for issue %s in function %s.",
                            item.raw_issue.get("id"),
                            item.issue_func,
                        )
                        results[slot] = _ValidationWorkerResult(
                            index=item.index,
                            raw_issue=item.raw_issue,
                            issue_func=item.issue_func,
                            success=False,
                            error=str(exc),
                        )
            if token is not None:
                token.raise_if_cancelled()
        except CancellationError as exc:
            hard_cancelled = True
            if longest_first and token is not None:
                token.cancel(str(exc))
            ValidationRunner._cancel_validation_futures(future_to_slot)
            raise
        except BaseException:
            ValidationRunner._cancel_validation_futures(future_to_slot)
            raise
        finally:
            if executor is not None:
                executor.shutdown(wait=not hard_cancelled, cancel_futures=hard_cancelled)
        return [results[slot] for slot in range(len(tasks))]

    def replay_review_candidate(
        self,
        candidate: Dict[str, Any],
        prior_result: Dict[str, Any],
        *,
        investigate_uncertain: bool,
        audit_rejection: bool,
    ) -> Dict[str, Any]:
        """Resume an answer-free checkpoint through the real final policy.

        This entry point does not accept truth/labels or alter confidence
        thresholds. Experiment controls choose a pass; outcome routing stays
        identical to an ordinary scan.
        """
        from ...orchestration.candidates import CandidateLedger
        from .review_checkpoint import assert_answer_free

        assert_answer_free(candidate)
        assert_answer_free(prior_result)
        if prior_result.get("candidate_uid") != candidate.get("candidate_uid") or prior_result.get(
            "validation_cluster_uid"
        ) != candidate.get("validation_cluster_uid"):
            raise ValueError("prior result identity does not match the frozen candidate")
        with self._bind_validation_scope():
            return self._replay_review_candidate_locked(
                candidate,
                prior_result,
                investigate_uncertain=investigate_uncertain,
                audit_rejection=audit_rejection,
            )

    def _replay_review_candidate_locked(
        self,
        candidate: Dict[str, Any],
        prior_result: Dict[str, Any],
        *,
        investigate_uncertain: bool,
        audit_rejection: bool,
    ) -> Dict[str, Any]:
        from ...orchestration.candidates import CandidateLedger

        issue = deepcopy(candidate)
        for key in (
            "review_checked_proof",
            "review_adjudication",
            "review_disposition_reason",
            "review_priority_signal",
            "review_claim_checks",
        ):
            issue.pop(key, None)
        issue["_review_restore_evidence"] = True
        issue["review_checked_proofs_enabled"] = self._checked_proofs_enabled()
        issue["demote_source_lifecycle_confirm"] = self._depth_scoped_flag(
            "validation_demote_source_lifecycle_confirm"
        )
        # Canonical per-feature measurement flags (validation_*).
        issue["validation_demote_source_lifecycle_confirm"] = issue[
            "demote_source_lifecycle_confirm"
        ]
        issue["validation_checked_proofs"] = issue["review_checked_proofs_enabled"]
        ledger = CandidateLedger(
            project_root=str(self.config.project.project_root),
            revision=str(issue.get("revision") or ""),
        )
        ledger.restore_review_candidate(issue)
        ledger.freeze()
        function = str(issue.get("function") or "")
        code = str((self._get_function_impl(function) or {}).get("code") or "")
        state: Dict[str, Any] = {
            "candidate_ledger": ledger,
            "entry_func": function,
            "agent_context": {"func_name": function, "code": code},
            "issues": [],
            "observations": [],
            "notes": [],
            "pending_new_issues": [issue],
        }
        item = self._prepare_issue_for_validation(state, issue, 0)
        if item is not None:
            metadata = self._empty_token_metadata()
            data = deepcopy(prior_result)
            if investigate_uncertain and validation_verdict(data) == "uncertain":
                data = self._run_v3_targeted_investigation(
                    self._enable_investigation(item),
                    self._build_validator_agent(),
                    data,
                    metadata,
                )
            if audit_rejection and validation_verdict(data) == "rejected":
                data = self._run_v2b_adjudication(
                    item, self._build_validator_agent(), data, metadata
                )
            self._apply_validation_worker_result(
                state,
                _ValidationWorkerResult(
                    index=0,
                    raw_issue=issue,
                    issue_func=function,
                    success=True,
                    val_data=data,
                    metadata=metadata,
                    evidence_pack=item.evidence_pack,
                ),
            )
        if self._review_facts_enabled():
            self._validate_related_candidates(state, [issue])
        self._review_checkpoint(issue, "replay_final")
        return {
            "candidate": issue,
            "related": state.get("review_related_candidates", []),
            "lifecycle": ledger.lifecycle_snapshot(),
            "tokens": {
                k: v for k, v in state.items() if "token" in k and isinstance(v, (int, float))
            },
        }

    def _supplement_decision_explanations(self, state: Dict[str, Any]) -> None:
        """Optionally let the LLM explain LLM-free deterministic decisions.

        The deterministic verdict and ``validation_reasoning`` stay
        authoritative; this only adds a user-facing ``llm_explanation`` to
        report-visible decisions (confirmed-by-proof findings, audit
        observations, evidence conflicts) so users can understand what the
        machine-shaped proof summary means.  Every failure path degrades to
        the plain deterministic text.
        """

        analysis_cfg = getattr(self.config, "analysis", None)
        if analysis_cfg is None or not bool(
            getattr(analysis_cfg, "llm_decision_explanation", True)
        ):
            return
        budget = int(getattr(analysis_cfg, "llm_decision_explanation_budget", 50) or 0)
        if budget <= 0:
            return
        llm_client = self._decision_explanation_llm_client()
        if llm_client is None:
            return
        try:
            window = state.get("_validation_checkpoint_bucket_starts")
            explanation_state = state if window is None else {
                bucket: state.get(bucket, [])[window[bucket]:] for bucket in ("issues", "observations")
            }
            stats = apply_decision_explanations(
                explanation_state,
                llm_client=llm_client,
                budget=budget,
                used=self._decision_explanations_used,
            )
        except Exception as exc:  # pragma: no cover - defensive: never break the scan
            logger.debug("Decision explanation pass failed: %s", exc)
            return
        self._decision_explanations_used += int(stats.get("explained", 0))
        if stats.get("explained") or stats.get("failed"):
            logger.info(
                "Decision explanation pass: %d candidate(s), %d explained, "
                "%d failed, %d deferred by budget.",
                stats.get("candidates", 0),
                stats.get("explained", 0),
                stats.get("failed", 0),
                stats.get("skipped_budget", 0),
            )
        previous = state.get("decision_explanations")
        previous = previous if isinstance(previous, dict) else {}
        state["decision_explanations"] = {
            key: int(previous.get(key, 0) or 0) + int(stats.get(key, 0) or 0)
            for key in ("candidates", "explained", "skipped_budget", "failed")
        }

    def _decision_explanation_llm_client(self) -> Optional[LLMClient]:
        """Resolve the validation-role LLM client for decision explanations."""

        profiles = getattr(getattr(self.config, "scan", None), "llm_profiles", None)
        configured_ref = str(getattr(profiles, "validation", "") or "")
        clients = self.llm_clients or {}
        if configured_ref:
            client = clients.get(configured_ref)
            if client is not None:
                return client
        return clients.get("default")

    def _coalesce_validation_groups(
        self,
        issues: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """Select one representative for each semantic validation group."""

        clustered: Dict[str, List[Dict[str, Any]]] = {}
        legacy: List[Dict[str, Any]] = []
        for issue in issues:
            cluster_uid = str(issue.get("validation_cluster_uid") or "")
            if cluster_uid:
                clustered.setdefault(cluster_uid, []).append(issue)
            else:
                legacy.append(issue)

        result: List[Dict[str, Any]] = []
        completeness_rank = {"complete": 3, "partial": 2, "unknown": 1}
        for cluster_uid in sorted(clustered):
            group = clustered[cluster_uid]
            representative = max(
                group,
                key=lambda item: (
                    completeness_rank.get(
                        str(item.get("evidence_completeness") or "unknown"),
                        0,
                    ),
                    len(item.get("positive_evidence") or []),
                    len(item.get("negative_evidence") or []),
                    str(item.get("evidence_hash") or ""),
                ),
            )
            occurrence_uids: List[str] = []
            provenance_hashes: List[str] = []
            evidence_hashes: List[str] = []
            for item in group:
                for field, target in (
                    ("occurrence_uid", occurrence_uids),
                    ("provenance_hash", provenance_hashes),
                    ("evidence_hash", evidence_hashes),
                ):
                    value = str(item.get(field) or "")
                    if value and value not in target:
                        target.append(value)
                for value in item.get("occurrence_uids") or []:
                    text = str(value)
                    if text and text not in occurrence_uids:
                        occurrence_uids.append(text)
            representative["occurrence_uids"] = sorted(occurrence_uids)
            representative["occurrence_count"] = len(occurrence_uids) or 1
            representative["provenance_hashes"] = sorted(provenance_hashes)
            representative["evidence_hashes"] = sorted(evidence_hashes)
            representative["grouped_candidate_count"] = len(group)
            result.append(representative)

        result.extend(self.deduplicate_issues(legacy))
        return result

    @timed("active_validator_workers")
    def _validate_with_deadline(
        self,
        item: _PreparedValidation,
        *,
        parent_token: Optional[CancellationToken],
        validator_agent: Optional[Any] = None,
    ) -> _ValidationWorkerResult:
        soft_budget = self._validation_soft_budget_seconds()
        token = parent_token.child() if parent_token is not None else CancellationToken()
        started = time.monotonic()
        try:
            with bind_cancellation_token(token):
                token.raise_if_cancelled()
                result = self._validate_prepared_issue(
                    item,
                    validator_agent=validator_agent,
                )
                result.evidence_pack = dict(item.evidence_pack)
                token.raise_if_cancelled()
        except CancellationError:
            # validation_deadline_seconds is a soft observability budget.  Only
            # the inherited scan/entry token (including an explicit parent
            # deadline) is authoritative cancellation.
            raise
        elapsed = max(0.0, time.monotonic() - started)
        self._record_validation_budget(item, result, soft_budget, elapsed)
        return result

    @staticmethod
    def _cancel_validation_futures(futures: Any) -> None:
        for future in list(futures):
            if isinstance(future, Future) and not future.done():
                future.cancel()

    @staticmethod
    def _cancellation_poll_seconds(
        parent_token: Optional[CancellationToken],
    ) -> Optional[float]:
        if parent_token is None:
            return None
        remaining = parent_token.remaining_seconds()
        if remaining is None:
            return 0.05
        remaining_seconds = float(remaining)
        return max(0.0, min(0.05, remaining_seconds))

    def _validation_soft_budget_seconds(self) -> Optional[float]:
        analysis_cfg = getattr(self.config, "analysis", None)
        raw = getattr(analysis_cfg, "validation_deadline_seconds", 600.0)
        if raw is None:
            return None
        try:
            value = float(raw)
        except (TypeError, ValueError):
            return 600.0
        return value if value > 0 else None

    def _deterministic_prevalidation_enabled(self) -> bool:
        return True

    def _is_auto_reproduction_mode(self) -> bool:
        v3 = getattr(self.config, "user_config_v3", None)
        scan_v3 = getattr(v3, "scan", None)
        return str(getattr(scan_v3, "reproduction", "") or "").strip().lower() == "auto"

    def _is_high_risk_reproducible_candidate(self, issue: Dict[str, Any]) -> bool:
        if self._is_shadow_only_candidate(issue):
            return False
        severity = str(issue.get("impact_level") or issue.get("severity") or "").strip().lower()
        if severity not in {"high", "critical"}:
            return False
        family = str(
            issue.get("defect_class")
            or issue.get("category")
            or issue.get("subcategory")
            or issue.get("vuln_type")
            or issue.get("cwe")
            or issue.get("cwe_id")
            or ""
        )
        return any(families_match(kind, family) for kind in SANITIZER_FAMILY_TOKENS)

    def _should_attempt_post_validation_reproduction(self, issue: Dict[str, Any]) -> bool:
        if "dynamic_reproduction_attempt" in issue or "dynamic_reproduction" in issue:
            return False
        if not self._is_high_risk_reproducible_candidate(issue):
            return False
        try:
            policy = make_dynamic_reproduction_policy(self.config)
        except DynamicReproductionError:
            return False
        return bool(policy.enabled)

    def _attempt_dynamic_reproduction(self, issue: Dict[str, Any]) -> None:
        """Ask for an approved reproduction plan for this candidate.

        Default ``dynamic_reproduction_mode: off`` makes this a no-op and the
        issue is left untouched.  With the mode enabled but no approved plan
        source installed, the attempt is recorded as ``no_plan_available`` and
        the scan continues exactly as before; the capability never synthesizes a
        plan of its own.
        """

        try:
            policy = make_dynamic_reproduction_policy(self.config)
        except DynamicReproductionError as exc:
            # An unusable internal override must not fail a candidate's scan; it
            # is reported once and the capability stays inert.
            if not getattr(self, "_dynamic_reproduction_policy_warned", False):
                self._dynamic_reproduction_policy_warned = True
                logger.warning("dynamic reproduction policy unusable: %s", exc)
            return
        if not policy.enabled:
            return
        service = getattr(self, "reproduction_service", None)
        if service is not None:
            service.attempt(issue, policy)
        else:
            # A standalone runner must not borrow a process-global provider
            # installed by a different scan or project.
            attempt_dynamic_reproduction(issue, policy=policy, provider=lambda *_: None)

    @staticmethod
    def _record_validation_budget(
        item: _PreparedValidation,
        result: _ValidationWorkerResult,
        soft_budget: Optional[float],
        elapsed: float,
    ) -> None:
        duration = round(max(0.0, elapsed), 4)
        result.metadata["validation_duration_seconds"] = duration
        item.raw_issue["validation_duration_seconds"] = duration
        if soft_budget is None:
            return

        budget = round(max(0.0, soft_budget), 4)
        result.metadata["validation_soft_budget_seconds"] = budget
        item.raw_issue["validation_soft_budget_seconds"] = budget
        if elapsed <= soft_budget:
            return

        overrun = round(elapsed - soft_budget, 4)
        result.metadata["validation_soft_budget_overrun"] = 1
        result.metadata["validation_soft_budget_overrun_seconds"] = overrun
        item.raw_issue["validation_soft_budget_overrun"] = True
        item.raw_issue["validation_soft_budget_overrun_seconds"] = overrun
        logger.warning(
            "Validation soft budget exceeded for issue %s in function %s: "
            "elapsed=%.3fs budget=%.3fs overrun=%.3fs; result retained.",
            item.raw_issue.get("id"),
            item.issue_func,
            elapsed,
            soft_budget,
            elapsed - soft_budget,
        )

    def _validation_worker_count(self, issue_count: int) -> int:
        from ...retrieval.indexing_runtime import local_workers
        return local_workers(
            int(self.config.concurrency.validator_workers), max(1, issue_count), cpu_bound=False
        )

    def _enable_investigation(
        self, item: _PreparedValidation, *, disputed: bool = False
    ) -> _PreparedValidation:
        ceiling = min(
            50,
            max(1, int(getattr(getattr(self.config, "analysis", None), "max_tool_iterations", 50))),
        )
        soft_tokens = 0
        if self._scan_depth() in {"balanced", "deep"}:
            issue = item.raw_issue
            missing = set(normalize_missing_fact_kinds(issue.get("missing_fact_kinds")))
            missing.update(
                normalize_missing_fact_kinds(
                    _as_dict(issue.get("decision_fact_slice")).get("missing_fact_kinds")
                )
            )
            severities = {str(issue.get(k) or "").lower() for k in ("impact_level", "severity")}
            severity = next(
                (level for level in ("critical", "high", "medium", "low") if level in severities),
                "",
            )
            initial = _as_dict(issue.get("cheap_validation"))
            no_gain = initial.get("verdict") == "uncertain" and initial.get("stop_reason") == "no_evidence_gain"
            rounds, soft_tokens = balanced_investigation_budget(
                severity, len(missing), disputed, no_evidence_gain=no_gain
            )
            ceiling = min(ceiling, rounds)
        return replace(item, allow_v3=True, v3_max_iterations=ceiling, v3_soft_tokens=soft_tokens)

    def _assign_v3_investigation_budget(
        self,
        prepared: List[_PreparedValidation],
    ) -> List[_PreparedValidation]:
        depth = self._scan_depth()
        for item in prepared:
            item.raw_issue["validation_mode"] = depth
        if depth not in {"balanced", "deep"} or not prepared:
            return prepared
        # Plan Phase 4 escalation rung R2: the V3 reattempt participates only
        # when ``runtime.analysis.validation_v3_reattempt`` is enabled.  The
        # flag defaults to True (the balanced pipeline has always run the V3
        # reattempt); only an explicit False yields the R1-only reference.
        analysis_cfg = getattr(self.config, "analysis", None)
        if analysis_cfg is not None and not getattr(analysis_cfg, "validation_v3_reattempt", True):
            return [replace(item, allow_v3=False, v3_max_iterations=0) for item in prepared]
        eligible = []
        for item in prepared:
            issue = item.raw_issue
            issue["validation_mode"] = depth
            severity = str(issue.get("impact_level") or issue.get("severity") or "").lower()
            externally_reachable = self._externally_reachable(item)
            valid_obligation = self._has_valid_security_obligation(issue)
            closable_gap = self._has_readonly_closable_gap(issue)
            shadow_only = self._is_shadow_only_candidate(issue)
            selected = False
            reason = "not_selected"
            policy = getattr(analysis_cfg, "validation_v3_selection_policy", "all")
            if shadow_only:
                reason = "shadow_only"
            elif not valid_obligation:
                reason = "missing_security_obligation"
            elif policy == "closable_or_high_risk" and not (
                closable_gap or severity in {"high", "critical"}
            ):
                reason = "awaiting_v1_missing_fact_request"
            else:
                selected = True
                reason = "autonomous_candidate_investigation"
            issue["validator_v3_eligibility"] = {
                "policy": policy,
                "eligible": selected,
                "depth": depth,
                "reason": reason,
                "severity": severity or "unknown",
                "risk_score": self._v3_risk_score(item),
                "externally_reachable": externally_reachable,
                "valid_security_obligation": valid_obligation,
                "readonly_closable_gap": closable_gap,
                "required_fact_kinds": list(
                    EvidenceCompletionQueue.required_resolution_fact_kinds(
                        issue,
                        {"verdict": "uncertain"},
                    )
                ),
            }
            if not selected:
                continue
            eligible.append(item)
        selected_ids = {id(item) for item in eligible}
        return [
            self._enable_investigation(item) if id(item) in selected_ids
            else replace(item, allow_v3=False, v3_max_iterations=0, v3_soft_tokens=0)
            for item in prepared
        ]

    def _scan_depth(self) -> str:
        scan = getattr(self.config, "scan", None)
        raw = scan.get("depth") if isinstance(scan, dict) else getattr(scan, "depth", None)
        return str(raw or "fast").strip().lower()

    @staticmethod
    def _v3_risk_score(item: _PreparedValidation) -> int:
        issue = item.raw_issue
        try:
            explicit = int(issue.get("risk_score") or issue.get("priority_score") or 0)
        except (TypeError, ValueError):
            explicit = 0
        severity = str(issue.get("impact_level") or issue.get("severity") or "").lower()
        severity_score = {"critical": 100, "high": 80, "medium": 60}.get(severity, 0)
        return max(explicit, severity_score)

    @staticmethod
    def _v3_is_high_or_critical(item: _PreparedValidation) -> bool:
        issue = item.raw_issue
        severity = str(issue.get("impact_level") or issue.get("severity") or "").lower()
        return severity in {"high", "critical"}

    @staticmethod
    def _is_shadow_only_candidate(issue: Dict[str, Any]) -> bool:
        if str(issue.get("rollout_visibility") or "").lower() != "shadow":
            return False
        attribution = issue.get("attribution")
        sources = attribution.get("discovered_by") if isinstance(attribution, dict) else []
        normalized = {
            str(value).strip().lower()
            for value in (sources if isinstance(sources, list) else [])
            if str(value).strip()
        }
        if ValidationPipeline._is_conditional_snapshot_shadow(issue):
            return True
        return normalized == {"llm_active_discovery"} or (
            not normalized
            and str(issue.get("candidate_source") or "").lower() == "active_discovery"
        )

    @staticmethod
    def _has_valid_security_obligation(issue: Dict[str, Any]) -> bool:
        obligation = issue.get("security_obligation")
        return bool(
            isinstance(obligation, dict)
            and str(obligation.get("obligation_uid") or issue.get("obligation_uid") or "")
            and str(
                obligation.get("subject_uid")
                or issue.get("resource_identity")
                or issue.get("source_identity")
                or ""
            )
        )

    @staticmethod
    def _has_readonly_closable_gap(issue: Dict[str, Any]) -> bool:
        # A complete obligation may still need an auditable second decision
        # because V1 was uncertain or its verified score did not promote.  In
        # that case repository code/semantic tools can add decision evidence.
        if issue.get("candidate_promotion_eligible") is True:
            return True
        return bool(
            EvidenceCompletionQueue.required_resolution_fact_kinds(
                issue,
                {"verdict": "uncertain"},
            )
        )

    @staticmethod
    def _externally_reachable(item: _PreparedValidation) -> bool:
        issue = item.raw_issue
        entry = item.evidence_pack.get("entry_context")
        entry = entry if isinstance(entry, dict) else {}
        if entry.get("is_internal_diff_root") and not entry.get("entry_is_external_root"):
            return issue.get("externally_reachable") is True
        if entry.get("reachability_status") in {"unknown", "unreachable"} and not entry.get(
            "current_analysis_entry"
        ):
            return issue.get("externally_reachable") is True
        return bool(
            issue.get("externally_reachable")
            or issue.get("reachable_from_entry")
            or entry.get("entry_is_external_root")
            or entry.get("reachable_from_entry")
        )

    def _mark_unvalidated(self, state: Dict[str, Any], new_issues: List[Dict[str, Any]]) -> None:
        logger.info(
            "Validator agent disabled, closing %d issue(s) as needs_review.",
            len(new_issues),
        )
        for raw_issue in new_issues:
            self._ensure_discovery_attribution(raw_issue)
            issue_func = self._issue_function(raw_issue, state)
            decision = self.validation_pipeline.apply_pre_validation_feedback(raw_issue, issue_func)
            if decision:
                if decision.report_bucket:
                    state.setdefault(decision.report_bucket, []).append(raw_issue)
                self._update_candidate_ledger(state, raw_issue)
                continue
            self._refresh_protocol_assessment(raw_issue)
            score_data = self.validation_pipeline.score_components(raw_issue, {})
            from .protocol_assessment import is_protocol_candidate

            outcome = (
                self.validation_pipeline.apply_deterministic_prevalidation(raw_issue, score_data)
                if is_protocol_candidate(raw_issue)
                else None
            ) or self.validation_pipeline.apply_unvalidated(raw_issue, score_data)
            if is_protocol_candidate(raw_issue):
                raw_issue["policy_disposition"] = raw_issue["candidate_disposition"]
            if outcome.report_bucket:
                state[outcome.report_bucket].append(raw_issue)
            self._update_candidate_ledger(state, raw_issue)

    @timed("validation_prepare_s")
    def _prepare_batch(
        self, state: Dict[str, Any], issues: list[dict[str, Any]]
    ) -> list[_PreparedValidation]:
        width = min(
            len(issues),
            max(1, int(getattr(self.config.concurrency, "evidence_completion_workers", 1))),
        )
        prepared = []
        if width <= 1:
            for index, issue in enumerate(issues):
                item = self._prepare_issue_for_validation(state, issue, index)
                if item is not None:
                    prepared.append(item)
            return prepared
        token = current_cancellation_token()
        with ThreadPoolExecutor(max_workers=width, thread_name_prefix="zscope-prepare") as pool:
            for start in range(0, len(issues), width):
                pending = []
                for index, issue in enumerate(issues[start : start + width], start):
                    if token is not None:
                        token.raise_if_cancelled()
                    func = self._admit_for_preparation(state, issue)
                    if func is not None:
                        # The evidence builder's optional Wiki telemetry is a worker-local write.
                        local = dict(state)
                        future = pool.submit(
                            copy_context().run, self._prepare_evidence, local, issue, func
                        )
                        pending.append((index, issue, func, local, future))
                for index, issue, func, local, future in pending:
                    code, pack = future.result()
                    if token is not None:
                        token.raise_if_cancelled()
                    if "wiki_telemetry" in local:
                        state["wiki_telemetry"] = local["wiki_telemetry"]
                    item = self._finish_preparation(state, issue, index, func, code, pack)
                    if item is not None:
                        prepared.append(item)
        return prepared

    def _prepare_issue_for_validation(
        self,
        state: Dict[str, Any],
        raw_issue: Dict[str, Any],
        index: int,
    ) -> Optional[_PreparedValidation]:
        func = self._admit_for_preparation(state, raw_issue)
        if func is None:
            return None
        code, pack = self._prepare_evidence(state, raw_issue, func)
        return self._finish_preparation(state, raw_issue, index, func, code, pack)

    def _admit_for_preparation(
        self, state: Dict[str, Any], raw_issue: Dict[str, Any]
    ) -> Optional[str]:
        self._require_current_inputs()
        self._ensure_discovery_attribution(raw_issue)
        issue_func = self._issue_function(raw_issue, state)
        logger.info("Validating issue: %s in %s", raw_issue.get("id", "unknown"), issue_func)

        scoped_build = self._scoped_build_id
        if scoped_build:
            raw_issue["scoped_build_context_id"] = scoped_build
        # Check every identity the candidate actually carries: the issue field
        # and the evidence pack must not hide a conflicting receipt behind a
        # single preferred field.
        pack = _as_dict(raw_issue.get("evidence_pack"))
        carried_builds = {
            value
            for value in (
                str(raw_issue.get("build_context_id") or ""),
                str(pack.get("build_context_id") or ""),
            )
            if value
        }
        rejection: Dict[str, Any] | None = None
        if len(carried_builds) > 1:
            # Self-contradictory candidate identity: never authorizable.
            rejection = {
                "code": "candidate_build_conflict",
                "carried_build_context_ids": sorted(carried_builds),
            }
        elif scoped_build and carried_builds and scoped_build not in carried_builds:
            # The candidate carries another variant's compilation receipt.
            # It cannot be validated under this scope, and the scoped build
            # must not be stamped onto it to authorize validation.
            rejection = {
                "code": "candidate_build_mismatch",
                "scoped_build_context_id": scoped_build,
                "candidate_build_context_id": sorted(carried_builds)[0],
            }
        elif scoped_build and not carried_builds:
            # An identity-less candidate cannot borrow the scoped build as an
            # authorization label; it stays unvalidated and reserved for
            # review instead of running this variant's Validator.
            rejection = {
                "code": "candidate_build_missing",
                "scoped_build_context_id": scoped_build,
            }
        if rejection is not None:
            raw_issue["build_scope_rejection"] = rejection
            state["notes"].append(
                f"Issue {raw_issue.get('id')} was kept for review without validation: "
                f"{rejection['code']} ({sorted(carried_builds) or 'no build identity'})."
            )
            outcome = self.validation_pipeline.apply_validator_result(
                raw_issue,
                {
                    "reasoning": (
                        "候选携带的构建身份缺失、自相冲突或属于另一变体，不能在当前验证"
                        "作用域下验证；保留待复核。"
                    )
                },
                verdict="uncertain",
                score_data=self.validation_pipeline.score_components(raw_issue, {}),
            )
            if outcome.report_bucket:
                state[outcome.report_bucket].append(raw_issue)
            self._update_candidate_ledger(state, raw_issue)
            return None

        ledger = state.get("candidate_ledger")
        mark_running = getattr(ledger, "mark_validation_running", None)
        if callable(mark_running):
            mark_running(raw_issue)

        conditional = raw_issue.get("analysis_scope") == "conditional_source_branch"
        decision = (
            None
            if conditional
            else self.validation_pipeline.apply_pre_validation_feedback(raw_issue, issue_func)
        )
        if decision:
            logger.info(
                "Issue %s handled before Validator by %s (%s).",
                raw_issue.get("id"),
                decision.rejection_source,
                decision.action,
            )
            self._record_prevalidation_decision(state, raw_issue, decision)
            if decision.report_bucket:
                state.setdefault(decision.report_bucket, []).append(raw_issue)
            self._update_candidate_ledger(state, raw_issue)
            return None

        return issue_func

    def _prepare_evidence(
        self, state: Dict[str, Any], raw_issue: Dict[str, Any], issue_func: str
    ) -> tuple[str, Dict[str, Any]]:
        if (raw_issue.get("rule_id") or raw_issue.get("rule")) in FORMAT_RULES:
            raw_issue["format_call_site"] = format_call_site(raw_issue, self.code_index)
        if requires_object_scope(raw_issue):
            raw_issue["object_access_evidence"] = [
                {**row, "candidate_uid": raw_issue.get("candidate_uid")}
                for row in indexed_facts(raw_issue, self.code_index, "lockset")
            ]
            if (raw_issue.get("rule_id") or raw_issue.get("rule")) in UNLINK_RULES:
                self._evidence_completion_queue.bind_indexed_facts(raw_issue, raw_issue["object_access_evidence"])
        issue_code = self._issue_code(issue_func, state, raw_issue=raw_issue)
        evidence_pack = self._build_evidence_pack(raw_issue, state, issue_code)
        # FP-suppression guards ride on the issue so deterministic proof
        # selection can honor them without reaching into scan config.
        raw_issue["demote_source_lifecycle_confirm"] = self._depth_scoped_flag(
            "validation_demote_source_lifecycle_confirm"
        )
        # Canonical per-feature measurement flags (validation_*): mirror the
        # resolved tri-state values so downstream TP/FP attribution can slice
        # per feature without reaching into scan config.
        raw_issue["validation_demote_source_lifecycle_confirm"] = raw_issue[
            "demote_source_lifecycle_confirm"
        ]
        raw_issue["validation_checked_proofs"] = self._checked_proofs_enabled()
        if self._review_enabled():
            if raw_issue.pop("_review_restore_evidence", False) and raw_issue.get(
                "review_validation_evidence"
            ):
                evidence_pack = deepcopy(raw_issue["review_validation_evidence"])
                issue_code = str(raw_issue.get("review_function_context") or issue_code)
            raw_issue["review_validation_evidence"] = deepcopy(evidence_pack)
            raw_issue["review_function_context"] = issue_code
            raw_issue["review_checked_proofs_enabled"] = self._checked_proofs_enabled()
            checker = self._review_checker()
            with measure("review_fact_store_prepare_s"):
                checker.prepare(raw_issue)
                if raw_issue["review_checked_proofs_enabled"]:
                    checker.check(raw_issue)
                    if (raw_issue.get("evidence_pack") or {}).get("native_memory_witness"):
                        checker.check_native_confirmation(raw_issue)
        return issue_code, evidence_pack

    def _finish_preparation(
        self,
        state: Dict[str, Any],
        raw_issue: Dict[str, Any],
        index: int,
        issue_func: str,
        issue_code: str,
        evidence_pack: Dict[str, Any],
    ) -> Optional[_PreparedValidation]:
        conditional = raw_issue.get("analysis_scope") == "conditional_source_branch"
        if self._review_enabled():
            self._review_checkpoint(raw_issue, "prepared")
        if conditional:
            outcome = self.validation_pipeline.apply_validator_result(
                raw_issue,
                {"reasoning": "条件风险尚无对应构建事实，保留待复核。"},
                verdict="uncertain",
                score_data=self.validation_pipeline.score_components(raw_issue, {}),
            )
            if outcome.report_bucket:
                state[outcome.report_bucket].append(raw_issue)
            self._update_candidate_ledger(state, raw_issue)
            return None
        # Controlled dynamic reproduction runs before deterministic prevalidation
        # for direct internal overrides.  When enabled via public v3
        # ``scan.reproduction: auto``, defer reproduction until V1/V3 leaves a
        # high-risk memory/integer candidate unresolved (needs_review).
        if not self._is_auto_reproduction_mode():
            self._attempt_dynamic_reproduction(raw_issue)
        if self._deterministic_prevalidation_enabled():
            self._evidence_completion_queue.complete_prevalidation(
                raw_issue,
                validation_evidence=evidence_pack,
            )
            with measure("v0_proof_s"):
                deterministic_outcome = self.validation_pipeline.apply_deterministic_prevalidation(
                    raw_issue, self.validation_pipeline.score_components(raw_issue, {}),
                )
            if deterministic_outcome is not None:
                self._require_current_inputs()
                self._record_deterministic_prevalidation_outcome(
                    state,
                    raw_issue,
                    deterministic_outcome,
                )
                if deterministic_outcome.report_bucket:
                    state[deterministic_outcome.report_bucket].append(raw_issue)
                if deterministic_outcome.memory_status:
                    self.remember_validation_result(
                        raw_issue,
                        deterministic_outcome.memory_status,
                    )
                self._update_candidate_ledger(state, raw_issue)
                # The candidate's own adjudication is complete, so the
                # reproduction capabilities created for it are retired here
                # instead of being left live for the rest of the process.
                release_issue_dynamic_reproduction_authority(raw_issue)
                return None

        if not self._is_fast_precision_lane():
            return _PreparedValidation(
                index=index,
                raw_issue=raw_issue,
                issue_func=issue_func,
                issue_code=issue_code,
                evidence_pack=evidence_pack,
            )

        # Fast V1 is reserved for typed obligations whose deterministic evidence is
        # decision-ready.  Resolve every declared provider once before the
        # model call; an unsupported/failed/absent decisive fact is a visible
        # needs-review terminal, not an empty LLM round trip.
        binding = attach_obligation_binding(raw_issue)
        raw_issue["validator_pre_llm_fact_resolution_done"] = True
        if binding is None:
            self._close_typed_evidence_not_ready(
                state,
                raw_issue,
                reason="validation_obligation_profile_missing",
                detail="当前规则 revision 尚未绑定类型化验证义务，不能进入 Validator。",
            )
            return None
        allowed_fact_kinds = self._evidence_completion_queue.allowed_missing_fact_kinds(raw_issue)
        try:
            batch = self._evidence_completion_queue.resolve_required_facts(
                raw_issue,
                validator_data={"verdict": "uncertain"},
                validation_evidence=evidence_pack,
            )
            raw_issue["validator_pre_llm_fact_resolution"] = {
                "allowed_fact_kinds": list(allowed_fact_kinds),
                "statuses": [value.audit_record() for value in batch.resolutions],
                "evidence_delta_hash": batch.evidence_delta_hash,
                "proof_added": batch.proof_added,
            }
        except Exception as exc:
            raw_issue["validator_pre_llm_fact_resolution"] = {
                "allowed_fact_kinds": list(allowed_fact_kinds),
                "status": "failed",
                "error": f"{type(exc).__name__}: {exc}"[:500],
            }
            self._close_typed_evidence_not_ready(
                state,
                raw_issue,
                reason="fact_provider_failed",
                detail="决策关键事实提供方执行失败，未调用 Validator。",
            )
            return None

        if batch.proof_added and self._deterministic_prevalidation_enabled():
            with measure("v0_proof_s"):
                deterministic_outcome = self.validation_pipeline.apply_deterministic_prevalidation(
                    raw_issue, self.validation_pipeline.score_components(raw_issue, {}),
                )
            if deterministic_outcome is not None:
                self._require_current_inputs()
                self._record_deterministic_prevalidation_outcome(
                    state,
                    raw_issue,
                    deterministic_outcome,
                )
                if deterministic_outcome.report_bucket:
                    state[deterministic_outcome.report_bucket].append(raw_issue)
                if deterministic_outcome.memory_status:
                    self.remember_validation_result(
                        raw_issue,
                        deterministic_outcome.memory_status,
                    )
                self._update_candidate_ledger(state, raw_issue)
                release_issue_dynamic_reproduction_authority(raw_issue)
                return None

        fact_slice = _as_dict(raw_issue.get("decision_fact_slice"))
        remaining = normalize_missing_fact_kinds(
            raw_issue.get("missing_fact_kinds") or fact_slice.get("missing_fact_kinds") or []
        )
        resolution_statuses = {
            str(value.get("status") or "")
            for value in raw_issue["validator_pre_llm_fact_resolution"].get("statuses") or []
            if isinstance(value, dict)
        }
        readiness_failures: List[str] = []
        if remaining:
            readiness_failures.append("missing_required_facts:" + ",".join(sorted(remaining)))
        if "unsupported" in resolution_statuses:
            readiness_failures.append("fact_provider_unsupported")
        if "failed" in resolution_statuses:
            readiness_failures.append("fact_provider_failed")
        if "proven_absent" in resolution_statuses and remaining:
            readiness_failures.append("decisive_fact_proven_absent")
        if not fact_slice.get("fact_uids"):
            readiness_failures.append("decision_fact_slice_empty")
        if not fact_slice.get("dependency_code_hashes"):
            readiness_failures.append("dependency_code_hash_missing")
        if raw_issue.get("source") in (None, "", {}, []) or raw_issue.get("sink") in (
            None,
            "",
            {},
            [],
        ):
            readiness_failures.append("source_or_sink_missing")
        if readiness_failures:
            self._close_typed_evidence_not_ready(
                state,
                raw_issue,
                reason=readiness_failures[0],
                detail=(
                    "类型化安全义务尚未闭合，未调用 Validator：" + "；".join(readiness_failures)
                ),
            )
            return None
        raw_issue["validator_decision_ready"] = True
        raw_issue["validator_decision_readiness"] = {
            "ready": True,
            "obligation_profile_id": binding.profile.profile_id,
            "obligation_binding_uid": binding.binding_uid,
            "remaining_fact_kinds": [],
        }
        return _PreparedValidation(
            index=index,
            raw_issue=raw_issue,
            issue_func=issue_func,
            issue_code=issue_code,
            evidence_pack=evidence_pack,
        )

    def _close_typed_evidence_not_ready(
        self,
        state: Dict[str, Any],
        issue: Dict[str, Any],
        *,
        reason: str,
        detail: str,
    ) -> None:
        issue["validator_decision_ready"] = False
        issue["validator_validated"] = False
        issue["validation_attempted"] = False
        issue["validator_decision_readiness"] = {
            "ready": False,
            "reason": reason,
        }
        outcome = self.validation_pipeline.apply_unvalidated(
            issue,
            self.validation_pipeline.score_components(issue, {}),
        )
        issue["needs_review_sub_state"] = "typed_evidence_not_ready"
        issue["promotion_review_reason"] = detail
        if outcome.report_bucket:
            state[outcome.report_bucket].append(issue)
        self._update_candidate_ledger(state, issue)
        release_issue_dynamic_reproduction_authority(issue)

    @staticmethod
    def _ensure_discovery_attribution(issue: Dict[str, Any]) -> None:
        attribution = issue.get("attribution")
        if not isinstance(attribution, dict):
            attribution = {
                "schema_version": "zscope.finding-attribution.v1",
                "discovered_by": [],
                "discovery_details": [],
                "decided_by": "unresolved",
                "decision_level": "none",
            }
            issue["attribution"] = attribution
        existing = attribution.get("discovered_by")
        discovered = set(existing if isinstance(existing, list) else [])
        pack = _as_dict(issue.get("evidence_pack"))
        raw_sources = [
            issue.get("candidate_source"),
            issue.get("candidate_kind"),
            pack.get("candidate_source"),
            *(issue.get("evidence_sources") or []),
        ]
        sources = {str(value or "").strip().lower() for value in raw_sources if value}
        if any(
            "active_discovery" in value
            or "hierarchical_discovery" in value
            or "llm_contract_hypothesis" in value
            or "llm_observation" in value
            for value in sources
        ):
            discovered.add("llm_active_discovery")
        if any(
            "backend_signal" in value or value.startswith(("svf", "saber", "joern"))
            for value in sources
        ):
            discovered.add("backend_signal")
        if (
            issue.get("rule")
            or issue.get("rule_id")
            or any(
                value in {"deterministic_rule", "clang_ast_cfg", "graph", "project_fact_pass"}
                or value.startswith(("clang_", "cpp_", "java_local"))
                for value in sources
            )
        ):
            discovered.add("deterministic_rule")
        attribution["discovered_by"] = sorted(discovered)
        details = attribution.get("discovery_details")
        if not isinstance(details, list):
            details = []
        known = {
            (str(item.get("kind") or ""), str(item.get("source_id") or ""))
            for item in details
            if isinstance(item, dict)
        }
        for kind in sorted(discovered):
            source_id = ",".join(sorted(sources))[:500]
            if (kind, source_id) not in known:
                details.append({"kind": kind, "source_id": source_id})
        attribution["discovery_details"] = details

    def _validate_prepared_issue(
        self,
        item: _PreparedValidation,
        *,
        validator_agent: Optional[Any] = None,
    ) -> _ValidationWorkerResult:
        cache_key = ""
        cache_owner = False
        try:
            # Projection establishes completeness even on a cached verdict.
            val_input = self._validator_input(item.raw_issue, item.issue_code, item.evidence_pack)
            cache_key = self._validator_cache_key(item)
            cached = self._validator_cache_get(cache_key, issue=item.raw_issue)
            if cached is not None:
                metadata = self._empty_token_metadata()
                metadata["validator_cache_hit"] = 1
                return _ValidationWorkerResult(
                    index=item.index,
                    raw_issue=item.raw_issue,
                    issue_func=item.issue_func,
                    success=True,
                    val_data=dict(cached),
                    metadata=metadata,
                )
            if cache_key:
                cache_owner = self._validator_result_cache.reserve(cache_key)
                if not cache_owner:
                    cached_record = self._validator_result_cache.wait(
                        cache_key,
                        timeout=self._validation_cache_wait_seconds(),
                    )
                    cached = self._restore_validator_cache_record(
                        cached_record,
                        issue=item.raw_issue,
                    )
                    if cached is not None:
                        self._require_current_inputs()
                        metadata = self._empty_token_metadata()
                        metadata["validator_cache_hit"] = 1
                        metadata["validator_inflight_coalesced"] = 1
                        return _ValidationWorkerResult(
                            index=item.index,
                            raw_issue=item.raw_issue,
                            issue_func=item.issue_func,
                            success=True,
                            val_data=dict(cached),
                            metadata=metadata,
                        )
                    cache_owner = self._validator_result_cache.reserve(cache_key)
            validator_agent = validator_agent or self._build_validator_agent()
            token_metadata = self._empty_token_metadata()
            val_input["validation_v1_thinking_mode"] = getattr(
                getattr(self.config, "analysis", None), "validation_v1_thinking_mode", "default"
            )
            cheap_started = time.monotonic()
            val_resp = self._run_initial_validator(validator_agent, val_input, item)
            response_metadata = getattr(val_resp, "metadata", {}) or {}
            self._record_validator_protocol_audit(
                item.raw_issue,
                response_metadata,
                validation_pass="initial",
            )
            self._merge_response_metadata(token_metadata, response_metadata)
            if "validator_initial_reuse" in response_metadata:
                token_metadata["validator_initial_reuse"] = response_metadata[
                    "validator_initial_reuse"
                ]

            if not val_resp.success:
                if not item.allow_v3 or not self._recoverable_v1_failure(val_resp):
                    return _ValidationWorkerResult(
                        index=item.index,
                        raw_issue=item.raw_issue,
                        issue_func=item.issue_func,
                        success=False,
                        error=val_resp.error,
                        metadata=token_metadata,
                    )
                stop_reason = (
                    "output_truncated"
                    if "truncat" in str(val_resp.error or "").lower()
                    else "malformed_output"
                )
                val_data = self._terminal_uncertain_v3_result(
                    item,
                    {},
                    validation_pass="initial",
                    stop_reason=stop_reason,
                    reasoning=("初始结构化结果可恢复地无效；定向排查或可基于证据重建该决策。"),
                )
                item.raw_issue["validator_v1_recoverable_error"] = str(val_resp.error or "")[:500]
            else:
                val_data = self._normalize_worker_response(
                    item,
                    validator_agent,
                    val_resp.data,
                    token_metadata,
                )
            eligibility = item.raw_issue.get("validator_v3_eligibility") or {}
            request = val_data.get("missing_fact_request")
            exhausted_providers = _as_dict(
                item.raw_issue.get("validator_pre_llm_fact_resolution")
            ).get("statuses")
            cheap_verdict = validation_verdict(val_data)
            needs_review = self._model_result_requires_review(item, val_data)
            if eligibility.get("reason") == "awaiting_v1_missing_fact_request":
                reason = ""
                if self._scan_depth() in {"balanced", "deep"} and cheap_verdict == "rejected" and needs_review:
                    reason = "v1_local_refutation_incomplete"
                elif cheap_verdict == "uncertain":
                    if isinstance(request, Mapping) and request.get("fact_kind") in VALIDATOR_MISSING_FACT_KINDS:
                        reason = "v1_missing_fact_request"
                    elif exhausted_providers:
                        reason = "providers_exhausted"
                if reason:
                    eligibility.update(eligible=True, reason=reason)
                    item = self._enable_investigation(item)
            item.raw_issue["cheap_validation"] = {
                "verdict": cheap_verdict,
                "stop_reason": val_data.get("stop_reason"),
                "needs_review": needs_review,
                "tokens": int(token_metadata.get("cumulative_total_tokens", 0)),
                "elapsed_seconds": round(time.monotonic() - cheap_started, 4),
            }
            if self._review_enabled():
                item.raw_issue.setdefault("review_prior_results", []).append(deepcopy(val_data))
                self._review_checkpoint(item.raw_issue, "after_v1")
            provider_started = time.monotonic()
            provider_tokens_before = int(token_metadata.get("cumulative_total_tokens", 0))
            val_data = self._run_v3_evidence_recheck(
                item,
                validator_agent,
                val_data,
                token_metadata,
            )
            item.raw_issue["provider_validation_cost"] = {
                "elapsed_seconds": round(time.monotonic() - provider_started, 4),
                "tokens": max(
                    0,
                    int(token_metadata.get("cumulative_total_tokens", 0)) - provider_tokens_before,
                ),
            }
            if self._review_enabled():
                item.raw_issue.setdefault("review_prior_results", []).append(deepcopy(val_data))
                self._review_checkpoint(item.raw_issue, "after_v2")
            val_data = self._run_v3_targeted_investigation(
                item,
                validator_agent,
                val_data,
                token_metadata,
            )
            val_data = self._run_v2b_adjudication(
                item,
                validator_agent,
                val_data,
                token_metadata,
            )
            if validation_verdict(val_data) == "rejected" and item.allow_v3:
                val_data = self._recheck_corrected_category(
                    item, validator_agent, val_data, token_metadata
                )
            val_data = self._context_checked_result(item.raw_issue, val_data)
            if not item.raw_issue.get("validator_category_recheck") and self._validator_cache_put(
                cache_key, val_data, issue=item.raw_issue
            ):
                cache_owner = False
            return _ValidationWorkerResult(
                index=item.index,
                raw_issue=item.raw_issue,
                issue_func=item.issue_func,
                success=True,
                val_data=val_data,
                metadata=token_metadata,
                evidence_pack=item.raw_issue.get("evidence_pack", item.evidence_pack),
            )
        finally:
            if cache_owner and cache_key:
                self._validator_result_cache.abandon(cache_key)
            self._close_thread_llm_sessions()

    def _recheck_corrected_category(
        self,
        item: _PreparedValidation,
        agent: Any,
        rejected: Dict[str, Any],
        tokens: Dict[str, Any],
    ) -> Dict[str, Any]:
        from ..candidates.decision_facts import attach_decision_facts
        from .claims import replay_positive_claim

        corrected = self.validation_pipeline._corrected_category_from_validator(
            item.raw_issue, rejected
        )
        original = str(item.raw_issue.get("category") or "")
        if not corrected or corrected == original:
            return rejected
        revised = deepcopy(item.raw_issue)
        revised["evidence_pack"] = deepcopy(item.evidence_pack)
        self.validation_pipeline.apply_corrected_category(revised, corrected)
        revised["validator_category_recheck"] = {
            "original_category": original,
            "category": corrected,
        }
        binding = attach_obligation_binding(revised)
        if not binding or binding.origin != "validator_category_recheck":
            return rejected
        # A provider request for the original category does not resolve the new obligation.
        revised.pop("evidence_completion_request_hashes", None)
        attach_decision_facts(revised)
        self._evidence_completion_queue.resolve_required_facts(
            revised,
            validator_data={"verdict": "uncertain"},
            validation_evidence=revised["evidence_pack"],
        )
        revised_item = replace(item, raw_issue=revised, evidence_pack=revised["evidence_pack"])
        verdict = self._run_v3_targeted_investigation(
            revised_item, agent, {**rejected, "verdict": "uncertain"}, tokens
        )
        if replay_positive_claim(revised, verdict).accepted:
            item.raw_issue.update(revised)
            return verdict
        return rejected

    @timed("validation_v1_s")
    def _run_initial_validator(
        self, validator_agent: Any, val_input: Dict[str, Any], item: _PreparedValidation
    ) -> AgentResponse:
        """Reuse only a closed V1 response; current V2/V3 and policy still run."""
        metrics = initial_reuse_metrics()
        view = val_input
        descriptor = None
        raw_model_result: Any = None
        raw_model_audit: Dict[str, Any] = {}
        if type(validator_agent) is ValidatorAgent:
            evidence = val_input.get("evidence_slice")
            if (
                isinstance(evidence, dict)
                and evidence.get("protocol_version") == VALIDATOR_PROTOCOL_V3
                and str(
                    val_input.get("validation_pass") or evidence.get("validation_pass") or "initial"
                )
                == "initial"
                and "_review_session" not in val_input
            ):
                view = initial_request_view(val_input)
                descriptor = validator_agent.initial_reuse_descriptor(view)

        def model_response() -> AgentResponse:
            nonlocal raw_model_result, raw_model_audit
            self._require_current_inputs()
            response = validator_agent.run(view)
            self._require_current_inputs()
            metadata = deepcopy(getattr(response, "metadata", {}) or {})
            raw_model_result = deepcopy(response.data)
            raw_model_audit = deepcopy(metadata.get("validator_protocol_audit") or {})
            metrics["model_tasks"] = 1
            metrics["tokens"] = int(metadata.get("cumulative_total_tokens", 0) or 0)
            metadata["validator_initial_reuse"] = metrics
            if view is not val_input:
                metadata = rebind_initial_response(metadata, val_input)
            return AgentResponse(
                success=response.success,
                data=(
                    rebind_initial_response(response.data, val_input)
                    if view is not val_input
                    else response.data
                ),
                error=response.error,
                metadata=metadata,
            )

        evidence = val_input.get("evidence_slice") or {}
        pre_llm = item.raw_issue.get("validator_pre_llm_fact_resolution") or {}
        build_id = issue_build_context_id(item.raw_issue)
        bypass = ""
        if descriptor is None:
            bypass = "unsupported_request"
        elif not self._initial_reuse_enabled:
            bypass = "disabled"
        elif self._validator_result_cache_size <= 0 or not self._validator_result_cache.enabled:
            bypass = "cache_disabled"
        elif not build_id:
            bypass = "build_identity_missing"
        elif evidence.get("decision_critical_omissions"):
            bypass = "decision_input_omitted"
        elif pre_llm.get("status") == "failed":
            bypass = "current_fact_preparation_failed"
        if bypass:
            metrics["bypassed"] = 1
            metrics["bypass_reasons"][bypass] = 1
            return model_response()

        assert descriptor is not None
        project = getattr(self.config, "project", None)
        contract_digest = self._stable_hash(
            {
                "protocol": INITIAL_REUSE_PROTOCOL,
                "project_root": Path(getattr(project, "project_root", ".") or ".")
                .resolve()
                .as_posix(),
                "build_context_id": build_id,
                "effective_rules_sha256": self._effective_rules_sha256(),
                "instance_semantics_digest": self._instance_semantics_digest,
                "model_contract": descriptor["model_contract"],
            }
        )
        request_digest = self._stable_hash(descriptor)
        key = "V1_INITIAL_" + self._stable_hash([contract_digest, request_digest])
        metrics["queries"] = 1
        self._require_current_inputs()
        cached = self._validator_result_cache.get(key)
        miss_reason = "not_found"
        loader = getattr(self.snapshot_store, "load_validation_result", None)
        if cached is None and callable(loader):
            try:
                cached = loader(
                    key,
                    protocol=INITIAL_REUSE_PROTOCOL,
                    candidate_schema_version=CANDIDATE_SCHEMA_VERSION,
                    environment_fingerprint=contract_digest,
                )
            except (sqlite3.Error, OSError, ValueError):
                logger.exception("Initial Validator cache read failed.")
                miss_reason = "cache_read_failed"
        if isinstance(cached, dict):
            if (
                cached.get("schema_version") == INITIAL_REUSE_RECORD
                and cached.get("request_digest") == request_digest
                and cached.get("contract_digest") == contract_digest
                and reusable_initial_response(cached.get("result"), view)
            ):
                self._require_current_inputs()
                metrics["hits"] = 1
                metadata = {
                    **self._empty_token_metadata(),
                    **validator_agent._execution_context_metadata(),
                    "validator_initial_reuse": metrics,
                    "validator_initial_cache_hit": 1,
                    "validator_protocol_audit": rebind_initial_response(
                        cached.get("protocol_audit") or {}, val_input
                    ),
                    "validator_protocol": VALIDATOR_PROTOCOL_V3,
                    "validator_pass": "initial",
                }
                item.raw_issue["validator_initial_cache_replayed"] = True
                return AgentResponse(
                    success=True,
                    data=rebind_initial_response(
                        parse_initial_response(cached["result"], view), val_input
                    ),
                    metadata=metadata,
                )
            self._validator_result_cache.discard(key)
            miss_reason = "cached_response_invalid"
        metrics["misses"] = 1
        metrics["miss_reasons"][miss_reason] = 1
        response = model_response()
        # Parse the local-ID response again. No runtime issue, proof receipt or
        # final policy disposition is ever serialized into this record.
        canonical_result = raw_model_result
        provider_model = str(response.metadata.get("validator_provider_model") or "")
        primary_model = descriptor["model_contract"]["models"][0]
        if not response.success or not reusable_initial_response(canonical_result, view):
            metrics["write_skip_reasons"]["nonterminal_or_invalid_response"] = 1
        elif provider_model != primary_model:
            metrics["write_skip_reasons"]["fallback_or_unknown_model"] = 1
        else:
            record = {
                "schema_version": INITIAL_REUSE_RECORD,
                "request_digest": request_digest,
                "contract_digest": contract_digest,
                "result": canonical_result,
                "protocol_audit": raw_model_audit,
            }
            self._require_current_inputs()
            self._validator_result_cache.put(key, record)
            metrics["writes"] = 1
            saver = getattr(self.snapshot_store, "save_validation_result", None)
            if callable(saver):
                try:
                    saver(
                        key,
                        record,
                        protocol=INITIAL_REUSE_PROTOCOL,
                        candidate_schema_version=CANDIDATE_SCHEMA_VERSION,
                        environment_fingerprint=contract_digest,
                        max_entries=max(1, self._validator_result_cache_size * 2),
                    )
                except (sqlite3.Error, OSError, ValueError):
                    logger.exception("Initial Validator cache write failed.")
                    metrics["write_skip_reasons"]["persistent_write_failed"] = 1
        response.metadata["validator_initial_reuse"] = metrics
        return response

    @staticmethod
    def _recoverable_v1_failure(response: Any) -> bool:
        error = str(getattr(response, "error", "") or "").lower()
        metadata = getattr(response, "metadata", {}) or {}
        return bool(
            any(token in error for token in ("malformed", "parse", "schema", "truncat", "json"))
            or metadata.get("snapshot_terminal_tool_failed")
            or metadata.get("validator_protocol_exhausted")
            or str(metadata.get("finish_reason") or "").lower() == "length"
        )

    def _validator_cache_get(
        self,
        cache_key: str,
        *,
        issue: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        self._require_current_inputs()
        if self._validator_result_cache_size <= 0 or not self._validator_result_cache.enabled:
            return None
        cached = self._validator_result_cache.get(cache_key)
        if cached is not None:
            if self._validator_result_is_cacheable(cached):
                self._require_current_inputs()
                return self._restore_validator_cache_record(cached, issue=issue)
            self._validator_result_cache.discard(cache_key)
        loader = getattr(self.snapshot_store, "load_validation_result", None)
        if not callable(loader) or not cache_key:
            return None
        try:
            cached = loader(
                cache_key,
                protocol=self._VALIDATION_CACHE_PROTOCOL,
                candidate_schema_version=CANDIDATE_SCHEMA_VERSION,
                environment_fingerprint=self._validation_environment_fingerprint,
            )
        except Exception:
            logger.exception(
                "Persistent validation cache read failed for %s.",
                cache_key,
            )
            return None
        if isinstance(cached, dict) and self._validator_result_is_cacheable(cached):
            self._require_current_inputs()
            self._validator_result_cache.put(cache_key, cached)
            return self._restore_validator_cache_record(cached, issue=issue)
        return None

    def _validator_cache_put(
        self,
        cache_key: str,
        val_data: Dict[str, Any],
        *,
        issue: Optional[Dict[str, Any]] = None,
    ) -> bool:
        self._require_current_inputs()
        cache_record = self._build_validator_cache_record(val_data, issue=issue)
        if (
            self._validator_result_cache_size <= 0
            or not self._validator_result_cache.enabled
            or not cache_key
            or not isinstance(val_data, dict)
            or not self._validator_result_is_cacheable(cache_record)
        ):
            return False
        self._validator_result_cache.put(cache_key, cache_record)
        saver = getattr(self.snapshot_store, "save_validation_result", None)
        if not callable(saver):
            return True
        try:
            saver(
                cache_key,
                cache_record,
                protocol=self._VALIDATION_CACHE_PROTOCOL,
                candidate_schema_version=CANDIDATE_SCHEMA_VERSION,
                environment_fingerprint=self._validation_environment_fingerprint,
                max_entries=max(1, self._validator_result_cache_size * 2),
            )
        except Exception:
            logger.exception(
                "Persistent validation cache write failed for %s.",
                cache_key,
            )
        return True

    @classmethod
    def _validator_result_is_cacheable(cls, val_data: Dict[str, Any]) -> bool:
        if str(val_data.get("schema_version") or "") == cls._VALIDATION_CACHE_RECORD_SCHEMA:
            inner = val_data.get("result")
            return isinstance(inner, dict) and cls._validator_result_is_cacheable(inner)
        if str(val_data.get("schema_version") or "") != VALIDATOR_RESULT_VERSION:
            return True
        # A V3 terminal is authoritative only together with the cited
        # tool-backed fact records attached to the issue.  The legacy result
        # cache stores only ValidatorResult, so caching it would drop the
        # promotion evidence on replay.
        if str(val_data.get("pass") or "") == "investigation_synthesis":
            return False
        stop_reason = str(val_data.get("stop_reason") or "").strip().lower()
        return stop_reason not in cls._TRANSIENT_VALIDATOR_STOP_REASONS

    @classmethod
    def _build_validator_cache_record(
        cls,
        val_data: Dict[str, Any],
        *,
        issue: Optional[Mapping[str, Any]],
    ) -> Dict[str, Any]:
        if str(val_data.get("schema_version") or "") != VALIDATOR_RESULT_VERSION or issue is None:
            return deepcopy(val_data)
        trail = issue.get("validator_audit_trail")
        return {
            "schema_version": cls._VALIDATION_CACHE_RECORD_SCHEMA,
            "result": deepcopy(val_data),
            "validator_audit_trail": deepcopy(trail if isinstance(trail, list) else []),
        }

    @classmethod
    def _restore_validator_cache_record(
        cls,
        cached: Optional[Mapping[str, Any]],
        *,
        issue: Optional[Dict[str, Any]],
    ) -> Optional[Dict[str, Any]]:
        if not isinstance(cached, Mapping):
            return None
        if str(cached.get("schema_version") or "") != cls._VALIDATION_CACHE_RECORD_SCHEMA:
            return deepcopy(dict(cached))
        result = cached.get("result")
        if not isinstance(result, Mapping):
            return None
        if issue is not None:
            trail = cached.get("validator_audit_trail")
            issue["validator_audit_trail"] = deepcopy(trail if isinstance(trail, list) else [])
            issue["validator_cache_replayed"] = True
        return deepcopy(dict(result))

    def _validation_cache_wait_seconds(self) -> Optional[float]:
        analysis_cfg = getattr(self.config, "analysis", None)
        raw = getattr(analysis_cfg, "validation_deadline_seconds", 600)
        if raw is None:
            return None
        try:
            return max(1.0, float(raw))
        except (TypeError, ValueError):
            return 600.0

    @staticmethod
    def _project_knowledge_cache_identity(pack: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        knowledge = _as_dict(pack.get("project_knowledge"))
        if not knowledge:
            # Preserve the pre-Wiki cache branch exactly when mode is off or
            # shadow context was intentionally not injected.
            return None
        selection = _as_dict(knowledge.get("selection"))
        return {
            "schema_version": knowledge.get("schema_version"),
            "resolution_mode": knowledge.get("resolution_mode"),
            "wiki_revision_id": knowledge.get("wiki_revision_id"),
            **({"tool_revision_id": pack["project_knowledge_tool_revision_id"]} if pack.get("project_knowledge_tool_revision_id") else {}),
            "source_manifest_digest": knowledge.get("source_manifest_digest"),
            "context_digest": knowledge.get("context_digest"),
            "ranking_version": selection.get("ranking_version"),
        }

    def _validator_cache_key(self, item: _PreparedValidation) -> str:
        if (
            (self._review_enabled() and not self._fast_review_cache_enabled())
            or self._validator_result_cache_size <= 0
            or not self._validator_result_cache.enabled
        ):
            # Balanced/deep review receipts and investigation deltas remain
            # candidate-bound. Fast v3 uses the audit-preserving envelope.
            return ""
        issue = item.raw_issue
        if issue.get("prior_human_rejection") or _as_dict(issue.get("_review_memory_injected")).get("hints"):
            # A review check is bound to the evidence and hints sent for this decision.
            return ""
        if issue.get("validation_mirror_source"):
            # A single-candidate cache receipt does not cover the combined evidence.
            return ""
        prepared_pack = getattr(item, "evidence_pack", None)
        pack = (
            prepared_pack
            if isinstance(prepared_pack, dict)
            else _as_dict(issue.get("evidence_pack"))
        )
        # Display IDs (for example ISSUE_1) are presentation-only and may
        # collide across entries.  Only the content-derived v3 identity can be
        # used directly; otherwise build the key from structured evidence.
        stable_id = issue.get("candidate_uid") or pack.get("candidate_uid")
        validation_cluster_uid = issue.get("validation_cluster_uid") or pack.get(
            "validation_cluster_uid"
        )
        project_knowledge_identity = self._project_knowledge_cache_identity(pack)
        review_memory_identity = self._review_memory_cache_identity()
        # v3's cluster identity already includes the project revision, root
        # cause, decision-changing code/evidence, and validator contract.
        # Adding occurrence-local function/location/source fields here defeats
        # cross-entry in-flight coalescing and revalidates the same obligation.
        if validation_cluster_uid:
            payload = {
                "protocol": self._VALIDATION_CACHE_PROTOCOL,
                "decision_context_version": DECISION_CONTEXT_VERSION,
                "environment": self._validation_environment_fingerprint,
                "validation_cluster_uid": validation_cluster_uid,
                "build_context_id": issue_build_context_id(issue),
                "obligation_binding_uid": issue.get("obligation_binding_uid"),
            }
            if issue.get("protocol_assessment"):
                payload["protocol_assessment"] = self._stable_hash(issue["protocol_assessment"])
            if project_knowledge_identity is not None:
                payload["project_knowledge"] = project_knowledge_identity
            if review_memory_identity is not None:
                payload["review_memory"] = review_memory_identity
            stable = json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str)
            return hashlib.sha256(stable.encode("utf-8")).hexdigest()
        source_value = issue.get("source") or pack.get("source")
        sink_value = issue.get("sink") or pack.get("sink")
        resource_value = (
            issue.get("resource_signature")
            or issue.get("resource")
            or pack.get("resource_signature")
            or pack.get("resource")
            or issue.get("defect_class")
            or issue.get("category")
            or pack.get("defect_class")
        )
        if not stable_id and not validation_cluster_uid:
            source_text = self._cache_component_text(source_value)
            sink_text = self._cache_component_text(sink_value)
            resource_text = self._cache_component_text(resource_value)
            if not (
                (source_text or sink_text)
                and resource_text
                and (issue.get("function") or item.issue_func)
                and (issue.get("defect_class") or issue.get("category") or pack.get("defect_class"))
            ):
                return ""
        payload = {
            "protocol": self._VALIDATION_CACHE_PROTOCOL,
            "build_context_id": issue_build_context_id(issue),
            "semantic_contract_version": issue.get("semantic_contract_version")
            or pack.get("semantic_contract_version")
            or "",
            "evidence_slice_version": VALIDATOR_EVIDENCE_SLICE_V3,
            "decision_context_version": DECISION_CONTEXT_VERSION,
            "environment": self._validation_environment_fingerprint,
            "validation_cluster_uid": validation_cluster_uid,
            "candidate_uid": stable_id,
            "obligation_binding_uid": issue.get("obligation_binding_uid"),
            "category": issue.get("defect_class")
            or issue.get("category")
            or pack.get("defect_class"),
            "function": issue.get("function") or item.issue_func,
            "location": issue.get("location"),
            "source": source_value,
            "sink": sink_value,
            "resource": resource_value,
            "code_hash": self._stable_hash(getattr(item, "issue_code", "")),
            "decision_evidence_hash": (
                issue.get("decision_evidence_hash")
                or pack.get("decision_evidence_hash")
                or issue.get("evidence_hash")
                or pack.get("evidence_hash")
                or self._stable_hash(pack)
            ),
            "prompt_hash": issue.get("prompt_hash") or pack.get("prompt_hash"),
        }
        if issue.get("protocol_assessment"):
            payload["protocol_assessment"] = self._stable_hash(issue["protocol_assessment"])
        if project_knowledge_identity is not None:
            payload["project_knowledge"] = project_knowledge_identity
        if review_memory_identity is not None:
            payload["review_memory"] = review_memory_identity
        stable = json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str)
        return hashlib.sha256(stable.encode("utf-8")).hexdigest()

    def _fast_review_cache_enabled(self) -> bool:
        scan = getattr(self.config, "scan", None)
        mode = str(getattr(scan, "preset", "") or getattr(scan, "depth", "") or "").strip().lower()
        return mode == "fast"

    def _review_memory_store(self, project: Any, settings: Any) -> Any:
        from ...review_memory.store import ReviewMemoryStore

        key = (str(project.project_root), str(settings.state_dir))
        with self._review_init_lock:
            stores = getattr(self, "_review_memory_stores", None)
            if stores is None:
                stores = {}
                self._review_memory_stores = stores
            store = stores.get(key)
            if store is None:
                store = ReviewMemoryStore(project.project_root, settings.state_dir)
                stores[key] = store
            return store

    def _review_memory_advisory_patterns(
        self, project: Any, settings: Any, project_key: str
    ) -> tuple[Any, List[Dict[str, Any]], Dict[str, set[str]]]:
        from ...review_memory.matcher import pattern_tokens

        store = self._review_memory_store(project, settings)
        active = store.active_pointer()
        cache_key = (
            str(project.project_root),
            project_key,
            active.get("revision"),
            active.get("digest"),
        )
        with self._review_init_lock:
            cache = getattr(self, "_review_memory_advisory_cache", None)
            if cache is None:
                cache = {}
                self._review_memory_advisory_cache = cache
            cached = cache.get(cache_key)
            if cached is not None:
                return store, cached[0], cached[1]
        patterns = store.list_proposals(project_id=project_key, status="advisory")
        token_map = {
            str(pattern["pattern_id"]): pattern_tokens(pattern)
            for pattern in patterns
            if pattern.get("pattern_id")
        }
        with self._review_init_lock:
            cache = getattr(self, "_review_memory_advisory_cache", None)
            if cache is None:
                cache = {}
                self._review_memory_advisory_cache = cache
            if len(cache) >= 8:
                cache.clear()
            cache[cache_key] = (patterns, token_map)
        return store, patterns, token_map

    def _review_memory_cache_identity(self) -> Optional[Dict[str, Any]]:
        project = getattr(self.config, "project", None)
        settings = getattr(project, "review_memory", None)
        if project is None or settings is None or getattr(settings, "mode", "off") != "active":
            return None
        try:
            project_key = str(getattr(project, "project_id", "") or project.project_root)
            store = self._review_memory_store(project, settings)
            active = store.active_pointer()
            return {
                "schema_version": "zscope.validator-review-memory.v1",
                "project_id": project_key,
                "revision": active.get("revision"),
                "digest": active.get("digest"),
                "pattern_ids": active.get("pattern_ids", []),
            }
        except Exception:
            return {"schema_version": "zscope.validator-review-memory.v1", "unavailable": True}

    def _configured_entry_identity(self) -> str:
        project_cfg = getattr(self.config, "project", None)
        if project_cfg is None:
            return ""
        function_name = str(getattr(project_cfg, "entry_function", "") or "")
        if not function_name:
            return ""
        return FunctionEntry(
            function_name=function_name,
            file_path=str(getattr(project_cfg, "entry_file_path", "") or "") or None,
            signature=str(getattr(project_cfg, "entry_signature", "") or "") or None,
        ).identity_key(getattr(project_cfg, "project_root", None))

    def _validation_cache_size(self) -> int:
        analysis_cfg = getattr(self.config, "analysis", None)
        raw = getattr(analysis_cfg, "validation_cache_entries", self._DEFAULT_VALIDATION_CACHE_SIZE)
        if raw is None:
            return 0
        try:
            return max(0, int(raw))
        except (TypeError, ValueError):
            return self._DEFAULT_VALIDATION_CACHE_SIZE

    def _build_validation_environment_fingerprint(self) -> str:
        project_cfg = getattr(self.config, "project", None)
        project_root = Path(getattr(project_cfg, "project_root", ".") or ".")
        validator_cfg = next(
            (
                agent
                for agent in (getattr(project_cfg, "agents", None) or [])
                if getattr(agent, "name", "") == "validator_agent"
            ),
            None,
        )
        profiles = getattr(getattr(self.config, "scan", None), "llm_profiles", None)
        llm_ref = str(getattr(profiles, "validation", "") or "")
        if not llm_ref:
            llm_ref = str(getattr(validator_cfg, "llm_ref", "") or "default")
        client = self.llm_clients.get(llm_ref) or self.llm_clients.get("default")
        payload = {
            "protocol": self._VALIDATION_CACHE_PROTOCOL,
            "decision_context_version": DECISION_CONTEXT_VERSION,
            "instance_scope": {
                "build_context_id": self._scoped_build_id,
            },
            "project_root": project_root.resolve().as_posix(),
            "project_revision": self._project_revision(project_root),
            "index_epoch": self._index_epoch(),
            "validator_llm_ref": llm_ref,
            "v1_thinking": getattr(getattr(self.config, "analysis", None), "validation_v1_thinking_mode", "default"),
            "v3_selection": getattr(getattr(self.config, "analysis", None), "validation_v3_selection_policy", "all"),
            "llm_client": self._llm_identity(client),
            "validator_contract": getattr(validator_cfg, "contract", None),
            "validator_prompt_version": getattr(validator_cfg, "prompt_version", None),
            "tool_policy": self._tool_policy_identity(),
            "effective_rules_sha256": self._effective_rules_sha256(),
        }
        return self._stable_hash(payload)

    def checkpoint_model_identity(self) -> str:
        """Bind recovery to the effective Validator contract and model routes."""
        settings = next(
            (agent for agent in self.config.project.agents if agent.name == "validator_agent"),
            None,
        )
        client = self._validator_client(settings)
        return self._stable_hash({
            "validation_policy": VALIDATION_POLICY_VERSION,
            "validator_protocol": VALIDATOR_PROTOCOL_V3,
            "validator_result": VALIDATOR_RESULT_VERSION,
            "environment": self._validation_environment_fingerprint,
            "model": self._llm_identity(client),
            "routes": getattr(client, "base_urls", None) or getattr(client, "base_url", None),
            "context_window": getattr(client, "context_window", None),
            "model_context_windows": getattr(client, "model_context_windows", None),
            "enabled": self._validator_enabled(),
            "wiki_revision": getattr(self.project_knowledge_service, "revision_id", None),
            "review_memory": self._review_memory_cache_identity(),
        })

    def _effective_rules_sha256(self) -> str:
        provenance = getattr(self.config, "rule_catalog_provenance", None)
        if provenance is None:
            effective = getattr(self.config, "effective_rules", None)
            provenance = getattr(effective, "provenance", None)
        if isinstance(provenance, dict):
            return str(
                provenance.get("effective_sha256") or provenance.get("effective_rules_sha256") or ""
            )
        return str(
            getattr(provenance, "effective_sha256", "")
            or getattr(provenance, "effective_rules_sha256", "")
            or ""
        )

    def _index_epoch(self) -> Any:
        for name in (
            "knowledge_epoch",
            "index_epoch",
            "source_fingerprint",
            "revision",
        ):
            value = getattr(self.code_index, name, None)
            if callable(value):
                try:
                    value = value()
                except Exception:
                    value = None
            if value not in (None, ""):
                return value
        backend = getattr(self.code_index, "backend", None)
        return {
            "backend": type(backend).__name__ if backend is not None else "regex",
            "configured_backend": getattr(self.code_index, "backend_name", None),
        }

    def _tool_policy_identity(self) -> Dict[str, Any]:
        try:
            policy = self.tool_policy_for_agent("validator_agent")
        except Exception:
            policy = None
        if policy is None:
            return {}
        if hasattr(policy, "__dict__"):
            values: Dict[str, Any] = {}
            for name in (
                "allowed_tools",
                "ask_tools",
                "denied_tools",
                "allowed_resources",
                "ask_resources",
                "denied_resources",
                "allowed_prompts",
                "ask_prompts",
                "denied_prompts",
            ):
                value = getattr(policy, name, None)
                values[name] = None if value is None else sorted(str(item) for item in value)
            values["strict_schema"] = bool(getattr(policy, "strict_schema", False))
            values["pre_hooks"] = self._callable_policy_identities(
                getattr(policy, "pre_hooks", None)
            )
            values["post_hooks"] = self._callable_policy_identities(
                getattr(policy, "post_hooks", None)
            )
            audit_path = getattr(policy, "audit_log_path", None)
            values["audit_log_path"] = (
                Path(str(audit_path)).as_posix() if audit_path not in (None, "") else None
            )
            return {"type": type(policy).__name__, "values": values}
        return {"type": type(policy).__name__, "value": str(policy)}

    @staticmethod
    def _callable_policy_identities(values: Any) -> List[str]:
        identities: List[str] = []
        for value in values or []:
            module = str(getattr(value, "__module__", "") or "")
            qualname = str(
                getattr(value, "__qualname__", "")
                or getattr(value, "__name__", "")
                or type(value).__qualname__
            )
            identities.append(f"{module}.{qualname}".strip("."))
        return identities

    @staticmethod
    def _llm_identity(client: Any) -> Dict[str, Any]:
        if client is None:
            return {}
        identity: Dict[str, Any] = {"type": type(client).__name__}
        for name in ("models", "model", "supports_structured_output", "max_tokens"):
            value = getattr(client, name, None)
            if value not in (None, ""):
                identity[name] = value
        return identity

    @staticmethod
    def _project_revision(project_root: Path) -> str:
        """Read the worktree revision without invoking git for every candidate."""
        git_dir = project_root / ".git"
        try:
            if git_dir.is_file():
                marker = git_dir.read_text(encoding="utf-8", errors="replace").strip()
                if marker.lower().startswith("gitdir:"):
                    candidate = Path(marker.split(":", 1)[1].strip())
                    git_dir = candidate if candidate.is_absolute() else (project_root / candidate)
            head = (git_dir / "HEAD").read_text(encoding="utf-8", errors="replace").strip()
            if head.startswith("ref:"):
                ref_path = git_dir / head.split(":", 1)[1].strip()
                return ref_path.read_text(encoding="utf-8", errors="replace").strip()
            return head
        except OSError:
            return ""

    @staticmethod
    def _stable_hash(value: Any) -> str:
        stable = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
        return hashlib.sha256(stable.encode("utf-8")).hexdigest()

    @staticmethod
    def _cache_component_text(value: Any) -> str:
        if isinstance(value, dict):
            return " ".join(
                ValidationRunner._cache_component_text(item) for item in value.values()
            ).strip()
        if isinstance(value, list):
            return " ".join(ValidationRunner._cache_component_text(item) for item in value).strip()
        if value is None:
            return ""
        return str(value).strip()

    def _close_thread_llm_sessions(self) -> None:
        seen: set[int] = set()
        for client in self.llm_clients.values():
            client_id = id(client)
            if client_id in seen:
                continue
            seen.add(client_id)
            close_thread_session = getattr(client, "close_thread_session", None)
            if callable(close_thread_session):
                close_thread_session()

    def _apply_validation_worker_result(
        self,
        state: Dict[str, Any],
        result: _ValidationWorkerResult,
    ) -> None:
        self._require_current_inputs()
        self._accumulate_token_metadata(state, result.metadata)
        raw_issue = result.raw_issue
        checkpoint_stats = state.get("_validation_checkpoint_stats")
        if checkpoint_stats is not None:
            checkpoint_stats.setdefault(id(raw_issue), {}).update(result.metadata)
        from .protocol_assessment import feedback_changed

        if feedback_changed(raw_issue):
            self._refresh_protocol_assessment(raw_issue)
        if not result.success:
            raw_issue["validator_validated"] = False
            self._handle_validation_failure(state, raw_issue, result.issue_func, result.error)
            self._update_candidate_ledger(state, raw_issue)
            release_issue_dynamic_reproduction_authority(raw_issue)
            return

        raw_issue["validation_attempted"] = True
        raw_issue["validator_validated"] = True
        val_data = self._context_checked_result(raw_issue, result.val_data)
        if self._review_enabled():
            raw_issue["review_latest_result"] = deepcopy(val_data)
        self._attach_validator_missing_fact_request(raw_issue, val_data)
        verdict = validation_verdict(val_data)
        raw_issue["model_verdict"] = verdict
        raw_issue["validator_result_pass"] = str(val_data.get("pass") or "initial")
        if str(val_data.get("schema_version") or "") == VALIDATOR_RESULT_VERSION:
            raw_issue["validator_stop_reason"] = str(val_data.get("stop_reason") or "")
        score_data = self.validation_pipeline.score_components(raw_issue, val_data)
        outcome = self.validation_pipeline.apply_validator_result(
            raw_issue,
            val_data,
            verdict=verdict,
            score_data=score_data,
        )
        if (
            outcome.memory_status == "needs_review"
            and str(val_data.get("schema_version") or "") != "zscope.validator-result.v3"
        ):
            completion = self._evidence_completion_queue.complete(
                raw_issue,
                validator_data={**val_data, "verdict": verdict},
                validation_evidence=result.evidence_pack,
            )
            if completion is not None:
                state.setdefault("evidence_completion_requests", []).append(
                    {
                        "validation_cluster_uid": completion.validation_cluster_uid,
                        "missing_fact": completion.missing_fact,
                        "reason": completion.reason,
                        "status": raw_issue.get("evidence_completion_status"),
                    }
                )
                # Legacy v2 replay compatibility. New v3 sessions resolve a
                # typed fact and, when it adds partial evidence, run V2 before
                # reaching this policy layer.
                if raw_issue.get("evidence_completion_status") == "completed":
                    outcome = self.validation_pipeline.apply_validator_result(
                        raw_issue,
                        val_data,
                        verdict=verdict,
                        score_data=score_data,
                    )
        if (
            outcome.memory_status == "needs_review"
            and self._should_attempt_post_validation_reproduction(raw_issue)
        ):
            self._attempt_dynamic_reproduction(raw_issue)
            if deterministic_decision_proof(raw_issue, outcome="confirm") is not None:
                outcome = self.validation_pipeline.apply_validator_result(
                    raw_issue,
                    val_data,
                    verdict=verdict,
                    score_data=score_data,
                )
        raw_issue["policy_disposition"] = str(
            raw_issue.get("candidate_disposition") or outcome.memory_status or "needs_review"
        )
        if val_data.get("pass") == "evidence_recheck" and not raw_issue.get("validator_v3_entered"):
            for stage in raw_issue.get("validator_pass_history") or ():
                if stage.get("pass") == "evidence_recheck":
                    stage["next_transition"] = "V2->terminal:" + raw_issue["policy_disposition"]
        self._record_validator_policy_audit(raw_issue, val_data)
        self._record_validator_attribution(raw_issue, val_data, outcome)
        self._require_current_inputs()
        if outcome.report_bucket:
            state.setdefault(outcome.report_bucket, []).append(raw_issue)
        if outcome.report_bucket == "suppressed":
            self._record_review_memory_match(state, raw_issue)
        if outcome.memory_status:
            self.remember_validation_result(raw_issue, outcome.memory_status)
        self._update_candidate_ledger(state, raw_issue)
        self._log_validation_outcome(raw_issue, val_data, verdict, outcome.final_score)
        # Every consumer of this candidate's confirmation capability (the
        # deterministic pre-pass and the validator-result adjudication above) has
        # run, so the plan-scoped authority is released with the candidate.
        release_issue_dynamic_reproduction_authority(raw_issue)

    @staticmethod
    def _context_checked_result(issue: Dict[str, Any], result: Dict[str, Any]) -> Dict[str, Any]:
        critical_omissions = issue.get("validator_decision_critical_omissions")
        if not isinstance(critical_omissions, list):
            critical_omissions = []
        if (
            critical_omissions
            and issue.get("decision_fact_coverage") != "complete"
            and not _as_dict(issue.get("v3_evidence_closure")).get("complete")
        ):
            issue.setdefault("model_verdict_before_context_check", validation_verdict(result))
            issue["validation_context_incomplete"] = True
            return {**result, "verdict": "uncertain"}
        issue.pop("validation_context_incomplete", None)
        return result

    @staticmethod
    def _evidence_completeness_from_issue(issue: Dict[str, Any]) -> str:
        """Derive the report-level ``evidence_completeness`` signal.

        The scan-time envelope can only emit ``unknown`` because validation
        has not run yet.  Once the fact slice and completion outcome exist,
        the field carries the real coverage so downstream metrics stop
        reading a constant (plan Phase 2.2 production-chain fix).
        """

        if issue.get("validation_context_incomplete"):
            return "partial"
        coverage = str(issue.get("decision_fact_coverage") or "").strip().lower()
        if coverage in {"complete", "partial"}:
            return coverage
        status = str(issue.get("evidence_completion_status") or "").strip().lower()
        if status in {"resolved", "completed", "completed_with_proof"}:
            return "complete"
        if status in {"not_found", "proven_absent", "completed_partial"}:
            return "partial"
        return "unknown"

    @staticmethod
    def _record_validator_attribution(
        issue: Dict[str, Any],
        val_data: Dict[str, Any],
        outcome: ValidationOutcome,
    ) -> None:
        attribution = issue.get("attribution")
        if not isinstance(attribution, dict):
            attribution = {
                "schema_version": "zscope.finding-attribution.v1",
                "discovered_by": [],
                "discovery_details": [],
            }
            issue["attribution"] = attribution
        policy_disposition = str(
            issue.get("candidate_disposition") or outcome.memory_status or "needs_review"
        )
        if (
            issue.get("decision_proof") and issue.get("proof_coverage") == "complete"
        ) or policy_disposition == "rejected_with_proof":
            attribution["decided_by"] = "deterministic_proof"
        elif policy_disposition in {"confirmed", "validated", "rejected_with_evidence"}:
            attribution["decided_by"] = "validator_llm"
        else:
            # A model attempt is not itself a final decision.  In particular,
            # rejected/uncertain output without a deterministic contradiction
            # remains an unresolved, user-visible review obligation.
            attribution["decided_by"] = "unresolved"
        result_pass = str(val_data.get("pass") or "initial")
        attribution["decision_level"] = {
            "initial": "V1",
            "evidence_recheck": "V2",
            "investigation_synthesis": "V3",
        }.get(result_pass, "V1")
        if attribution["decided_by"] == "deterministic_proof":
            attribution["decision_level"] = "V0"
        # Escalation-rung observability: record the confirmation path for
        # confirmed findings (historical plan Phase 5:
        # docs/archive/design-plans/balanced_confirmed_tp_plan.md).  Unset
        # for everything else so ``confirmed_via`` stays a confirmed-only key.
        if policy_disposition in {"confirmed", "validated"}:
            if attribution["decided_by"] == "deterministic_proof":
                confirmed_via = "deterministic_proof"
            elif str(issue.get("promotion_reason") or "") == "model_high_confidence_confirmation":
                confirmed_via = "high_confidence_band"
            else:
                confirmed_via = "validator_model"
            issue["confirmed_via"] = confirmed_via
            attribution["confirmed_via"] = confirmed_via
        issue["validator_policy_outcome"] = {
            "model_verdict": validation_verdict(val_data),
            "policy_disposition": policy_disposition,
            "decision_level": attribution["decision_level"],
        }
        issue["evidence_completeness"] = ValidationRunner._evidence_completeness_from_issue(issue)

    @staticmethod
    def _attach_validator_missing_fact_request(
        issue: Dict[str, Any],
        val_data: Dict[str, Any],
    ) -> None:
        request = val_data.get("missing_fact_request")
        if not isinstance(request, dict):
            return
        fact_kind = str(request.get("fact_kind") or "").strip().lower()
        if fact_kind not in VALIDATOR_MISSING_FACT_KINDS:
            issue["validator_missing_fact_request_rejected"] = "unsupported_fact_kind"
            return
        existing = issue.get("missing_fact_kinds")
        values = [str(value) for value in existing] if isinstance(existing, list) else []
        if fact_kind not in values:
            values.append(fact_kind)
        issue["missing_fact_kinds"] = values
        issue["validator_missing_fact_request"] = {
            "fact_kind": fact_kind,
            "subject_uid": str(request.get("subject_uid") or ""),
            "function_uid": str(request.get("function_uid") or ""),
            "reason": str(request.get("reason") or ""),
        }

    def _update_candidate_ledger(
        self,
        state: Dict[str, Any],
        issue: Dict[str, Any],
    ) -> None:
        self._require_current_inputs()
        ledger = state.get("candidate_ledger")
        marker = getattr(ledger, "mark_issue_terminal", None)
        if not callable(marker):
            return
        disposition = str(issue.get("candidate_disposition") or "needs_review").lower()
        status = str(issue.get("validation_status") or issue.get("status") or disposition).lower()
        marker(issue, disposition=disposition, status=status)

    def _normalize_worker_response(
        self,
        item: _PreparedValidation,
        validator_agent: Any,
        val_data: Dict[str, Any],
        token_metadata: Dict[str, Any],
    ) -> Dict[str, Any]:
        if (
            is_entry_root_dead_code_rejection(val_data, item.evidence_pack)
            and not self._validator_evidence_slice_enabled()
        ):
            val_data = self._retry_entry_root_rejection_for_worker(
                item,
                validator_agent,
                val_data,
                token_metadata,
            )
        return val_data

    @staticmethod
    def _terminal_uncertain_v3_result(
        item: _PreparedValidation,
        prior: Dict[str, Any],
        *,
        validation_pass: str,
        stop_reason: str,
        reasoning: str,
    ) -> Dict[str, Any]:
        """Create one schema-valid runtime terminal without model coercions."""

        def identity(*values: Any, fallback: str) -> str:
            for value in values:
                if isinstance(value, str) and value.strip():
                    return value.strip()
            return fallback

        def evidence(field: str, *, limit: int, max_length: int) -> tuple[str, ...]:
            raw = prior.get(field)
            if not isinstance(raw, list):
                return ()
            result: list[str] = []
            for value in raw:
                if not isinstance(value, str) or not value.strip() or len(value) > max_length:
                    continue
                result.append(value.strip())
                if len(result) >= limit:
                    break
            return tuple(result)

        candidate_uid = identity(
            prior.get("candidate_uid"),
            item.raw_issue.get("candidate_uid"),
            item.raw_issue.get("candidate_id"),
            item.raw_issue.get("id"),
            fallback="unknown-candidate",
        )
        cluster_uid = identity(
            prior.get("validation_cluster_uid"),
            item.raw_issue.get("validation_cluster_uid"),
            fallback=f"validation:{candidate_uid}",
        )
        return ValidatorResultV3(
            candidate_uid=candidate_uid,
            validation_cluster_uid=cluster_uid,
            validation_pass=validation_pass,
            verdict="uncertain",
            reasoning=(reasoning.strip() or "Validator 在形成最终决策前已停止。")[:4000],
            positive_evidence=evidence("positive_evidence", limit=12, max_length=1000),
            negative_evidence=evidence("negative_evidence", limit=12, max_length=1000),
            evidence_refs=evidence("evidence_refs", limit=32, max_length=512),
            blocking_negative_evidence=(prior.get("blocking_negative_evidence") is True),
            missing_fact_request=None,
            stop_reason=stop_reason,
        ).to_dict()

    @timed("validation_v2_s")
    def _run_v3_evidence_recheck(
        self,
        item: _PreparedValidation,
        validator_agent: Any,
        val_data: Dict[str, Any],
        token_metadata: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Resolve all obligation facts and run at most one stateless V2."""

        if str(val_data.get("schema_version") or "") != "zscope.validator-result.v3":
            return val_data
        item.raw_issue.setdefault("validator_pass_history", []).append(
            {
                "pass": str(val_data.get("pass") or "initial"),
                "verdict": validation_verdict(val_data),
                "stop_reason": str(val_data.get("stop_reason") or ""),
            }
        )
        depth = self._scan_depth()
        if depth in {"balanced", "deep"}:
            revised = self._balanced_indexed_recheck(item, validator_agent, val_data, token_metadata)
            if revised is not None:
                return revised
        pre_llm_resolution = item.raw_issue.get("validator_pre_llm_fact_resolution")
        if (
            item.raw_issue.get("validator_pre_llm_fact_resolution_done") is True
            and isinstance(pre_llm_resolution, Mapping)
            and (
                not isinstance(val_data.get("missing_fact_request"), Mapping)
                or any(
                    row.get("fact_kind") == val_data["missing_fact_request"].get("fact_kind")
                    for row in pre_llm_resolution.get("statuses", ())
                    if isinstance(row, Mapping)
                )
            )
        ):
            # V3 resolves every candidate-scoped deterministic provider before
            # the model is invoked and includes any resulting delta in that
            # same request.  Re-running the identical providers here can only
            # manufacture ``duplicate_fact_request`` and, historically, could
            # replace a schema-valid verified/rejected terminal with a generic
            # uncertain result.  Preserve the model's raw terminal and expose
            # the already completed provider batch as the fact-resolution
            # audit record instead.
            statuses = [
                str(value.get("status") or "")
                for value in pre_llm_resolution.get("statuses") or []
                if isinstance(value, Mapping)
            ]
            item.raw_issue["validator_fact_resolution"] = {
                "fact_kinds": [
                    str(value.get("fact_kind") or "")
                    for value in pre_llm_resolution.get("statuses") or []
                    if isinstance(value, Mapping) and str(value.get("fact_kind") or "")
                ],
                "statuses": statuses,
                "status": str(item.raw_issue.get("evidence_completion_status") or "not_applicable"),
                "evidence_delta_hash": str(pre_llm_resolution.get("evidence_delta_hash") or ""),
                "proof_added": bool(pre_llm_resolution.get("proof_added")),
                "phase": "pre_llm",
            }
            if isinstance(val_data.get("missing_fact_request"), Mapping):
                request_kind = val_data["missing_fact_request"].get("fact_kind")
                prior_status = next(
                    (
                        r["status"]
                        for r in pre_llm_resolution.get("statuses", ())
                        if isinstance(r, Mapping) and r.get("fact_kind") == request_kind
                    ),
                    "",
                )
                stop = {
                    "failed": "fact_timeout",
                    "unsupported": "unsupported_fact",
                    "proven_absent": "unsupported_fact",
                    "not_found": "no_evidence_gain",
                }.get(prior_status)
                if stop:
                    item.raw_issue["validator_v2_stop_reason"] = stop
                    return {**val_data, "stop_reason": stop, "missing_fact_request": None}
            return val_data
        try:
            batch = self._evidence_completion_queue.resolve_required_facts(
                item.raw_issue,
                validator_data=val_data,
                validation_evidence=item.evidence_pack,
            )
        except Exception as exc:
            logger.warning(
                "Required fact resolution failed for candidate %s: %s",
                item.raw_issue.get("candidate_uid") or item.raw_issue.get("id"),
                exc,
            )
            item.raw_issue["validator_fact_resolution"] = {
                "status": "failed",
                "error": f"{type(exc).__name__}: {exc}"[:500],
            }
            item.raw_issue["validator_v2_stop_reason"] = "unsupported_fact"
            return self._terminal_from_prior_for_v3(
                item,
                val_data,
                stop_reason="unsupported_fact",
                reasoning="所需的确定性事实提供方执行失败。",
            )

        statuses = [value.status for value in batch.resolutions]
        item.raw_issue["validator_fact_resolution"] = {
            "fact_kinds": [value.fact_kind for value in batch.resolutions],
            "statuses": statuses,
            "status": str(item.raw_issue.get("evidence_completion_status") or "not_applicable"),
            "evidence_delta_hash": batch.evidence_delta_hash,
            "proof_added": batch.proof_added,
        }
        token_metadata["validator_fact_resolution_count"] = int(
            token_metadata.get("validator_fact_resolution_count", 0) or 0
        ) + len(batch.resolutions)
        if batch.proof_added:
            token_metadata["validator_fact_resolution_proof_count"] = (
                int(token_metadata.get("validator_fact_resolution_proof_count", 0) or 0) + 1
            )
            item.raw_issue["validator_v2_stop_reason"] = "decision_complete"
            return self._terminal_from_prior_for_v3(
                item,
                val_data,
                stop_reason="decision_complete",
                reasoning=("必需的事实消解已产出完整的确定性证明；最终处置由策略层决定。"),
            )

        if "proven_absent" in statuses:
            item.raw_issue["validator_v2_stop_reason"] = "unsupported_fact"
            return self._terminal_from_prior_for_v3(
                item,
                val_data,
                stop_reason="unsupported_fact",
                reasoning="确定性提供方已证明决策关键事实不存在，义务保持待复核。",
            )

        if not batch.has_evidence_delta:
            completion_error = str(item.raw_issue.get("evidence_completion_error") or "")
            if completion_error == "duplicate_request":
                stop_reason = "duplicate_fact_request"
            elif "unsupported" in statuses:
                stop_reason = "unsupported_fact"
            elif "failed" in statuses:
                stop_reason = "fact_timeout"
            elif "not_found" in statuses:
                stop_reason = "no_evidence_gain"
            else:
                stop_reason = "unsupported_fact"
            item.raw_issue["validator_v2_stop_reason"] = stop_reason
            return self._terminal_from_prior_for_v3(
                item,
                val_data,
                stop_reason=stop_reason,
                reasoning={
                    "fact_timeout": "所需的确定性事实提供方执行超时。",
                    "duplicate_fact_request": "同一决策事实请求已完成过消解。",
                    "unsupported_fact": "所需的确定性事实提供方不可用。",
                    "no_evidence_gain": "局部查询未找到新证据，相关事实仍待核实。",
                }.get(stop_reason, "事实消解未形成可用的确定性证据。"),
            )

        if depth in {"balanced", "deep", "fast"}:
            return val_data
        previous_hashes = item.raw_issue.setdefault("validator_evidence_delta_hashes", [])
        if not isinstance(previous_hashes, list):
            previous_hashes = []
            item.raw_issue["validator_evidence_delta_hashes"] = previous_hashes
        if batch.evidence_delta_hash in previous_hashes:
            item.raw_issue["validator_v2_stop_reason"] = "duplicate_fact_request"
            return self._terminal_from_prior_for_v3(
                item,
                val_data,
                stop_reason="duplicate_fact_request",
                reasoning="已消解的事实集合此前已完成评估。",
            )
        previous_hashes.append(batch.evidence_delta_hash)
        return self._invoke_evidence_recheck(item, validator_agent, val_data, token_metadata,
                                             batch.evidence_delta, batch.evidence_delta_hash)

    def _balanced_indexed_recheck(
        self, item: _PreparedValidation, validator_agent: Any, val_data: Dict[str, Any],
        token_metadata: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        if (not item.allow_v3 or val_data.get("pass", "initial") != "initial"
                or validation_verdict(val_data) != "uncertain" or item.raw_issue.get("validator_indexed_delta")):
            return None
        request = _as_dict(val_data.get("missing_fact_request"))
        fact_slice = _as_dict(item.raw_issue.get("decision_fact_slice"))
        missing = item.raw_issue.get("missing_fact_kinds") or fact_slice.get("missing_fact_kinds") or []
        kinds = [request["fact_kind"]] if request.get("fact_kind") else missing
        allowed = self._evidence_completion_queue.allowed_missing_fact_kinds(item.raw_issue)
        catalog = _as_dict(item.raw_issue.get("validator_evidence_ref_catalog"))
        known = set(catalog) | set(fact_slice.get("fact_uids") or [])
        for kind in kinds:
            if kind not in TARGETED_KINDS or kind not in allowed:
                continue
            facts = [f for f in indexed_facts(item.raw_issue, self.code_index, kind) if f["fact_uid"] not in known]
            if facts:
                break
        else:
            return None
        self._evidence_completion_queue.bind_indexed_facts(item.raw_issue, facts)
        delta = {"fact_kinds": [kind], "facts": [indexed_ref(f) for f in facts]}
        item.raw_issue["validator_indexed_delta"] = delta
        return self._invoke_evidence_recheck(item, validator_agent, val_data, token_metadata, delta,
                                             hashlib.sha256(json.dumps(delta, sort_keys=True).encode()).hexdigest())

    def _invoke_evidence_recheck(
        self, item: _PreparedValidation, validator_agent: Any, val_data: Dict[str, Any],
        token_metadata: Dict[str, Any], delta: Dict[str, Any], delta_hash: str,
    ) -> Dict[str, Any]:
        self._require_current_inputs()
        history = {"pass": "evidence_recheck", "transition": "V1->V2", "evidence_delta_hash": delta_hash,
                   "fact_kinds": delta.get("fact_kinds", [])}
        item.raw_issue.setdefault("validator_pass_history", []).append(history)
        token_metadata["validator_evidence_recheck_count"] = int(
            token_metadata.get("validator_evidence_recheck_count", 0) or 0
        ) + 1
        response = validator_agent.run(
            self._validator_input(
                item.raw_issue,
                item.issue_code,
                item.evidence_pack,
                validation_pass="evidence_recheck",
                evidence_delta=delta,
            )
        )
        self._require_current_inputs()
        response_metadata = getattr(response, "metadata", {}) or {}
        self._record_validator_protocol_audit(
            item.raw_issue,
            response_metadata,
            validation_pass="evidence_recheck",
        )
        self._merge_response_metadata(token_metadata, response_metadata)
        if not response.success or not isinstance(response.data, dict):
            item.raw_issue["validator_v2_stop_reason"] = "no_evidence_gain"
            history.update(verdict="uncertain", stop_reason="no_evidence_gain")
            if response.error:
                item.raw_issue["validator_v2_error"] = str(response.error)[:500]
            return self._terminal_from_prior_for_v3(
                item,
                val_data,
                validation_pass="evidence_recheck",
                stop_reason="no_evidence_gain",
                reasoning="V2 证据复检未能产出有效决策。",
            )
        revised = dict(response.data)
        if (str(revised.get("schema_version") or "") != "zscope.validator-result.v3"
                or revised.get("pass") != "evidence_recheck"):
            item.raw_issue["validator_v2_stop_reason"] = "malformed_output"
            history.update(verdict="uncertain", stop_reason="malformed_output")
            return self._terminal_from_prior_for_v3(
                item,
                val_data,
                validation_pass="evidence_recheck",
                stop_reason="malformed_output",
                reasoning="V2 证据复检返回了非 v3 格式的结果。",
            )
        history.update(verdict=validation_verdict(revised), stop_reason=str(revised.get("stop_reason") or ""))
        if self._scan_depth() in {"balanced", "deep"}:
            from .claims import replay_local_semantic_counter_claim, replay_positive_claim

            if validation_verdict(revised) == "verified" and replay_positive_claim(item.raw_issue, revised).accepted:
                return revised
            if validation_verdict(revised) == "rejected" and replay_local_semantic_counter_claim(item.raw_issue, revised).accepted:
                return revised
            return self._terminal_uncertain_v3_result(
                item, revised, validation_pass="evidence_recheck", stop_reason="no_evidence_gain",
                reasoning="定向补证未闭合当前规则义务，交给完整调查。",
            )
        return revised

    def _terminal_from_prior_for_v3(
        self,
        item: _PreparedValidation,
        prior: Dict[str, Any],
        *,
        stop_reason: str,
        reasoning: str,
        validation_pass: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Retain a terminal V1 verdict while making unresolved work explicit."""

        verdict = validation_verdict(prior)
        if verdict in {"verified", "rejected"}:
            revised = dict(prior)
            revised["stop_reason"] = stop_reason
            revised["reasoning"] = reasoning[:4000]
            revised["missing_fact_request"] = None
            if validation_pass is not None:
                revised["pass"] = validation_pass
            return revised
        return self._terminal_uncertain_v3_result(
            item,
            prior,
            validation_pass=validation_pass or str(prior.get("pass") or "initial"),
            stop_reason=stop_reason,
            reasoning=reasoning,
        )

    def _run_v3_targeted_investigation(
        self,
        item: _PreparedValidation,
        validator_agent: Any,
        val_data: Dict[str, Any],
        token_metadata: Dict[str, Any],
    ) -> Dict[str, Any]:
        if (
            not item.allow_v3
            or str(val_data.get("schema_version") or "") != "zscope.validator-result.v3"
            or not self._model_result_requires_review(item, val_data)
        ):
            return val_data
        investigate = getattr(validator_agent, "investigate", None)
        if not callable(investigate):
            return val_data
        if self._scan_depth() in {"balanced", "deep"}:
            disputed = (_as_dict(item.raw_issue.get("cheap_validation")).get("verdict") == "rejected"
                        or validation_verdict(val_data) == "rejected")
            item = self._enable_investigation(item, disputed=disputed)
        item.raw_issue["validator_v3_entered"] = True
        for stage in item.raw_issue.get("validator_pass_history") or ():
            if stage.get("pass") == "evidence_recheck":
                stage["next_transition"] = "V2->V3"
        followup = ""
        if self._scan_depth() in {"balanced", "deep"}:
            followup = self._evidence_completion_queue.balanced_followup_kind(item.raw_issue)
        request = _as_dict(val_data.get("missing_fact_request"))
        if followup and request.get("fact_kind") == followup:
            self._attach_validator_missing_fact_request(item.raw_issue, val_data)
        evidence_delta = {
            "prior_passes": list(item.raw_issue.get("validator_pass_history") or []),
            "fact_resolution": item.raw_issue.get("validator_fact_resolution") or {},
        }
        scope_facts = item.raw_issue.get("object_access_evidence") or []
        local_facts = (indexed_facts(item.raw_issue, self.code_index, "local_premise")
                       if requires_object_scope(item.raw_issue) else [])
        self._evidence_completion_queue.bind_indexed_facts(item.raw_issue, [*scope_facts, *local_facts])
        delta = item.raw_issue.get("validator_indexed_delta") or {}
        indexed = [*(delta.get("facts") or []), *scope_facts, *local_facts]
        refs = {fact["fact_uid"]: indexed_ref(fact) for fact in indexed}
        if refs:
            evidence_delta["facts"] = list(refs.values())
        if followup:
            context = self._evidence_completion_queue.balanced_followup_context(
                item.raw_issue, self.code_index, followup
            )
            if context:
                evidence_delta["balanced_followup_context"] = context
        # Rebuild the pass projection so V3 sees any V2 fact delta/proofs but
        # not the model's hidden reasoning history.
        investigation_input = self._validator_input(
            item.raw_issue,
            item.issue_code,
            item.evidence_pack,
            validation_pass="investigation_synthesis",
            evidence_delta=evidence_delta,
        )
        investigation_input["v3_soft_token_budget"] = item.v3_soft_tokens
        investigation_input["required_investigation_fact_kinds"] = sorted(
            self._v3_required_fact_kinds(item.raw_issue)
        )
        if followup:
            investigation_input["balanced_followup_kind"] = followup
        investigation_input["autonomous_validation"] = self._scan_depth() in {"balanced", "deep"}
        investigation_input["candidate_build_context_id"] = issue_build_context_id(item.raw_issue)
        investigation_input["candidate_subject_uid"] = str(
            _as_dict(item.raw_issue.get("security_obligation")).get("subject_uid")
            or item.raw_issue.get("resource_identity")
            or item.raw_issue.get("source_identity")
            or ""
        )
        if self._review_enabled():
            positive = (
                self._review_flag("validation_positive_case")
                and validation_verdict(val_data) == "uncertain"
            )
            item.raw_issue["review_v3_entry_pool"] = validation_verdict(val_data)
            item.raw_issue["review_v3_objective"] = (
                "positive_case" if positive else "neutral_investigation"
            )
            investigation_input["review_positive_case"] = positive
            investigation_input["review_rejection_expected"] = (
                validation_verdict(val_data) == "rejected"
            )
            item.raw_issue.setdefault("review_prior_results", []).append(deepcopy(val_data))
            self._review_checkpoint(item.raw_issue, "before_v3")
        investigation_started = time.monotonic()
        with measure("validation_v3_s"):
            response = self._investigate_with_query_reuse(item, validator_agent, investigation_input)
        item.raw_issue["autonomous_validation_cost"] = {
            "elapsed_seconds": round(time.monotonic() - investigation_started, 4),
            "tokens": int(
                (getattr(response, "metadata", {}) or {}).get("cumulative_total_tokens", 0) or 0
            ),
        }
        self._record_validator_protocol_audit(
            item.raw_issue,
            getattr(response, "metadata", {}) or {},
            validation_pass="investigation_synthesis",
        )
        self._merge_response_metadata(
            token_metadata,
            getattr(response, "metadata", {}) or {},
        )
        metadata = getattr(response, "metadata", {}) or {}
        item.raw_issue["validator_v3_iterations_completed"] = int(
            metadata.get("iterations_completed", metadata.get("iterations", 0)) or 0
        )
        if metadata.get("validator_v3_error_kind"):
            item.raw_issue["validator_v3_error_kind"] = metadata["validator_v3_error_kind"]
        if not response.success or not isinstance(response.data, dict) or not response.data:
            item.raw_issue["validator_v3_stop_reason"] = "investigation_error"
            item.raw_issue["validator_v3_error_kind"] = (
                metadata.get("validator_error_type")
                or ("agent_failure" if not response.success else "empty_result")
            )
            if response.error:
                item.raw_issue["validator_v3_error"] = str(response.error)[:500]
            return self._terminal_uncertain_v3_result(
                item,
                val_data,
                validation_pass="investigation_synthesis",
                stop_reason="investigation_error",
                reasoning="V3 定向排查未能产出有效决策。",
            )
        revised = dict(response.data)
        self._apply_review_metadata(item.raw_issue, getattr(response, "metadata", {}) or {})
        if str(revised.get("schema_version") or "") != "zscope.validator-result.v3":
            item.raw_issue["validator_v3_stop_reason"] = "malformed_output"
            return self._terminal_uncertain_v3_result(
                item,
                val_data,
                validation_pass="investigation_synthesis",
                stop_reason="malformed_output",
                reasoning="V3 定向排查返回了非 v3 格式的结果。",
            )
        if followup and _as_dict(revised.get("missing_fact_request")).get("fact_kind") == followup:
            self._attach_validator_missing_fact_request(item.raw_issue, revised)
        self._apply_v3_investigation_facts(
            item.raw_issue,
            revised,
            getattr(response, "metadata", {}) or {},
        )
        item.raw_issue["validator_v3_stop_reason"] = str(revised.get("stop_reason") or "")
        item.raw_issue.setdefault("validator_pass_history", []).append(
            {
                "pass": "investigation_synthesis",
                "verdict": validation_verdict(revised),
                "stop_reason": str(revised.get("stop_reason") or ""),
                "max_iterations": item.v3_max_iterations or 50,
                "model_iterations": int(
                    (getattr(response, "metadata", {}) or {}).get("iterations", 0) or 0
                ),
                "tool_call_count": int(
                    (getattr(response, "metadata", {}) or {}).get("tool_call_count", 0) or 0
                ),
                "new_fact_count": len(item.raw_issue.get("v3_investigation_facts") or []),
            }
        )
        token_metadata["validator_targeted_investigation_count"] = (
            int(token_metadata.get("validator_targeted_investigation_count", 0) or 0) + 1
        )
        return revised

    def _investigate_with_query_reuse(
        self, item: _PreparedValidation, agent: Any, request: Dict[str, Any]
    ) -> AgentResponse:
        """Persist query subscriptions; all observations and decisions stay current."""
        counts = investigation_reuse.metrics()
        key = contract = ""
        loader = getattr(self.snapshot_store, "load_validation_result", None)
        saver = getattr(self.snapshot_store, "save_validation_result", None)
        context_getter = getattr(self.code_index, "get_build_contexts", None)
        enabled = (
            investigation_reuse.ENABLED
            and self._initial_reuse_enabled
            and self._validator_result_cache.enabled
            and self._validator_result_cache_size > 0
            and type(agent) is ValidatorAgent
            and callable(loader)
            and callable(saver)
            and callable(context_getter)
            and not request.get("review_protocol_enabled")
            and "_review_session" not in request
        )
        if enabled and callable(context_getter):
            build_id = issue_build_context_id(item.raw_issue)
            contexts = [
                value
                for value in context_getter(str(item.raw_issue.get("file_path") or ""))
                if value.get("build_context_id") == build_id and value.get("command_id")
            ]
            if len(contexts) == 1:
                initial = {**request, "validation_pass": "initial"}
                descriptor = agent.initial_reuse_descriptor(initial)
                if descriptor is not None:
                    contract = self._stable_hash(
                        {
                            "protocol": investigation_reuse.PROTOCOL,
                            "model": descriptor["model_contract"],
                            "prompt": agent._messages(request, ""),
                            "tools": agent.tools_schema,
                            "rules": self._effective_rules_sha256(),
                        }
                    )
                    # A query plan is a retrieval hint, not a semantic result.
                    # The build-bound semantics receipt still authorizes the
                    # current tools/policy; it must not prevent fresh reads.
                    obligation = item.raw_issue.get("security_obligation") or {}
                    key = "QUERY_PLAN_" + self._stable_hash(
                        {
                            "project": str(
                                Path(getattr(self.config.project, "project_root", ".")).resolve()
                            ),
                            "command": contexts[0]["command_id"],
                            "function": item.issue_func,
                            "location": item.raw_issue.get("location"),
                            "subject": obligation.get("subject_uid"),
                            "rule": item.raw_issue.get("rule_id"),
                            "defect": item.raw_issue.get("defect_class")
                            or item.raw_issue.get("category"),
                            "contract": contract,
                        }
                    )
        if key and callable(loader):
            counts["queries"] = 1
            self._require_current_inputs()
            try:
                record = loader(
                    key,
                    protocol=investigation_reuse.PROTOCOL,
                    candidate_schema_version=CANDIDATE_SCHEMA_VERSION,
                    environment_fingerprint=contract,
                )
            except (sqlite3.Error, OSError, ValueError):
                logger.exception("Validator query-plan cache read failed.")
                record = None
                counts["reasons"]["cache_read_failed"] = 1
            if investigation_reuse.load_steps(record):
                request["_investigation_query_plan"] = record
                counts["hits"] = 1
            else:
                counts["reasons"]["no_compatible_plan"] = 1
        else:
            counts["bypassed"] = 1
            counts["reasons"]["disabled_or_unsupported_scope"] = 1
        self._require_current_inputs()
        response: AgentResponse = agent.investigate(request, max_iterations=item.v3_max_iterations or 50)
        self._require_current_inputs()
        observed = response.metadata.pop("validator_observed_queries", [])
        condition_plan = response.metadata.pop("validator_condition_plan", None)
        if "validator_condition_table" in response.metadata:
            item.raw_issue["validator_condition_table"] = deepcopy(response.metadata["validator_condition_table"])
        # A successful read remains useful when the surrounding investigation
        # is incomplete. Save only its query, never the unfinished decision;
        # the next investigation executes every read against current inputs.
        if key and response.success and observed and callable(saver):
            try:
                saver(
                    key,
                    {"schema_version": investigation_reuse.PROTOCOL, "queries": observed,
                     "condition_plan": condition_plan},
                    protocol=investigation_reuse.PROTOCOL,
                    candidate_schema_version=CANDIDATE_SCHEMA_VERSION,
                    environment_fingerprint=contract,
                    max_entries=max(1, self._validator_result_cache_size * 2),
                )
                counts["writes"] = 1
            except (sqlite3.Error, OSError, ValueError):
                logger.exception("Validator query-plan cache write failed.")
                counts["reasons"]["cache_write_failed"] = 1
        response.metadata["validator_query_reuse"] = investigation_reuse.merge_metrics(
            [
                counts,
                response.metadata.get("validator_query_reuse", {}),
            ]
        )
        item.raw_issue["validator_query_reuse"] = deepcopy(
            response.metadata["validator_query_reuse"]
        )
        return response

    _V2B_MAX_ITERATIONS = 12

    def _v2b_adjudication_enabled(self) -> bool:
        """Plan M5 R3: V2b runs only when explicitly enabled (default off)."""
        analysis_cfg = getattr(self.config, "analysis", None)
        return (
            analysis_cfg is not None
            and getattr(analysis_cfg, "validation_v2b_adjudication", False) is True
        )

    @timed("validation_v2_s")
    def _run_v2b_adjudication(
        self,
        item: _PreparedValidation,
        validator_agent: Any,
        val_data: Dict[str, Any],
        token_metadata: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Adjudicate a rejection that would otherwise park as rejected-unproven.

        The V2b pass audits the prior rejection adversarially: an overturn
        (verdict=verified) re-enters the confirmation path with tool-backed
        facts; an upheld rejection either gains blocking evidence (terminal
        rejected) or stays needs_review with the adjudication recorded.  The
        deciding-rung attribution keys off the ``v2b_adjudication`` pass
        history entry / ``validator_v2b_entered`` flag.
        """
        if not self._v2b_adjudication_enabled():
            return val_data
        if str(val_data.get("schema_version") or "") != "zscope.validator-result.v3":
            return val_data
        if validation_verdict(val_data) != "rejected":
            return val_data
        if not self._model_result_requires_review(item, val_data):
            # The rejection already terminalizes (deterministic proof) — the
            # proof-polarity path owns it; no adjudication needed.
            return val_data
        investigate = getattr(validator_agent, "investigate", None)
        if not callable(investigate):
            return val_data
        item.raw_issue["validator_v2b_entered"] = True
        adjudication_input = self._validator_input(
            item.raw_issue,
            item.issue_code,
            item.evidence_pack,
            validation_pass="v2b_adjudication",
            evidence_delta={
                "prior_passes": list(item.raw_issue.get("validator_pass_history") or []),
                "fact_resolution": item.raw_issue.get("validator_fact_resolution") or {},
                "adjudication_context": {
                    "rejected_verdict_reasoning": str(val_data.get("reasoning") or "")[:2000],
                    "prior_stop_reason": str(val_data.get("stop_reason") or ""),
                    "adjudication_objective": "audit-the-rejection",
                },
            },
        )
        adjudication_input["autonomous_validation"] = True
        if self._review_enabled():
            adjudication_input["review_rejection_expected"] = True
            item.raw_issue.setdefault("review_prior_results", []).append(deepcopy(val_data))
            self._review_checkpoint(item.raw_issue, "before_v2b")
        response = investigate(
            adjudication_input,
            max_iterations=self._V2B_MAX_ITERATIONS,
            pass_kind="v2b_adjudication",
        )
        self._record_validator_protocol_audit(
            item.raw_issue,
            getattr(response, "metadata", {}) or {},
            validation_pass="v2b_adjudication",
        )
        self._merge_response_metadata(
            token_metadata,
            getattr(response, "metadata", {}) or {},
        )
        if not response.success or not isinstance(response.data, dict):
            item.raw_issue["validator_v2b_stop_reason"] = "adjudication_exhausted"
            if response.error:
                item.raw_issue["validator_v2b_error"] = str(response.error)[:500]
            return val_data
        revised = dict(response.data)
        self._apply_review_metadata(item.raw_issue, getattr(response, "metadata", {}) or {})
        if (
            str(revised.get("schema_version") or "") != "zscope.validator-result.v3"
            or str(revised.get("pass") or "") != "v2b_adjudication"
        ):
            item.raw_issue["validator_v2b_stop_reason"] = "malformed_output"
            return val_data
        verdict = validation_verdict(revised)
        item.raw_issue["validator_v2b_action"] = {
            "rejected": "uphold",
            "verified": "overturn",
            "uncertain": "unresolved",
        }.get(verdict, "unresolved")
        self._apply_v3_investigation_facts(
            item.raw_issue,
            revised,
            getattr(response, "metadata", {}) or {},
        )
        item.raw_issue.setdefault("validator_pass_history", []).append(
            {
                "pass": "v2b_adjudication",
                "verdict": verdict,
                "action": item.raw_issue["validator_v2b_action"],
                "stop_reason": str(revised.get("stop_reason") or ""),
                "max_iterations": self._V2B_MAX_ITERATIONS,
                "model_iterations": int(
                    (getattr(response, "metadata", {}) or {}).get("iterations", 0) or 0
                ),
                "tool_call_count": int(
                    (getattr(response, "metadata", {}) or {}).get("tool_call_count", 0) or 0
                ),
                "new_fact_count": len(item.raw_issue.get("v3_investigation_facts") or []),
            }
        )
        token_metadata["validator_v2b_adjudication_count"] = (
            int(token_metadata.get("validator_v2b_adjudication_count", 0) or 0) + 1
        )
        return revised

    def _model_result_requires_review(
        self,
        item: _PreparedValidation,
        val_data: Dict[str, Any],
    ) -> bool:
        """Ask the real policy whether this model result already has authority."""

        probe = deepcopy(item.raw_issue)
        score_data = self.validation_pipeline.score_components(probe, val_data)
        outcome = self.validation_pipeline.apply_validator_result(
            probe,
            val_data,
            verdict=validation_verdict(val_data),
            score_data=score_data,
        )
        return outcome.memory_status in {"needs_review", "engine_failed"}

    @staticmethod
    def _v3_required_fact_kinds(issue: Dict[str, Any]) -> set[str]:
        return set(normalize_missing_fact_kinds(issue.get("missing_fact_kinds"))) | set(
            normalize_missing_fact_kinds(_as_dict(issue.get("decision_fact_slice")).get("missing_fact_kinds"))
        )

    @staticmethod
    def _apply_v3_investigation_facts(
        issue: Dict[str, Any],
        val_data: Dict[str, Any],
        metadata: Dict[str, Any],
    ) -> None:
        """Bind cited, tool-backed V3 claims into the promotion evidence slice."""

        from ...tools.read_code import current_read_line, current_tool_build

        raw_facts = metadata.get("validator_investigation_facts")
        facts = [dict(value) for value in raw_facts or [] if isinstance(value, dict)]
        raw_tool_catalog = metadata.get("validator_tool_fact_catalog")
        tool_catalog = (
            {
                str(uid): dict(record)
                for uid, record in raw_tool_catalog.items()
                if str(uid) and isinstance(record, dict)
            }
            if isinstance(raw_tool_catalog, dict)
            else {}
        )
        check = _as_dict(val_data.get("review_memory_check"))
        cited = {
            str(value)
            for value in val_data.get("evidence_refs") or []
            if isinstance(value, str) and value
        }
        initial_refs = current_input_fact_records(
            _as_dict(issue.get("validator_evidence_ref_catalog")),
            _as_dict(issue.get("decision_fact_slice")), issue_build_context_id(issue),
        )
        rejection_reasons = []
        accepted = []
        admitted = []
        positive_conditions = issue.get("obligation_positive_conditions") or ()
        counter_conditions = issue.get("obligation_counterfact_kinds") or ()
        followup_kind = (
            EvidenceCompletionQueue.balanced_followup_kind(issue)
            if issue.get("validation_mode") in {"balanced", "deep"}
            else ""
        )
        for fact in facts:
            fact_uid = str(fact.get("fact_uid") or "")
            backing_refs = fact.get("evidence_refs")
            backing_refs = (
                [str(value) for value in backing_refs if str(value)]
                if isinstance(backing_refs, list)
                else []
            )
            locations = fact.get("locations")
            has_locations = bool(
                isinstance(locations, list)
                and locations
                and all(isinstance(value, dict) for value in locations)
                and any(value.get("function") or (value.get("file") and
                        (value.get("line") or value.get("start_line"))) for value in locations)
            )
            reasons = []
            if not fact_uid.startswith("FACT_V3_"):
                reasons.append("invalid_fact_uid")
            if fact.get("producer_engine") != "validator_readonly_tool_session":
                reasons.append("invalid_producer")
            if not str(fact.get("dependency_code_hash") or "").strip():
                reasons.append("missing_source_dependency")
            if not has_locations:
                reasons.append("missing_source_location")
            if not backing_refs:
                reasons.append("missing_backing_refs")
            for ref in backing_refs:
                if ref not in initial_refs and ref not in tool_catalog:
                    reasons.append("unknown_backing_ref:" + ref)
                elif ref in tool_catalog and not tool_catalog[ref].get("dependency_code_hash"):
                    reasons.append("missing_backing_dependency:" + ref)
            build = issue_build_context_id(issue)
            if (fact.get("build_context_id") and fact["build_context_id"] != build) or any(
                not current_tool_build(tool_catalog[ref], build)
                for ref in backing_refs
                if ref in tool_catalog
            ):
                reasons.append("build_context_mismatch")
            if followup_kind and fact.get("fact_kind") == followup_kind and not (
                build
                and fact.get("build_context_id") == build
                and any(
                    build in (tool_catalog.get(ref, initial_refs.get(ref, {})).get("build_context_ids") or [])
                    or current_read_line(
                        str(tool_catalog.get(ref, {}).get("read_receipt") or ""),
                        build,
                        str(tool_catalog.get(ref, {}).get("source_revision") or ""),
                        "",
                    )
                    for ref in backing_refs
                )
            ):
                reasons.append("followup_fact_missing_current_build_witness")
            if reasons:
                rejection_reasons.append({"fact_uid": fact_uid, "reasons": reasons})
                continue
            supports_verdict = fact.get("condition_outcome") != "refuted" or val_data.get("verdict") == "rejected"
            if val_data.get("verdict") == "verified":
                supports_verdict = supports_verified_fact(fact, positive_conditions, counter_conditions)
            fact["satisfies_fact_kinds"] = [fact["fact_kind"]] if fact.get("fact_kind") and supports_verdict else []
            admitted.append(fact)
            if fact_uid in cited:
                accepted.append(fact)
        issue["v3_fact_rejection_reasons"] = rejection_reasons
        conflicts: set[str] = set()
        if val_data.get("verdict") == "verified":
            # A verdict cannot ignore a newer refutation or cite an old refutation as support.
            conflicts = refuted_positive_conditions(admitted, positive_conditions)
            conflicts.update(refuted_positive_conditions(accepted, positive_conditions))
        if conflicts:
            issue["candidate_promotion_eligible"] = False
            issue["candidate_promotion_reason"] = "v3_required_condition_refuted"
        issue["v3_investigation_fact_count"] = len(facts)
        issue["v3_investigation_cited_fact_count"] = len(accepted)
        issue["v3_tool_fact_catalog"] = tool_catalog
        build = issue_build_context_id(issue)
        current_tools = {
            ref: record
            for ref, record in tool_catalog.items()
            if ref.startswith("TOOLFACT_")
            and record.get("dependency_code_hash")
            and record.get("location")
            and current_tool_build(record, build)
        }
        direct = {ref: current_tools[ref] for ref in cited & current_tools.keys()}

        def covers_input(record: dict, initial: dict) -> bool:
            if record.get("tool_name") != "read_code":
                return False
            if record["dependency_code_hash"] == initial.get("dependency_code_hash"):
                return True
            location = record["location"]
            source = initial.get("location") or {}
            start = location.get("start_line")
            end = location.get("end_line") or start
            line = source.get("start_line")
            return (
                bool(location.get("file"))
                and location["file"] == source.get("file")
                and isinstance(start, int)
                and isinstance(end, int)
                and isinstance(line, int)
                and 0 < start <= line <= end
            )

        checked_input = any(
            covers_input(record, initial_refs[ref])
            for ref in cited & initial_refs.keys()
            for record in current_tools.values()
        )
        if not (accepted or direct or checked_input):
            issue["v3_evidence_closure"] = {
                "complete": False,
                "reason": (
                    "required_condition_refuted" if conflicts else "no_cited_tool_backed_fact"
                ),
                "resolved_fact_kinds": [],
            }
            return

        existing = issue.setdefault("v3_investigation_facts", [])
        if not isinstance(existing, list):
            existing = []
            issue["v3_investigation_facts"] = existing
        known = {str(value.get("fact_uid") or "") for value in existing if isinstance(value, dict)}
        for fact in accepted:
            uid = str(fact.get("fact_uid") or "")
            if uid and uid not in known:
                existing.append(fact)
                known.add(uid)

        # The initial evidence catalog was frozen before the bounded V3 tool
        # session.  Merge only accepted, content-bound tool facts so the final
        # claim checker can replay the citations it just validated above.
        replay_catalog = _as_dict(issue.get("validator_evidence_ref_catalog"))
        replay_catalog = deepcopy(replay_catalog)
        code_tools = {"read_code", "query_validation_facts", "get_function_info", "get_function_source"}
        for ref, record in direct.items():
            replay_catalog[ref] = {
                "kind": "evidence_delta_fact",
                "summary": str(record.get("summary") or record["tool_name"]),
                "dependency_code_hash": record["dependency_code_hash"],
                **({"build_context_id": build} if record.get("tool_name") in code_tools else {}),
            }
        for fact in accepted:
            uid = str(fact.get("fact_uid") or "")
            if not uid:
                continue
            replay_catalog[uid] = {
                "kind": "evidence_delta_fact",
                "summary": str(fact.get("summary") or fact.get("fact_kind") or uid),
                "dependency_code_hash": str(fact.get("dependency_code_hash") or ""),
            }
            for ref in fact.get("evidence_refs") or []:
                ref_uid = str(ref or "")
                tool_record = tool_catalog.get(ref_uid)
                if not ref_uid or not isinstance(tool_record, dict):
                    continue
                replay_catalog[ref_uid] = {
                    "kind": "evidence_delta",
                    "summary": str(
                        tool_record.get("summary") or tool_record.get("tool_name") or ref_uid
                    ),
                    "dependency_code_hash": str(tool_record.get("dependency_code_hash") or ""),
                }
        if validation_verdict(val_data) == "rejected":
            for ref in check.get("supporting_refs") or []:
                review_fact = current_tools.get(ref)
                if review_fact and review_fact.get("tool_name") in code_tools:
                    replay_catalog.setdefault(ref, {
                        "kind": "review_code_fact", "build_context_id": build,
                        "summary": str(review_fact.get("summary") or review_fact["tool_name"]),
                        "dependency_code_hash": review_fact["dependency_code_hash"],
                    })
        issue["validator_evidence_ref_catalog"] = replay_catalog

        fact_slice = issue.get("decision_fact_slice")
        fact_slice = dict(fact_slice) if isinstance(fact_slice, dict) else {}
        missing = ValidationRunner._v3_required_fact_kinds(issue)
        resolved = {
            kind for fact in accepted if conflicts.isdisjoint(fact.get("condition_ids") or ())
            for kind in fact["satisfies_fact_kinds"]
        }
        outstanding_request = _as_dict(val_data.get("missing_fact_request")).get("fact_kind")
        if isinstance(outstanding_request, str):
            resolved.discard(outstanding_request)
        remaining = sorted(missing - resolved)
        fact_uids = {str(value) for value in fact_slice.get("fact_uids") or [] if str(value)}
        fact_payloads = [
            dict(value) for value in fact_slice.get("facts") or [] if isinstance(value, dict)
        ]
        known_payloads = {
            str(value.get("fact_uid") or value.get("uid") or value.get("id") or "")
            for value in fact_payloads
        }
        for fact in accepted:
            uid = str(fact.get("fact_uid") or "")
            if uid and uid not in known_payloads:
                fact_payloads.append(dict(fact))
                known_payloads.add(uid)
        for ref, record in direct.items():
            if ref not in known_payloads:
                fact_payloads.append(
                    {
                        "fact_uid": ref,
                        "fact_kind": "tool_observation",
                        "location": record["location"],
                        "dependency_code_hash": record["dependency_code_hash"],
                        "producer_engine": "validator_readonly_tool_session",
                        "build_context_ids": record.get("build_context_ids", []),
                    }
                )
        fact_uids.update(direct)
        fact_uids.update(str(fact.get("fact_uid")) for fact in accepted if fact.get("fact_uid"))
        code_hashes = {
            str(value) for value in fact_slice.get("dependency_code_hashes") or [] if str(value)
        }
        code_hashes.update(record["dependency_code_hash"] for record in direct.values())
        code_hashes.update(
            str(fact.get("dependency_code_hash"))
            for fact in accepted
            if fact.get("dependency_code_hash")
        )
        fact_slice.update(
            {
                "fact_uids": sorted(fact_uids),
                "dependency_code_hashes": sorted(code_hashes),
                "missing_fact_kinds": remaining,
                "coverage": "complete" if not remaining else "partial",
                "facts": fact_payloads,
            }
        )
        issue["decision_fact_slice"] = fact_slice
        issue["missing_fact_kinds"] = remaining
        if _as_dict(issue.get("validator_missing_fact_request")).get("fact_kind") in resolved:
            issue.pop("validator_missing_fact_request", None)
        issue["decision_fact_coverage"] = fact_slice["coverage"]
        complete = bool(
            not remaining
            and code_hashes
            and (accepted or direct or checked_input)
            and not conflicts
        )
        if complete:
            issue.pop("validator_decision_critical_omissions", None)
        issue["v3_evidence_closure"] = {
            "complete": complete,
            "reason": (
                "required_condition_refuted"
                if conflicts
                else "required_facts_closed" if complete else "required_facts_still_missing"
            ),
            "resolved_fact_kinds": sorted(resolved),
            "remaining_fact_kinds": remaining,
            "fact_uids": sorted(
                {str(fact["fact_uid"]) for fact in accepted}
                | set(direct)
                | (cited & initial_refs.keys() if checked_input else set())
            ),
        }
        if complete:
            issue["candidate_promotion_eligible"] = True
            issue["candidate_promotion_reason"] = "v3_tool_evidence_complete"

    def _validator_evidence_slice_enabled(self) -> bool:
        return True

    def _retry_entry_root_rejection_for_worker(
        self,
        item: _PreparedValidation,
        validator_agent: Any,
        val_data: Dict[str, Any],
        token_metadata: Dict[str, Any],
    ) -> Dict[str, Any]:
        raw_issue = item.raw_issue
        logger.info(
            "Retrying validation for issue %s because rejection conflicts with entry-root evidence.",
            raw_issue.get("id"),
        )
        retry_pack = dict(item.evidence_pack)
        retry_pack["mode"] = "tri_state_exploitability_validation_entry_root_retry"
        retry_pack["prior_validator_result"] = val_data
        retry_requirements = list(retry_pack.get("validation_requirements") or [])
        retry_requirements.insert(
            0,
            "Retry directive: the previous rejection used absence of callers/main/worker above the scan root as dead-code evidence. Re-evaluate only the concrete entry-to-sink path; do not require callers above current_analysis_entry.",
        )
        retry_pack["validation_requirements"] = retry_requirements
        retry_resp = validator_agent.run(
            self._validator_input(raw_issue, item.issue_code, retry_pack)
        )
        self._merge_response_metadata(token_metadata, getattr(retry_resp, "metadata", {}) or {})
        if not retry_resp.success:
            logger.warning(
                "Entry-root validation retry failed for issue %s: %s",
                raw_issue.get("id"),
                retry_resp.error,
            )
            return val_data

        retry_data = retry_resp.data
        return _as_dict(retry_data)

    @staticmethod
    def _empty_token_metadata() -> Dict[str, int]:
        return {
            "context_tokens": 0,
            "cumulative_prompt_tokens": 0,
            "cumulative_completion_tokens": 0,
            "cumulative_total_tokens": 0,
        }

    @staticmethod
    def _merge_response_metadata(target: Dict[str, Any], metadata: Dict[str, Any]) -> None:
        if not isinstance(metadata, dict):
            return
        if "validator_query_reuse" in metadata:
            target["validator_query_reuse"] = investigation_reuse.merge_metrics(
                [
                    target.get("validator_query_reuse", {}),
                    metadata["validator_query_reuse"],
                ]
            )

        def token_value(key: str, fallback_key: Optional[str] = None) -> int:
            value = metadata.get(key)
            if value is None and fallback_key:
                value = metadata.get(fallback_key)
            try:
                return int(value or 0)
            except (TypeError, ValueError):
                return 0

        target["context_tokens"] = int(target.get("context_tokens", 0) or 0) + token_value(
            "context_tokens"
        )
        target["cumulative_prompt_tokens"] = int(
            target.get("cumulative_prompt_tokens", 0) or 0
        ) + token_value("cumulative_prompt_tokens")
        target["cumulative_completion_tokens"] = int(
            target.get("cumulative_completion_tokens", 0) or 0
        ) + token_value("cumulative_completion_tokens")
        target["cumulative_total_tokens"] = int(
            target.get("cumulative_total_tokens", 0) or 0
        ) + token_value("cumulative_total_tokens", "context_tokens")
        for key in (
            "iterations",
            "tool_call_count",
            "validator_fast_path_attempted",
            "validator_fast_path_accepted",
            "validator_repair_attempted",
            "validator_repair_accepted",
            "validator_repair_thinking_disabled",
            "validator_final_tool_call_count",
            "validator_session_count",
            "validator_api_call_count",
            "multi_turn_outlier_count",
            "evidence_slice_token_count",
            "validator_turn_count",
            "validator_length_retry_count",
            "validator_json_retry_count",
            "validator_json_retry_error",
            "validator_protocol_exhausted",
            "validator_fact_resolution_count",
            "validator_fact_resolution_proof_count",
            "validator_evidence_recheck_count",
            "validator_investigation_trajectory_count",
            "validator_targeted_investigation_count",
        ):
            target[key] = int(target.get(key, 0) or 0) + token_value(key)

    @staticmethod
    def _record_validator_protocol_audit(
        issue: Dict[str, Any],
        metadata: Mapping[str, Any],
        *,
        validation_pass: str,
    ) -> None:
        audit = metadata.get("validator_protocol_audit")
        if not isinstance(audit, Mapping):
            return
        trail = issue.setdefault("validator_audit_trail", [])
        if not isinstance(trail, list):
            trail = []
            issue["validator_audit_trail"] = trail
        event = {"pass": validation_pass, **deepcopy(dict(audit))}
        if metadata.get("validator_json_retry_count"):
            event["json_retry_count"] = metadata["validator_json_retry_count"]
            event["json_retry_error"] = metadata.get("validator_json_retry_error")
        length_retry_count = int(metadata.get("validator_length_retry_count", 0) or 0)
        protocol_retry_count = int(metadata.get("validator_repair_attempted", 0) or 0)
        if length_retry_count:
            event["length_retry_count"] = length_retry_count
        if protocol_retry_count:
            event["protocol_retry_count"] = protocol_retry_count
            event["protocol_retry_accepted"] = bool(metadata.get("validator_repair_accepted"))
        if metadata.get("validator_repair_thinking_disabled"):
            event["repair_thinking_disabled"] = True
        if metadata.get("validator_protocol_exhausted"):
            event["protocol_exhausted"] = True
        first_attempt = metadata.get("validator_first_attempt_audit")
        if not isinstance(first_attempt, Mapping):
            first_attempt = metadata.get("validator_length_first_attempt_audit")
        if isinstance(first_attempt, Mapping):
            event["first_attempt_audit"] = deepcopy(dict(first_attempt))
        trail.append(event)

    @staticmethod
    def _record_validator_policy_audit(
        issue: Dict[str, Any],
        val_data: Mapping[str, Any],
    ) -> None:
        """Close the latest per-candidate audit event with policy evidence.

        Protocol parsing is recorded where the raw model response is received;
        final disposition is known only after deterministic proof replay.  Keep
        both phases on the same event so telemetry does not double-count one
        model call while the report still explains why a raw rejection or
        verification was (or was not) promoted.
        """

        trail = issue.setdefault("validator_audit_trail", [])
        if not isinstance(trail, list):
            trail = []
            issue["validator_audit_trail"] = trail
        if trail and isinstance(trail[-1], dict):
            event = trail[-1]
        else:
            event = {
                "pass": str(val_data.get("pass") or "initial"),
                "raw_verdict": validation_verdict(dict(val_data)),
                "source": "policy_without_protocol_event",
            }
            trail.append(event)
        preflight = issue.get("validator_pre_llm_fact_resolution")
        resolution = issue.get("validator_fact_resolution")
        event.update(
            {
                "parsed_verdict": validation_verdict(dict(val_data)),
                "final_disposition": str(issue.get("candidate_disposition") or "needs_review"),
                "provider_result": deepcopy(
                    dict(resolution)
                    if isinstance(resolution, Mapping)
                    else dict(preflight) if isinstance(preflight, Mapping) else {}
                ),
                "evidence_delta_hash": str(issue.get("evidence_delta_hash") or ""),
                "context_check": {
                    "build_context_current": not bool(issue.get("validation_context_incomplete")),
                    "decision_critical_omissions": list(
                        issue.get("validator_decision_critical_omissions") or []
                    ),
                },
                "rejection_proof_status": str(issue.get("validator_rejection_proof_status") or ""),
                "rejection_proof_failure": str(
                    issue.get("validator_rejection_proof_failure") or ""
                ),
            }
        )

    @staticmethod
    def _accumulate_token_metadata(state: Dict[str, Any], metadata: Dict[str, Any]) -> None:
        if not isinstance(metadata, dict):
            return
        if "validator_query_reuse" in metadata:
            state["validator_query_reuse"] = investigation_reuse.merge_metrics([
                state.get("validator_query_reuse", {}), metadata["validator_query_reuse"],
            ])
        reuse = metadata.get("validator_initial_reuse")
        if isinstance(reuse, dict):
            merge_initial_reuse_metrics(state.setdefault("validator_initial_reuse", {}), reuse)

        def token_value(key: str, fallback_key: Optional[str] = None) -> int:
            value = metadata.get(key)
            if value is None and fallback_key:
                value = metadata.get(fallback_key)
            try:
                return int(value or 0)
            except (TypeError, ValueError):
                return 0

        context_tokens = token_value("context_tokens")
        cumulative_prompt = token_value("cumulative_prompt_tokens")
        cumulative_completion = token_value("cumulative_completion_tokens")
        cumulative_total = token_value("cumulative_total_tokens", "context_tokens")
        state["total_context_tokens"] = (
            int(state.get("total_context_tokens", 0) or 0) + context_tokens
        )
        state["total_cumulative_prompt_tokens"] = (
            int(state.get("total_cumulative_prompt_tokens", 0) or 0) + cumulative_prompt
        )
        state["total_cumulative_completion_tokens"] = (
            int(state.get("total_cumulative_completion_tokens", 0) or 0) + cumulative_completion
        )
        state["total_cumulative_total_tokens"] = (
            int(state.get("total_cumulative_total_tokens", 0) or 0) + cumulative_total
        )
        for source_key, state_key in (
            ("iterations", "validation_iterations"),
            ("tool_call_count", "validation_tool_call_count"),
            ("validator_fast_path_attempted", "validator_fast_path_attempted"),
            ("validator_fast_path_accepted", "validator_fast_path_accepted"),
            ("validator_repair_attempted", "validator_repair_attempted"),
            ("validator_repair_accepted", "validator_repair_accepted"),
            (
                "validator_repair_thinking_disabled",
                "validator_repair_thinking_disabled",
            ),
            ("validator_final_tool_call_count", "validator_final_tool_call_count"),
            ("validator_cache_hit", "validator_cache_hit"),
            ("validator_inflight_coalesced", "validator_inflight_coalesced"),
            ("validator_session_count", "validator_session_count"),
            ("validator_api_call_count", "validator_api_call_count"),
            ("multi_turn_outlier_count", "multi_turn_outlier_count"),
            ("evidence_slice_token_count", "evidence_slice_token_count"),
            ("validator_length_retry_count", "validator_length_retry_count"),
            ("validator_json_retry_count", "validator_json_retry_count"),
            ("validator_protocol_exhausted", "validator_protocol_exhausted_count"),
            ("validator_fact_resolution_count", "validator_fact_resolution_count"),
            (
                "validator_fact_resolution_proof_count",
                "validator_fact_resolution_proof_count",
            ),
            ("validator_evidence_recheck_count", "validator_evidence_recheck_count"),
            (
                "validator_investigation_trajectory_count",
                "validator_investigation_trajectory_count",
            ),
            (
                "validator_targeted_investigation_count",
                "validator_targeted_investigation_count",
            ),
            (
                "validation_soft_budget_overrun",
                "validation_soft_budget_overrun_count",
            ),
        ):
            try:
                value = int(metadata.get(source_key, 0) or 0)
            except (TypeError, ValueError):
                value = 0
            if value:
                state[state_key] = int(state.get(state_key, 0) or 0) + value

        turn_count = token_value("validator_turn_count")
        if turn_count:
            distribution = state.setdefault("validator_turn_distribution", {})
            key = str(turn_count)
            distribution[key] = int(distribution.get(key, 0) or 0) + 1
        session_count = token_value("validator_session_count")
        if session_count:
            stage = (
                "evidence_slice_v3"
                if token_value("evidence_slice_token_count")
                else "legacy_validator"
            )
            by_stage = state.setdefault("validator_prompt_tokens_by_stage", {})
            by_stage[stage] = int(by_stage.get(stage, 0) or 0) + cumulative_prompt

        try:
            overrun_seconds = float(
                metadata.get("validation_soft_budget_overrun_seconds", 0.0) or 0.0
            )
        except (TypeError, ValueError):
            overrun_seconds = 0.0
        if overrun_seconds > 0:
            state["validation_soft_budget_overrun_seconds"] = round(
                float(state.get("validation_soft_budget_overrun_seconds", 0.0) or 0.0)
                + overrun_seconds,
                4,
            )

    @staticmethod
    def _record_prevalidation_decision(
        state: Dict[str, Any],
        raw_issue: Dict[str, Any],
        decision: Any,
    ) -> None:
        state["prevalidation_decision_count"] = (
            int(state.get("prevalidation_decision_count", 0) or 0) + 1
        )
        if decision.action == "audit_observation":
            state["static_audit_observation_count"] = (
                int(state.get("static_audit_observation_count", 0) or 0) + 1
            )
        if decision.action == "suppress":
            state["static_suppressed_count"] = int(state.get("static_suppressed_count", 0) or 0) + 1
        if raw_issue.get("candidate_source") == "clang_ast_cfg":
            state["clang_prevalidation_decision_count"] = (
                int(state.get("clang_prevalidation_decision_count", 0) or 0) + 1
            )

    @staticmethod
    def _record_deterministic_prevalidation_outcome(
        state: Dict[str, Any],
        raw_issue: Dict[str, Any],
        outcome: ValidationOutcome,
    ) -> None:
        state["prevalidation_decision_count"] = (
            int(state.get("prevalidation_decision_count", 0) or 0) + 1
        )
        state["deterministic_prevalidation_decision_count"] = (
            int(state.get("deterministic_prevalidation_decision_count", 0) or 0) + 1
        )
        state["validator_avoided_count"] = int(state.get("validator_avoided_count", 0) or 0) + 1
        attribution = raw_issue.get("attribution")
        if not isinstance(attribution, dict):
            attribution = {
                "schema_version": "zscope.finding-attribution.v1",
                "discovered_by": [],
                "discovery_details": [],
            }
            raw_issue["attribution"] = attribution
        attribution["decided_by"] = "deterministic_proof"
        attribution["decision_level"] = "V0"
        raw_issue["model_verdict"] = None
        raw_issue["policy_disposition"] = str(
            raw_issue.get("candidate_disposition") or outcome.memory_status or "needs_review"
        )
        if raw_issue["policy_disposition"] in {"confirmed", "validated"}:
            raw_issue["confirmed_via"] = "deterministic_proof"
            attribution["confirmed_via"] = "deterministic_proof"
        if raw_issue.get("validator_v3_entered") is True:
            raw_issue["validator_v3_confirmed"] = raw_issue["policy_disposition"] in {
                "confirmed",
                "validated",
            }
        decision = str(raw_issue.get("deterministic_prevalidation_decision") or "")
        if decision == "confirmed":
            state["deterministic_prevalidation_confirmed_count"] = (
                int(state.get("deterministic_prevalidation_confirmed_count", 0) or 0) + 1
            )
        elif decision == "rejected_with_proof":
            state["deterministic_prevalidation_rejected_count"] = (
                int(state.get("deterministic_prevalidation_rejected_count", 0) or 0) + 1
            )
        elif outcome.report_bucket == "observations":
            state["deterministic_prevalidation_conflict_count"] = (
                int(state.get("deterministic_prevalidation_conflict_count", 0) or 0) + 1
            )
        if raw_issue.get("candidate_source") == "clang_ast_cfg":
            state["clang_prevalidation_decision_count"] = (
                int(state.get("clang_prevalidation_decision_count", 0) or 0) + 1
            )

    def _handle_validation_failure(
        self,
        state: Dict[str, Any],
        raw_issue: Dict[str, Any],
        issue_func: str,
        error: Any,
    ) -> None:
        logger.warning(
            "Validation failed for issue %s in function %s: %s",
            raw_issue.get("id"),
            issue_func,
            error,
        )
        outcome = self.validation_pipeline.apply_validation_failure(raw_issue, error)
        if outcome.report_bucket:
            state[outcome.report_bucket].append(raw_issue)

    def _build_validator_agent(self) -> Any:
        val_agent_cfg = next(
            (a for a in self.config.project.agents if a.name == "validator_agent"), None
        )
        val_client = self._validator_client(val_agent_cfg)
        if val_client is None:
            raise KeyError("default")
        validator_tools = (
            self.get_tools("validator_agent") if self._scan_depth() in {"balanced", "deep"} else []
        )
        return self.validator_agent_factory(
            val_client,
            validator_tools,
            tool_policy=self.tool_policy_for_agent("validator_agent"),
        )

    def _validator_client(self, val_agent_cfg: Any) -> LLMClient | None:
        profiles = getattr(getattr(self.config, "scan", None), "llm_profiles", None)
        # Public stage routing takes precedence. The Agent-local reference is
        # retained only for compatibility with pre-v2 effective configs.
        val_llm_ref = str(getattr(profiles, "validation", "") or "")
        if not val_llm_ref:
            val_llm_ref = str(
                val_agent_cfg.llm_ref if val_agent_cfg and val_agent_cfg.llm_ref else "default"
            )
        return self.llm_clients.get(val_llm_ref) or self.llm_clients.get("default")

    def _validator_enabled(self) -> bool:
        return any(a.name == "validator_agent" and a.enabled for a in self.config.project.agents)

    def _issue_function(self, raw_issue: Dict[str, Any], state: Dict[str, Any]) -> str:
        agent_context = _as_dict(state.get("agent_context"))
        default_func = str(agent_context.get("func_name") or state.get("entry_func") or "").strip()
        issue_func = str(raw_issue.get("function") or default_func).strip() or default_func
        if not issue_func or issue_func == default_func:
            return issue_func
        if self._get_function_impl(issue_func):
            return issue_func
        origin = self._indexed_external_api_origin(issue_func, default_func)
        if not origin:
            return issue_func

        for candidate in (
            raw_issue.get("entry_function"),
            raw_issue.get("analyzed_from"),
            state.get("entry_func"),
            default_func,
        ):
            fallback = str(candidate or "").strip()
            if not fallback or fallback == issue_func:
                continue
            if fallback == default_func or self._get_function_impl(fallback):
                self._record_issue_function_normalization(
                    raw_issue, issue_func, fallback, origin=origin
                )
                return fallback
        return issue_func

    def _issue_code(
        self,
        issue_func: str,
        state: Dict[str, Any],
        *,
        raw_issue: Optional[Mapping[str, Any]] = None,
    ) -> str:
        issue_code = state["agent_context"]["code"]
        if issue_func != state["agent_context"]["func_name"]:
            impl = self._get_function_impl(issue_func)
            if impl:
                issue_code = impl["code"]
            elif raw_issue is not None:
                # Project-level fast validation may target a function that is
                # absent from the legacy navigation projection (notably C++
                # anonymous namespaces). The candidate's exact, numbered
                # source slice is already bound to its native BuildContext and
                # is safer than falling back to an unrelated entry body.
                issue_code = str(raw_issue.get("code_snippet") or "")
        return str(issue_code)

    def _get_function_impl(self, func_name: str) -> Optional[Dict[str, Any]]:
        getter = getattr(self.code_index, "get_function_impl", None)
        if not callable(getter):
            return None
        try:
            return cast(
                Optional[Dict[str, Any]],
                getter(func_name, warn_missing=False, include_context=False),
            )
        except TypeError as exc:
            if "include_context" not in str(exc):
                return cast(Optional[Dict[str, Any]], getter(func_name))
            return cast(Optional[Dict[str, Any]], getter(func_name, warn_missing=False))
        except Exception:
            return None

    def _indexed_external_api_origin(self, func_name: str, caller: str) -> str:
        classifier = getattr(self.code_index, "call_model_status", None)
        if not callable(classifier):
            return ""
        try:
            origin = classifier(func_name, caller=caller)
        except Exception:
            # Missing origin evidence must not move validation to another body.
            return ""
        if isinstance(origin, str) and origin in {"standard_model", "external_model_missing"}:
            return origin
        return ""

    @staticmethod
    def _record_issue_function_normalization(
        raw_issue: Dict[str, Any],
        original_func: str,
        normalized_func: str,
        *,
        origin: str,
    ) -> None:
        raw_issue.setdefault("sink_function", original_func)
        raw_issue["validation_function_normalized_from"] = original_func
        raw_issue["validation_function_normalization_reason"] = (
            "external_api_function_without_indexed_body"
        )
        raw_issue["validation_function_normalization_origin"] = origin
        raw_issue["function"] = normalized_func
        logger.info(
            "Normalized validation function for issue %s from external API %s to %s.",
            raw_issue.get("id"),
            original_func,
            normalized_func,
        )

    @timed("evidence_pack_s")
    def _build_evidence_pack(
        self,
        raw_issue: Dict[str, Any],
        state: Dict[str, Any],
        issue_code: str,
    ) -> Dict[str, Any]:
        self._refresh_protocol_assessment(raw_issue)
        evidence_pack = build_validation_evidence_pack(
            raw_issue,
            state,
            issue_code,
            code_index=self.code_index,
            snapshot_store=self.snapshot_store,
            score_components_fn=self.validation_pipeline.score_components,
            issue_key_fn=self.issue_key_fn,
        )
        if raw_issue.get("protocol_assessment"):
            evidence_pack["protocol_assessment"] = dict(raw_issue["protocol_assessment"])
        service = self.project_knowledge_service
        resolver = getattr(service, "resolve_for_candidate", None)
        if callable(resolver):
            try:
                knowledge = resolver(raw_issue, evidence_pack)
            except Exception as exc:
                logger.warning(
                    "Project knowledge resolution failed; preserving base evidence: %s", exc
                )
                knowledge = None
            if isinstance(knowledge, dict):
                try:
                    from ...wiki.service import validate_project_knowledge

                    validated_knowledge = validate_project_knowledge(knowledge)
                    if str(getattr(service, "mode", "active")) == "shadow":
                        # Shadow computes and records the exact selection but
                        # must not alter the Validator model input or verdict.
                        telemetry_fn = getattr(service, "telemetry_snapshot", None)
                        if callable(telemetry_fn):
                            state["wiki_telemetry"] = telemetry_fn()
                    else:
                        evidence_pack["project_knowledge"] = validated_knowledge
                        # Keep the exact scan-time excerpts for the report, including PDF anchors.
                        # Looking them up in a later Web revision could display a different premise.
                        excerpts = list(validated_knowledge.get("source_excerpts") or [])
                        lookup = getattr(getattr(service, "source_index", None), "knowledge_section", None)
                        if not excerpts and callable(lookup):
                            refs = validated_knowledge.get("selection", {}).get("selected_source_ref_ids", [])
                            excerpts = [section for ref in refs[:8] if (section := lookup(ref))]
                        if excerpts:
                            raw_issue["wiki_excerpts"] = [
                                {**{k: v for k, v in item.items() if k in {
                                    "ref_id", "original_filename", "source_name", "relative_path",
                                    "heading_path", "page_range", "page_start", "page_end", "start_line", "end_line"
                                }}, "text": str(item.get("text") or "")[:800]}
                                for item in excerpts[:8]
                            ]
                        # A V3 lookup may read a constraint outside the automatic selection.
                        tool_revision = getattr(service, "revision_id", None)
                        if tool_revision:
                            evidence_pack["project_knowledge_tool_revision_id"] = tool_revision
                except Exception as exc:
                    logger.warning(
                        "Project knowledge contract rejected; preserving base evidence: %s", exc
                    )
        return evidence_pack

    def _refresh_protocol_assessment(self, issue: Dict[str, Any]) -> None:
        from .protocol_assessment import (
            assess_protocol_candidate,
            is_protocol_candidate,
            reset_business_facts,
            publish_business_facts,
        )

        # A saved report, imported candidate or model cannot supply a current
        # replay receipt. Refresh even when the Validator model is disabled.
        issue.pop("protocol_assessment", None)
        if not is_protocol_candidate(issue):
            return
        for key in (
            "policy_disposition",
            "model_verdict",
            "validator_verdict",
            "validation_reasoning",
            "promotion_review_reason",
            "needs_review_sub_state",
        ):
            issue.pop(key, None)
        previous_proof = issue.get("decision_proof")
        if (
            isinstance(previous_proof, dict)
            and previous_proof.get("proof_kind")
            == "checked_object_protocol_with_business_declarations"
        ):
            for key in (
                "decision_proof",
                "proof_provider",
                "proof_coverage",
                "promotion_reason",
                "promotion_review_reason",
                "needs_review_sub_state",
            ):
                issue.pop(key, None)
        reset_business_facts(issue)
        try:
            registry = self.get_contract_registry() if self.get_contract_registry else None
            assessment = assess_protocol_candidate(
                issue, self.code_index, registry, self.validation_pipeline.review_memory.store
            )
            if assessment is not None:
                issue["protocol_assessment"] = assessment
                publish_business_facts(issue)
        except CancellationError:
            raise
        except Exception as exc:
            logger.warning("Object protocol replay unavailable; preserving pending: %s", exc)

    def _validator_input(
        self,
        raw_issue: Dict[str, Any],
        issue_code: str,
        evidence_pack: Dict[str, Any],
        *,
        validation_pass: str = "initial",
        evidence_delta: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if self._validator_evidence_slice_enabled():
            finding_uid = str(
                raw_issue.get("candidate_uid")
                or raw_issue.get("candidate_id")
                or raw_issue.get("id")
                or "unknown-candidate"
            )
            validation_cluster_uid = str(
                raw_issue.get("validation_cluster_uid") or f"legacy:{finding_uid}"
            )
            allowed_missing_fact_kinds = self._evidence_completion_queue.allowed_missing_fact_kinds(
                raw_issue
            )
            if (
                validation_pass == "initial"
                and not self._is_fast_precision_lane()
                and raw_issue.get("validator_pre_llm_fact_resolution_done") is not True
            ):
                raw_issue["validator_pre_llm_fact_resolution_done"] = True
                try:
                    pre_llm_batch = self._evidence_completion_queue.resolve_required_facts(
                        raw_issue,
                        validator_data={"verdict": "uncertain"},
                        validation_evidence=evidence_pack,
                    )
                    raw_issue["validator_pre_llm_fact_resolution"] = {
                        "allowed_fact_kinds": list(allowed_missing_fact_kinds),
                        "statuses": [value.audit_record() for value in pre_llm_batch.resolutions],
                        "evidence_delta_hash": pre_llm_batch.evidence_delta_hash,
                        "proof_added": pre_llm_batch.proof_added,
                    }
                    if evidence_delta is None and pre_llm_batch.has_evidence_delta:
                        evidence_delta = pre_llm_batch.evidence_delta
                except Exception as exc:
                    raw_issue["validator_pre_llm_fact_resolution"] = {
                        "allowed_fact_kinds": list(allowed_missing_fact_kinds),
                        "status": "failed",
                        "error": f"{type(exc).__name__}: {exc}"[:500],
                    }
            prior_providers = _as_dict(raw_issue.get("validator_pre_llm_fact_resolution"))
            if validation_pass == "initial":
                attempted = {
                    r["fact_kind"]
                    for r in prior_providers.get("statuses", ())
                    if isinstance(r, dict) and r.get("fact_kind")
                }
                allowed_missing_fact_kinds = tuple(
                    kind for kind in allowed_missing_fact_kinds
                    if kind not in attempted or (
                        self._scan_depth() in {"balanced", "deep"} and kind in TARGETED_KINDS
                        and bool(issue_build_context_id(raw_issue))
                        and issue_build_context_id(raw_issue) == getattr(self.code_index, "pinned_build_context_id", None)
                    )
                )
            if validation_pass == "initial" and self._is_fast_precision_lane():
                # Initial V1 is invoked only after the deterministic provider
                # pass in ``_prepare_issue_for_validation`` closed the typed
                # obligation.  No second model-driven fact request exists in
                # fast; unresolved candidates were already terminalized as
                # needs_review without spending an LLM call.
                allowed_missing_fact_kinds = ()
            evidence_slice = build_validator_evidence_slice_v3(
                raw_issue,
                evidence_pack,
                issue_code,
                validation_pass=validation_pass,
                evidence_delta=evidence_delta,
                allowed_missing_fact_kinds=allowed_missing_fact_kinds,
            )
            if validation_pass in {"initial", "evidence_recheck"} and self._scan_depth() in {"balanced", "deep"}:
                from .claims import local_counterfact_ref, local_obligation_counterfact

                witness = local_obligation_counterfact(raw_issue, self.code_index)
                if witness:
                    evidence_slice["evidence_ref_catalog"][local_counterfact_ref(witness)] = {
                        "kind": "local_rule_counterfact", "summary": witness,
                    }
            provider_records = (
                prior_providers.get("statuses")
                if validation_pass == "initial"
                else raw_issue.get("validator_fact_resolutions")
            )
            if provider_records:
                evidence_slice["completed_local_provider_requests"] = provider_records

            # build_validator_evidence_slice_v3 projects the optional Wiki
            # context and registers its refs without making it deterministic
            # proof.  Keep this fallback for custom evidence builders.
            if "project_knowledge" not in evidence_slice:
                knowledge = evidence_pack.get("project_knowledge")
                if isinstance(knowledge, dict):
                    evidence_slice["project_knowledge"] = knowledge
            obligation = _as_dict(evidence_slice.get("obligation"))
            candidate_evidence = _as_dict(evidence_pack.get("candidate_evidence"))
            for context_key in ("hierarchical_contract", "hierarchical_supplement"):
                context_value = evidence_pack.get(context_key, candidate_evidence.get(context_key))
                if isinstance(context_value, dict):
                    evidence_slice[context_key] = {
                        **context_value,
                        "authority": "unverified_context",
                    }
            if evidence_pack.get("protocol_assessment"):
                evidence_slice["protocol_assessment"] = evidence_pack["protocol_assessment"]
            obligation["candidate_uid"] = finding_uid
            obligation["validation_cluster_uid"] = validation_cluster_uid
            if self._review_facts_enabled():
                evidence_slice["review_facts"] = {
                    key: raw_issue.get(key)
                    for key in (
                        "review_fact_store",
                        "review_claim_checks",
                        "review_macro_branches",
                        "review_conditional_risks",
                    )
                }
                evidence_slice["review_fact_query"] = (
                    "query_validation_facts: ast_nodes/cfg/types/macros with symbol, offset, limit"
                )
            self._attach_review_memory_hint(evidence_slice, raw_issue)
            evidence_slice = self._fit_validator_slice(evidence_slice, max_tokens=12_000)
            raw_issue["_review_memory_injected"] = deepcopy(_as_dict(evidence_slice.get("review_memory")))
            critical_omissions = list(
                dict.fromkeys(
                    str(value)
                    for value in evidence_slice.get("decision_critical_omissions") or []
                    if str(value)
                )
            )
            raw_issue["validator_decision_critical_omissions"] = critical_omissions
            raw_issue["validator_context_requires_retrieval"] = bool(critical_omissions)
            decision_facts = _as_dict(evidence_slice.get("decision_facts"))
            catalog = _as_dict(evidence_slice.get("evidence_ref_catalog"))
            raw_issue["validator_evidence_ref_catalog"] = deepcopy(catalog)
            fact_edge_refs = {
                str(key): value
                for key, value in catalog.items()
                if isinstance(value, dict)
                and str(value.get("kind") or "") in {"decision_fact", "decision_edge"}
            }
            readable_refs = sum(
                1
                for value in fact_edge_refs.values()
                if isinstance(value, dict) and value.get("summary") not in (None, "", {}, [])
            )
            raw_issue["validator_evidence_readability"] = {
                "fact_payload_count": len(decision_facts.get("facts") or []),
                "edge_payload_count": len(decision_facts.get("edges") or []),
                "catalog_ref_count": len(catalog),
                "fact_edge_ref_count": len(fact_edge_refs),
                "readable_ref_count": readable_refs,
                # Readiness requires every fact/edge reference to have a
                # readable payload.  Content-addressed code hashes are audit
                # commitments, not fact references, and need no prose body.
                "empty_ref_count": max(0, len(fact_edge_refs) - readable_refs),
                "decision_critical_omission_count": len(critical_omissions),
            }
            serialized = json.dumps(
                evidence_slice,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            )
            estimated_tokens = LLMClient.estimate_tokens([{"role": "user", "content": serialized}])
            raw_issue["validator_evidence_slice_version"] = VALIDATOR_EVIDENCE_SLICE_V3
            raw_issue["evidence_slice_token_count"] = int(estimated_tokens)
            val_input = {
                "validator_protocol": VALIDATOR_PROTOCOL_V3,
                "audit_unit_uid": raw_issue.get("analysis_unit_id") or raw_issue.get("audit_unit_uid") or "",
                "finding_uid": finding_uid,
                "validation_cluster_uid": validation_cluster_uid,
                "validation_pass": validation_pass,
                "scan_depth": self._scan_depth(),
                "evidence_slice": evidence_slice,
                "evidence_slice_token_count": int(estimated_tokens),
            }
            self.attach_agent_contract(val_input, "validator_agent")
            if self._review_enabled() and validation_pass in {
                "investigation_synthesis",
                "v2b_adjudication",
            }:
                from .review_session import ReviewSession

                val_input["review_protocol_enabled"] = self._review_flag(
                    "validation_review_protocol"
                ) or self._review_flag("validation_positive_case")
                val_input["_review_session"] = ReviewSession(
                    self._review_checker(),
                    raw_issue,
                    related=self._review_flag("validation_related_findings"),
                    facts_enabled=self._review_facts_enabled(),
                    checkpoint=lambda: self._review_checkpoint(raw_issue, validation_pass),
                )
            return val_input

        legacy_projection = self._fit_validator_slice(
            {
                "code": {"function_context": issue_code},
                "evidence_pack": compact_validation_evidence_pack(evidence_pack),
            },
            max_tokens=12_000,
        )
        raw_issue["validator_context_requires_retrieval"] = bool(
            legacy_projection.get("context_requires_retrieval")
        )
        val_input = {
            "finding": json.dumps(
                compact_validation_finding(raw_issue),
                indent=2,
                ensure_ascii=False,
            ),
            "context_code": legacy_projection["code"]["function_context"],
            "evidence_pack": legacy_projection["evidence_pack"],
            "context_projection": {
                key: value
                for key, value in legacy_projection.items()
                if key not in {"code", "evidence_pack"}
            },
        }
        self.attach_agent_contract(val_input, "validator_agent")
        return val_input

    def _attach_review_memory_hint(
        self, evidence_slice: Dict[str, Any], issue: Dict[str, Any]
    ) -> None:
        """Attach bounded historical review hints without changing verdict authority."""
        project = getattr(self.config, "project", None)
        settings = getattr(project, "review_memory", None)
        active = project is not None and getattr(settings, "mode", "off") == "active"
        issue["_auto_fold_review_memory"] = active and getattr(settings, "auto_fold_verified_matches", True) is True
        prior = deepcopy(_as_dict(issue.get("prior_human_rejection")))
        hints: List[Dict[str, Any]] = []
        try:
            from ...review_memory.matcher import match_patterns

            if active and project is not None and settings is not None:
                project_key = str(getattr(project, "project_id", "") or project.project_root)
                store, advisory_patterns, pattern_token_map = self._review_memory_advisory_patterns(
                    project, settings, project_key
                )
                if advisory_patterns:
                    hints = match_patterns(
                        issue,
                        advisory_patterns,
                        project_id=project_key,
                        recall_scores=store.recall_scores(issue, project_key),
                        limit=max(0, int(getattr(settings, "max_patterns_per_finding", 3))),
                        pattern_tokens_map=pattern_token_map,
                    )
                if prior:
                    for hint in hints:
                        origins = [store.get_record(review_id) for review_id in hint["origin_review_ids"][:12]]
                        if not any(origin and store._finding_matches(origin["finding"], issue)
                                   for origin in origins):
                            continue
                        for field in ("required_checks", "counter_conditions"):
                            prior[field] = list(dict.fromkeys(prior[field] + hint[field]))[:4]
        except Exception as exc:
            logger.debug("Review Memory hint lookup failed: %s", exc)
        if hints or prior:
            from ...review_memory.projector import project_hints

            evidence_slice["review_memory"] = project_hints(
                hints, token_budget=int(getattr(settings, "max_context_tokens", 1200)),
                prior_human_rejection=prior,
            )

    def _record_review_memory_match(self, state: Dict[str, Any], issue: Dict[str, Any]) -> None:
        from ...review_memory.identity import project_id, stable_id
        from ...review_memory.store import ReviewMemoryStore

        metadata = _as_dict(issue.get("suppression_metadata"))
        pattern_id = metadata.get("verified_match_id")
        if not pattern_id:
            return
        project = self.config.project
        settings = project.review_memory
        records = _as_dict(issue.get("_review_memory_injected")).get("hints") or []
        hint: Dict[str, Any] = next((item for item in records if item["pattern_id"] == pattern_id), {})
        identity = {key: issue[key] for key in ("issue_id", "id", "candidate_uid", "candidate_id", "dedup_key", "stable_fingerprint") if issue.get(key)}
        identity["build_context_id"] = issue_build_context_id(issue)
        if not state.get("review_memory_scan_id"):
            from uuid import uuid4

            state["review_memory_scan_id"] = stable_id("scan", {"run_id": state.get("run_id") or uuid4().hex})
        try:
            self._review_memory_store(project, settings).save_match({
                "schema_version": "zscope.review-pattern-match.v1", "pattern_id": pattern_id,
                "scan_id": state["review_memory_scan_id"], "project_id": project_id(project),
                "issue_identity": identity, "injected": True, "validator_status": "rejected",
                "match_basis": hint.get("match_basis", ["prior_human_rejection"]),
                "match_tier": hint.get("match_tier"),
                "supporting_refs": metadata.get("supporting_refs", []), "overturned": False,
            })
            metadata["scan_id"] = state["review_memory_scan_id"]
        except Exception as exc:
            logger.warning("Review Memory match receipt could not be saved: %s", exc)

    def _review_flag(self, name: str) -> bool:
        return getattr(getattr(self.config, "analysis", None), name, False) is True

    def _depth_scoped_flag(self, name: str) -> bool:
        """Apply an explicitly configured validation policy at any scan depth."""
        return getattr(getattr(self.config, "analysis", None), name, None) is True

    def _is_fast_precision_lane(self) -> bool:
        return str(getattr(getattr(self.config, "scan", None), "depth", "") or "").lower() == (
            "fast"
        )

    def _validate_related_candidates(
        self, state: Dict[str, Any], parents: List[Dict[str, Any]]
    ) -> None:
        from .review_checkpoint import RelatedCandidateRegistry

        # An experiment must not acquire normal report visibility by emitting
        # a second-generation proposal through the review appendix.
        parents = [
            parent
            for parent in parents
            if not ValidationPipeline._is_conditional_snapshot_shadow(parent)
        ]
        children = RelatedCandidateRegistry(parents).freeze()
        if not self._review_flag("validation_related_findings"):
            children = [
                child
                for child in children
                if child.get("analysis_scope") == "conditional_source_branch"
            ]
        if not children:
            return
        checkpoint_stats = state.get("_validation_checkpoint_stats")
        receipt = checkpoint_stats.setdefault(id(parents[0]), {}) if checkpoint_stats is not None else None
        if self._scan_depth() == "balanced":
            state.setdefault("deep_investigation_leads", []).extend(children)
            if receipt is not None:
                receipt["_related_leads"] = children
            return
        main = state.get("candidate_ledger")
        neutral = deepcopy(children) if receipt is not None else []
        ledger = self._related_candidate_ledger(state, children)
        # Terminal review defaults make interrupted children visible. A normal
        # validation overwrites them through the same lifecycle policy.
        for child in children:
            self._require_current_inputs()
            ledger.mark_issue_terminal(child, disposition="needs_review", status="needs_review")
        state.setdefault("review_related_candidates", []).extend(children)
        old_pending = state.get("pending_new_issues")
        state["pending_new_issues"] = children
        state["candidate_ledger"] = ledger
        state["_validating_review_appendix"] = True
        try:
            self.run(state)
        finally:
            for child in children:
                if child.get("candidate_disposition") == "needs_review" and child not in state.get(
                    "observations", []
                ):
                    state.setdefault("observations", []).append(child)
                self._update_candidate_ledger(state, child)
                self._review_checkpoint(child, "related_terminal_or_interrupted")
            state["candidate_ledger"] = main
            state["pending_new_issues"] = old_pending
            state.pop("_validating_review_appendix", None)
        if receipt is not None:
            receipt["_related_results"] = [
                {
                    "candidate": original,
                    "issue": child,
                    "stats": (checkpoint_stats or {}).get(id(child), {}),
                    "bucket": next((
                        bucket for bucket in ("issues", "observations", "suppressed")
                        if any(item is child for item in state.get(bucket, ()))
                    ), ""),
                }
                for original, child in zip(neutral, children)
            ]

    def _related_candidate_ledger(self, state: Dict[str, Any], children: List[Dict[str, Any]]) -> Any:
        from ...orchestration.candidates import CandidateLedger, CandidateRegistrar

        main = state.get("candidate_ledger")
        ledger = CandidateLedger(
            project_id=str(getattr(main, "project_id", "project")),
            project_root=str(self.config.project.project_root),
            revision=str(getattr(main, "revision", "")),
        )
        CandidateRegistrar(ledger, run_id=str(state.get("run_id") or "")).register_issues(
            children, source="validator_related_discovery",
            default_entry_identity=str(state.get("entry_identity") or state.get("entry_func") or ""),
            force_unconfirmed=True,
        )
        ledger.freeze()
        attach = getattr(main, "attach_review_appendix", None)
        if callable(attach):
            attach(ledger)
        return ledger

    def restore_checkpoint_stats(self, state: Dict[str, Any], stats: Dict[str, Any]) -> None:
        if not stats:
            return
        if any(not key.startswith("_") for key in stats):
            self._accumulate_token_metadata(state, stats)
        for key, value in stats.get("_decision_explanations", {}).items():
            summary = state.setdefault("decision_explanations", {})
            summary[key] = summary.get(key, 0) + value
        if leads := stats.get("_related_leads"):
            state.setdefault("deep_investigation_leads", []).extend(leads)
        if related := stats.get("_related_results"):
            ledger = self._related_candidate_ledger(state, [deepcopy(item["candidate"]) for item in related])
            for item in related:
                issue = item["issue"]
                ledger.mark_issue_terminal(
                    issue,
                    disposition=issue.get("candidate_disposition") or "needs_review",
                    status=issue.get("validation_status") or issue.get("status") or "needs_review",
                )
                state.setdefault("review_related_candidates", []).append(issue)
                if item["bucket"]:
                    state.setdefault(item["bucket"], []).append(issue)
                self.restore_checkpoint_stats(state, item["stats"])

    def checkpoint_feedback_current(self, issue: Dict[str, Any]) -> bool:
        if not issue.get("protocol_assessment"):
            return True
        from ...semantics.business_assumptions import feedback_reuse_problem

        return not feedback_reuse_problem(issue, self.validation_pipeline.review_memory.store)

    def _review_enabled(self) -> bool:
        # Tri-state flags (None = depth-scoped) resolve through their own
        # helpers; plain flags keep the bool semantics here.
        if self._checked_proofs_enabled():
            return True
        return any(
            self._review_flag(name)
            for name in (
                "validation_review_protocol",
                "validation_positive_case",
                "validation_related_findings",
                "validation_review_checkpoint",
            )
        )

    def _review_facts_enabled(self) -> bool:
        return self._checked_proofs_enabled() or self._review_flag("validation_related_findings")

    def _checked_proofs_enabled(self) -> bool:
        """Depth-scoped checked-proofs switch with a toolchain safety gate.

        Even when depth-enabled, the feature stays off unless every
        compile_commands driver resolves to the fact compiler — checked
        claims about a cc build cannot be derived with Clang facts.
        """
        if not self._depth_scoped_flag("validation_checked_proofs"):
            return False
        project = getattr(self.config, "project", None)
        if project is None or not getattr(project, "project_root", None):
            return False
        try:
            return bool(self._review_checker().store.driver_bound())
        except Exception:  # pragma: no cover - fail closed on any gate error
            return False

    def _review_checker(self) -> Any:
        with self._review_init_lock:
            if self._review_checker_instance is None:
                from ...retrieval.validation_facts import scan_compiler_facts
                from .review_checks import ReviewClaimChecker

                project = self.config.project
                root = Path(project.project_root).resolve()
                commands = Path(
                    getattr(project, "compile_commands_path", None)
                    or root / "compile_commands.json"
                )
                directory = (
                    Path(getattr(self.config.analysis, "snapshot_dir", ".zscope/snapshots"))
                    / "review_experiment"
                )
                registry = self.get_contract_registry() if self.get_contract_registry else None
                self._review_checker_instance = ReviewClaimChecker(
                    scan_compiler_facts(self.code_index, root, commands, directory / "facts"),
                    registry,
                    getattr(self.code_index, "get_function_program_facts", None),
                )
            return self._review_checker_instance

    def _review_checkpoint(self, issue: Dict[str, Any], stage: str) -> None:
        self._require_current_inputs()
        if not self._review_enabled():
            return
        from .review_checkpoint import ReviewCheckpointStore

        checker = self._review_checker()
        uid = str((issue.get("review_fact_store") or {}).get("fact_store_id") or "")
        facts = checker.store.load(uid)
        runtime = {
            name: self._review_flag(name)
            for name in (
                "validation_review_protocol",
                "validation_checked_proofs",
                "validation_positive_case",
                "validation_related_findings",
                "validation_v2b_adjudication",
                "validation_v3_reattempt",
                "validation_review_checkpoint",
            )
        }
        ReviewCheckpointStore(checker.store.directory.parent / "checkpoints").save(
            issue, stage=stage, facts=facts, runtime=runtime
        )

    def _apply_review_metadata(self, issue: Dict[str, Any], metadata: Dict[str, Any]) -> None:
        if not self._review_enabled():
            return
        for key in ("review_adjudication", "review_disposition_reason"):
            if key in metadata:
                issue[key] = deepcopy(metadata[key])
        if metadata.get("review_tool_results") and not issue.get("review_tool_results"):
            issue.setdefault("review_tool_results", []).extend(
                deepcopy(metadata["review_tool_results"])
            )
        if issue.get("review_disposition_reason") == "rejection_refuted_unconfirmed":
            issue["review_priority_signal"] = "refuted_rejection_without_defect_confirmation"
        self._review_checkpoint(issue, "after_investigation")

    @staticmethod
    def _fit_validator_slice(
        evidence_slice: Dict[str, Any],
        *,
        max_tokens: int,
    ) -> Dict[str, Any]:
        from .context_budget import fit_evidence

        return fit_evidence(evidence_slice, max_tokens=max_tokens)

    @staticmethod
    def _log_validation_outcome(
        raw_issue: Dict[str, Any],
        val_data: Dict[str, Any],
        verdict: str,
        final_score: float,
    ) -> None:
        status = str(raw_issue.get("validation_status") or "")
        validator_confidence = raw_issue.get("confidence", val_data.get("confidence_score"))
        if status == "validated":
            logger.info(
                "Issue %s VALIDATED by Validator; report_bucket=issues, "
                "validator_verdict=%s, validator_confidence=%s, final_score=%.2f.",
                raw_issue.get("id"),
                verdict,
                validator_confidence,
                final_score,
            )
        elif status == "needs_review":
            logger.info(
                "Issue %s kept as NEEDS_REVIEW by Validator; report_bucket=observations, "
                "validator_verdict=%s, validator_confidence=%s, final_score=%.2f.",
                raw_issue.get("id"),
                verdict,
                validator_confidence,
                final_score,
            )
        elif status == "uncertain" and verdict == "verified":
            logger.info(
                "Issue %s verified by Validator but kept as audit observation; "
                "report_bucket=observations, validator_confidence=%s, final_score=%.2f.",
                raw_issue.get("id"),
                validator_confidence,
                final_score,
            )
        elif status == "uncertain":
            logger.info(
                "Issue %s marked UNCERTAIN by Validator; report_bucket=observations, "
                "validator_confidence=%s, final_score=%.2f.",
                raw_issue.get("id"),
                validator_confidence,
                final_score,
            )
        else:
            logger.info(
                "Issue %s REJECTED by Validator; report_bucket=discarded, "
                "validator_verdict=%s, validator_confidence=%s, final_score=%.2f. Reason: %s",
                raw_issue.get("id"),
                verdict,
                validator_confidence,
                final_score,
                str(val_data.get("reasoning") or "")[:500],
            )
