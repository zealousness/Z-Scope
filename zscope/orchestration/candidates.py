"""Candidate ledger for focused subagent de-duplication."""

from __future__ import annotations

import hashlib
import json
import math
import re
import threading
from copy import deepcopy
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Literal, Mapping, Optional, Tuple, TYPE_CHECKING, cast

if TYPE_CHECKING:
    from .jobs.instance_results import FrozenJSON, InstanceKey, PendingCandidate

from .candidate_envelope import (
    CANDIDATE_SCHEMA_VERSION,
    DECISION_CONTEXT_VERSION,
    annotate_issue_identity,
    context_signature_for,
    occurrence_uid_for,
    validation_cluster_uid_for,
)
from .subagents import SubAgentTicket
from ..reporting.attribution import (
    FindingAttribution,
    finding_attribution_mapping_errors,
)

TERMINAL_DISPOSITIONS = frozenset(
    {
        "confirmed",
        "rejected_with_proof",
        "rejected_with_evidence",
        "suppressed_by_human_baseline",
        "suppressed_by_review_memory",
        "needs_review",
        "deferred_budget",
        "engine_failed",
        "interrupted",
        "deduplicated_alias",
        "shadow_observation",
    }
)
NONTERMINAL_STATUSES = frozenset({"pending", "queued", "planned", "running"})

PENDING_MANIFEST_SCHEMA = "zscope.instance-pending-manifest.v1"
PENDING_WIRE_ADAPTER_VERSION = "zscope.instance-pending-wire-adapter.v1"
_PENDING_WIRE_FIELDS = frozenset(
    {
        "candidate_schema_version",
        "candidate_uid",
        "candidate_id",
        "obligation_uid",
        "validation_cluster_uid",
        "history_key",
        "build_context_id",
        "decision_context_version",
        "evidence_hash",
        "decision_evidence_hash",
        "provenance_hashes",
        "evidence_hashes",
        "context_signature",
        "validation_contexts",
        "occurrence_uids",
        "occurrences",
        "entries",
        "call_paths",
        "entry_paths",
        "sources",
        "record_role",
        "status",
        "defect_class",
        "canonical_source",
        "canonical_sink",
        "root_cause_key",
        "dedup_key",
        "ticket",
    }
)


def _pending_merge_key(projection: Mapping[str, Any]) -> tuple[str, ...]:
    return tuple(
        projection[key]
        for key in (
            "build_context_id",
            "candidate_uid",
            "obligation_uid",
            "validation_cluster_uid",
            "evidence_hash",
            "context_signature",
        )
    )


def _pending_json(value: Any, ancestors: Optional[set[int]] = None) -> Any:
    """Detach known JSON views; never stringify or coerce unknown evidence."""
    if value is None or type(value) in (str, int, bool):
        return value
    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError("pending_record_nonfinite_number")
        return value
    if not isinstance(value, (dict, list)):
        raise ValueError("pending_record_non_json_evidence")
    parents = set() if ancestors is None else ancestors
    if id(value) in parents:
        raise ValueError("pending_record_recursive_evidence")
    parents.add(id(value))
    try:
        if isinstance(value, dict):
            if any(type(key) is not str for key in value):
                raise ValueError("pending_record_non_string_key")
            return {key: _pending_json(item, parents) for key, item in value.items()}
        return [_pending_json(item, parents) for item in value]
    finally:
        parents.remove(id(value))


def _pending_bytes(value: Any) -> bytes:
    return json.dumps(
        _pending_json(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


@dataclass(frozen=True)
class PendingRecordSnapshot:
    """One complete locked projection, independent of later ledger mutation."""

    records: Tuple["PendingCandidate", ...]
    manifest_json: "FrozenJSON"
    diagnostics_json: "FrozenJSON"


def _as_dict(value: Any) -> Dict[str, Any]:
    """Narrow candidate evidence mappings while preserving mutability."""
    return cast(Dict[str, Any], value) if isinstance(value, dict) else {}


@dataclass(frozen=True)
class CandidateRegistrationResult:
    """Summary returned by the shared candidate-to-ledger boundary."""

    submitted_issue_count: int
    registered_occurrence_count: int
    new_validation_group_count: int
    candidate_ids: Tuple[str, ...]


class CandidateRegistrar:
    """Canonical boundary for turning untrusted observations into obligations.

    Producers are deliberately not allowed to mutate ledger lifecycle state.
    In particular, an LLM discovery hypothesis enters as an open validation
    obligation even if its source payload claims a confirmed verdict.  Only
    the Validator-owned lifecycle path may later assign a terminal
    disposition.
    """

    def __init__(
        self,
        ledger: "CandidateLedger",
        *,
        project_id: str = "",
        project_root: str = "",
        revision: str = "",
        run_id: str = "",
        decision_fact_cache: Any = None,
    ) -> None:
        self.ledger = ledger
        self.project_id = str(project_id or ledger.project_id)
        self.project_root = str(project_root or ledger.project_root)
        self.revision = str(revision or ledger.revision)
        self.run_id = str(run_id or "")
        self.decision_fact_cache = decision_fact_cache

    @staticmethod
    def _ensure_explicit_attribution(issue: Dict[str, Any], *, producer_source: str) -> None:
        """Attach a strict v1 attribution before the candidate enters the Ledger.

        Existing producers may still describe provenance through legacy
        ``candidate_source``/``candidate_kind``/rule fields.  Those fields stay
        untouched and are used only to construct the explicit contract when it
        is absent.  A producer that already supplies ``attribution`` must supply
        a valid, versioned object; silently repairing a malformed explicit
        object would make formal attribution coverage unauditable.
        """

        explicit = issue.get("attribution")
        if explicit is not None:
            if not isinstance(explicit, Mapping):
                raise ValueError("candidate attribution must be an object")
            errors = finding_attribution_mapping_errors(explicit)
            if errors:
                raise ValueError("invalid candidate attribution: " + "; ".join(errors))
            issue["attribution"] = FindingAttribution.from_mapping(explicit).to_dict()
            return

        evidence_pack = issue.get("evidence_pack")
        evidence_pack = evidence_pack if isinstance(evidence_pack, Mapping) else {}
        evidence_sources = issue.get("evidence_sources")
        legacy_evidence_sources: Tuple[Any, ...]
        if isinstance(evidence_sources, str):
            legacy_evidence_sources = (evidence_sources,)
        elif isinstance(evidence_sources, (list, tuple, set, frozenset)):
            legacy_evidence_sources = tuple(evidence_sources)
        else:
            legacy_evidence_sources = ()
        raw_sources = [
            producer_source,
            issue.get("candidate_source"),
            issue.get("candidate_kind"),
            issue.get("finding_kind"),
            issue.get("signal_source"),
            evidence_pack.get("candidate_source"),
            evidence_pack.get("signal_source"),
            *legacy_evidence_sources,
        ]
        normalized = {
            str(value or "").strip().lower().replace("-", "_") for value in raw_sources if value
        }
        discovered: set[str] = set()
        if normalized & {"semantic_snapshot", "semantic_snapshot_hypothesis", "semantic_modeling"}:
            discovered.add("semantic_modeling")
        if any(
            "active_discovery" in value
            or "llm_observation" in value
            or value == "llm_active_discovery"
            for value in normalized
        ):
            discovered.add("llm_active_discovery")
        if any(
            "backend_signal" in value or value.startswith(("svf", "saber", "joern"))
            for value in normalized
        ):
            discovered.add("backend_signal")
        if (
            issue.get("rule")
            or issue.get("rule_id")
            or any(
                value == "deterministic_rule"
                or value.endswith("_rule")
                or value.startswith(("clang_", "cpp_", "java_local"))
                for value in normalized
            )
        ):
            discovered.add("deterministic_rule")
        if not discovered:
            raise ValueError(
                "candidate attribution cannot be inferred from legacy provenance fields"
            )

        detail_ids = {
            "semantic_modeling": str(
                issue.get("snapshot_version") or issue.get("id") or producer_source
            ),
            "llm_active_discovery": str(
                issue.get("audit_unit_uid")
                or issue.get("audit_unit_id")
                or issue.get("id")
                or producer_source
            ),
            "backend_signal": str(
                issue.get("signal_source") or issue.get("native_rule_id") or producer_source
            ),
            "deterministic_rule": str(issue.get("rule_id") or issue.get("rule") or producer_source),
        }
        issue["attribution"] = FindingAttribution(
            discovered_by=tuple(discovered),
            discovery_details=tuple(
                {"kind": kind, "source_id": detail_ids[kind]} for kind in sorted(discovered)
            ),
        ).to_dict()

    def register_issues(
        self,
        issues: Iterable[Dict[str, Any]],
        *,
        source: str,
        default_entry_identity: str = "",
        force_unconfirmed: bool = False,
    ) -> CandidateRegistrationResult:
        submitted = 0
        occurrences = 0
        new_groups = 0
        candidate_ids: List[str] = []
        seen_candidate_ids: set[str] = set()
        for ordinal, issue in enumerate(issues):
            if not isinstance(issue, dict):
                continue
            submitted += 1
            entry_identity = str(
                issue.get("entry_identity")
                or issue.get("entry_function")
                or issue.get("entry_func")
                or default_entry_identity
                or "__project__"
            )
            issue["entry_identity"] = entry_identity
            self._ensure_explicit_attribution(issue, producer_source=source)
            issue["record_role"] = "validation_obligation"
            issue["decision_fact_graph_v1"] = True
            issue["security_obligation_v1"] = True
            issue["decision_context_v31"] = True
            issue["decision_context_v32"] = True
            issue["decision_context_v33"] = True
            if force_unconfirmed:
                # These fields are producer assertions, not proof.  Keeping
                # them would allow an active-discovery model to bypass the
                # shared Validator's only terminal-disposition boundary.
                for key in (
                    "confirmed",
                    "is_confirmed",
                    "status",
                    "verdict",
                    "terminal_disposition",
                ):
                    issue.pop(key, None)
                issue["candidate_disposition"] = "needs_review"
                issue["discovery_status"] = "hypothesis"

            envelope = annotate_issue_identity(
                issue,
                project_id=self.project_id,
                project_root=self.project_root,
                revision=self.revision,
                entry_function=entry_identity,
                run_id=self.run_id,
                ordinal=ordinal,
                default_disposition="needs_review",
                decision_fact_cache=self.decision_fact_cache,
            )
            if force_unconfirmed and str(issue.get("rollout_visibility") or "").lower() == "shadow":
                # Decision-fact attachment owns its general promotion fields,
                # but a release rollout shadow is a stronger, independent
                # visibility gate.  Re-assert it at the registrar boundary so
                # no producer or fact refresh can promote the hypothesis.
                issue["candidate_promotion_eligible"] = False
                issue["candidate_promotion_reason"] = (
                    "conditional_snapshot_shadow"
                    if issue.get("candidate_kind") == "conditional_snapshot_observation"
                    and issue.get("candidate_source") == "semantic_snapshot"
                    else "active_discovery_rollout_shadow"
                )
                issue["candidate_promotion_terminal_status"] = "shadow_observation"
            evidence = dict(issue.get("evidence_pack") or {})
            for key in (
                "entry_exposure",
                "entry_origin",
                "entry_is_external_root",
                "is_internal_diff_root",
                "diff_focus",
            ):
                if key in issue:
                    evidence[key] = issue[key]
            evidence.update(
                {
                    "candidate_id": str(issue.get("candidate_id") or issue.get("id") or ""),
                    "candidate_schema_version": envelope.schema_version,
                    "build_context_id": envelope.build_context_id,
                    "identity_build_context_id": envelope.build_context_id,
                    "candidate_uid": envelope.candidate_uid,
                    "occurrence_uid": envelope.occurrence_uid,
                    "history_key": envelope.history_key,
                    "obligation_uid": envelope.obligation_uid,
                    "obligation_shape": envelope.obligation_shape,
                    "decision_context_version": envelope.decision_context_version,
                    "decision_fact_version": issue.get("decision_fact_version")
                    or envelope.decision_fact_version,
                    "decision_fact_coverage": issue.get("decision_fact_coverage"),
                    "decision_fact_slice": deepcopy(issue.get("decision_fact_slice") or {}),
                    "missing_fact_kinds": list(issue.get("missing_fact_kinds") or []),
                    "security_obligation": deepcopy(issue.get("security_obligation") or {}),
                    "candidate_promotion_eligible": issue.get("candidate_promotion_eligible"),
                    "candidate_promotion_reason": issue.get("candidate_promotion_reason"),
                    "candidate_promotion_terminal_status": issue.get(
                        "candidate_promotion_terminal_status"
                    ),
                    "evidence_hash": envelope.evidence_hash,
                    "decision_evidence_hash": envelope.decision_evidence_hash,
                    "provenance_hash": envelope.provenance_hash,
                    "validation_cluster_uid": envelope.validation_cluster_uid,
                    "context_signature": envelope.context_signature,
                    "entry_identity": entry_identity,
                    "record_role": "validation_obligation",
                    "defect_class": str(
                        issue.get("defect_class")
                        or issue.get("subcategory")
                        or issue.get("category")
                        or "security_review"
                    ),
                    "source": issue.get("source") or evidence.get("source"),
                    "sink": issue.get("sink") or evidence.get("sink"),
                    "resource": issue.get("resource_signature")
                    or issue.get("resource")
                    or evidence.get("resource"),
                    "positive_evidence": issue.get("positive_evidence") or [],
                    "negative_evidence": issue.get("negative_evidence") or [],
                    "candidate_payload": {
                        key: deepcopy(value)
                        for key, value in issue.items()
                        if key not in {"evidence_pack", "code_snippet", "candidate_payload"}
                    },
                }
            )
            raw_paths = issue.get("call_paths")
            if isinstance(raw_paths, list) and raw_paths and isinstance(raw_paths[0], list):
                call_paths = raw_paths
            else:
                raw_path = issue.get("call_path")
                call_paths = [raw_path] if isinstance(raw_path, list) else []
            if not call_paths:
                entry_paths = issue.get("entry_paths")
                if (
                    isinstance(entry_paths, list)
                    and entry_paths
                    and isinstance(entry_paths[0], list)
                ):
                    call_paths = entry_paths
            if not call_paths:
                call_paths = [[entry_identity]]

            for raw_path in call_paths:
                call_path = [str(item) for item in raw_path if str(item)]
                if not call_path:
                    call_path = [entry_identity]
                ticket = SubAgentTicket(
                    id=str(issue.get("candidate_id") or issue.get("id") or envelope.run_issue_uid),
                    skill=str(
                        issue.get("skill")
                        or issue.get("defect_class")
                        or issue.get("subcategory")
                        or issue.get("category")
                        or "security_review"
                    ),
                    task=str(
                        issue.get("description") or issue.get("root_cause") or "Validate candidate"
                    ),
                    trigger=str(
                        issue.get("rule") or issue.get("sink") or issue.get("category") or ""
                    ),
                    line=self._line_number(issue),
                    context_slice=str(issue.get("code_snippet") or ""),
                    priority_score=self.priority_score(issue),
                    priority_reasons=[str(source)],
                    origin=str(issue.get("source") or issue.get("location") or ""),
                    sink=str(issue.get("sink") or issue.get("location") or ""),
                    resource_kind=str(
                        issue.get("resource_signature") or issue.get("resource") or "unknown"
                    ),
                    source=str(issue.get("candidate_source") or source),
                    evidence=dict(evidence),
                )
                record, is_new = self.ledger.add(
                    ticket,
                    source=str(issue.get("candidate_source") or source),
                    call_path=call_path,
                    record_role="validation_obligation",
                    entry_identity=entry_identity,
                )
                occurrences += 1
                if is_new:
                    new_groups += 1
                if record.candidate_id not in seen_candidate_ids:
                    seen_candidate_ids.add(record.candidate_id)
                    candidate_ids.append(record.candidate_id)
                if force_unconfirmed and record.disposition:
                    raise RuntimeError(
                        "candidate registrar assigned a terminal disposition to a hypothesis"
                    )

        return CandidateRegistrationResult(
            submitted_issue_count=submitted,
            registered_occurrence_count=occurrences,
            new_validation_group_count=new_groups,
            candidate_ids=tuple(candidate_ids),
        )

    @staticmethod
    def _line_number(issue: Mapping[str, Any]) -> int:
        explicit = issue.get("line")
        if explicit not in (None, ""):
            try:
                return max(0, int(str(explicit)))
            except (TypeError, ValueError):
                pass
        matches = re.findall(r":(\d+)(?::|\b)", str(issue.get("location") or ""))
        return int(matches[-1]) if matches else 0

    @staticmethod
    def priority_score(issue: Mapping[str, Any]) -> int:
        explicit = issue.get("priority_score")
        if explicit not in (None, ""):
            try:
                return max(0, min(100, int(float(str(explicit)))))
            except (TypeError, ValueError):
                pass
        severity = str(issue.get("impact_level") or "").lower()
        base = {"critical": 95, "high": 85, "medium": 65, "low": 35}.get(severity, 60)
        try:
            confidence = float(issue.get("rule_confidence") or issue.get("confidence") or 0.0)
        except (TypeError, ValueError):
            confidence = 0.0
        return max(base, min(100, int(round(confidence * 100))))


@dataclass(frozen=True)
class CandidateOccurrence:
    """Immutable attribution for one entry/path occurrence."""

    occurrence_uid: str
    entry_identity: str
    call_paths: Tuple[Tuple[str, ...], ...] = ()
    context_signature: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "occurrence_uid": self.occurrence_uid,
            "entry_identity": self.entry_identity,
            "call_paths": [list(path) for path in self.call_paths],
            "context_signature": self.context_signature,
        }


@dataclass(frozen=True)
class ValidationGroupOutcome:
    """One immutable, reportable decision for a validation group.

    Candidate records are mutable while discovery and validation are in flight.
    A report must instead consume this projection, which has exactly one
    terminal disposition per validation cluster and retains occurrence
    attribution as aliases rather than additional findings.
    """

    validation_cluster_uid: str
    terminal_disposition: str
    decision_evidence_hash: str
    primary_occurrence_uid: str
    alias_occurrence_uids: Tuple[str, ...] = ()
    decision_proof: Mapping[str, Any] = field(default_factory=dict)
    validation_attempt_count: int = 0
    evidence_completion_status: str = "not_requested"
    engine_status: str = "complete"
    issue: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "validation_cluster_uid": self.validation_cluster_uid,
            "terminal_disposition": self.terminal_disposition,
            "candidate_disposition": self.terminal_disposition,
            "decision_evidence_hash": self.decision_evidence_hash,
            "primary_occurrence_uid": self.primary_occurrence_uid,
            "alias_occurrence_uids": list(self.alias_occurrence_uids),
            "occurrence_uids": (
                [
                    self.primary_occurrence_uid,
                    *self.alias_occurrence_uids,
                ]
                if self.primary_occurrence_uid
                else list(self.alias_occurrence_uids)
            ),
            "decision_proof": deepcopy(dict(self.decision_proof)),
            "validation_attempt_count": self.validation_attempt_count,
            "evidence_completion_status": self.evidence_completion_status,
            "engine_status": self.engine_status,
            "issue": deepcopy(dict(self.issue)),
        }


@dataclass
class CandidateRecord:
    """One canonical vulnerability candidate and all evidence paths that found it."""

    candidate_id: str
    dedup_key: str
    ticket: SubAgentTicket
    status: str = "pending"
    sources: List[str] = field(default_factory=list)
    call_paths: List[List[str]] = field(default_factory=list)
    duplicate_count: int = 0
    worker_report_id: Optional[str] = None
    defect_class: str = ""
    canonical_source: str = ""
    canonical_sink: str = ""
    root_cause_key: str = ""
    candidate_uid: str = ""
    history_key: str = ""
    obligation_uid: str = ""
    decision_context_version: str = DECISION_CONTEXT_VERSION
    evidence_hash: str = ""
    decision_evidence_hash: str = ""
    provenance_hashes: List[str] = field(default_factory=list)
    evidence_hashes: List[str] = field(default_factory=list)
    validation_cluster_uid: str = ""
    context_signature: str = ""
    context_signatures: List[str] = field(default_factory=list)
    occurrence_uids: List[str] = field(default_factory=list)
    occurrences: List[CandidateOccurrence] = field(default_factory=list)
    record_role: str = "triage_lead"
    disposition: str = ""
    decision_proof: Dict[str, Any] = field(default_factory=dict)
    terminal_issue: Dict[str, Any] = field(default_factory=dict)
    validation_attempt_count: int = 0
    evidence_completion_status: str = "not_requested"
    engine_status: str = "complete"
    schema_version: str = CANDIDATE_SCHEMA_VERSION

    def to_ticket(self) -> SubAgentTicket:
        ticket = self.ticket
        ticket.id = self.candidate_id
        ticket.sources = list(self.sources)
        ticket.call_paths = [list(path) for path in self.call_paths]
        ticket.dedup_key = self.dedup_key
        ticket.evidence.setdefault("candidate_record", {})
        ticket.evidence["candidate_record"].update(
            {
                "defect_class": self.defect_class,
                "canonical_source": self.canonical_source,
                "canonical_sink": self.canonical_sink,
                "root_cause_key": self.root_cause_key,
            }
        )
        return ticket

    def to_dict(self, include_context: bool = True) -> Dict[str, Any]:
        ticket_dict = self.to_ticket().to_dict()
        if not include_context:
            ticket_dict.pop("context_slice", None)
        return {
            "build_context_id": str((self.ticket.evidence or {}).get("build_context_id") or ""),
            "candidate_id": self.candidate_id,
            "dedup_key": self.dedup_key,
            "status": self.status,
            "duplicate_count": self.duplicate_count,
            "defect_class": self.defect_class,
            "canonical_source": self.canonical_source,
            "canonical_sink": self.canonical_sink,
            "root_cause_key": self.root_cause_key,
            "candidate_schema_version": self.schema_version,
            "candidate_uid": self.candidate_uid or self.candidate_id,
            "history_key": self.history_key,
            "obligation_uid": self.obligation_uid,
            "decision_context_version": self.decision_context_version,
            "evidence_hash": self.evidence_hash,
            "decision_evidence_hash": self.decision_evidence_hash,
            "provenance_hash": (self.provenance_hashes[0] if self.provenance_hashes else ""),
            "provenance_hashes": list(self.provenance_hashes),
            "evidence_hashes": list(self.evidence_hashes),
            "validation_cluster_uid": self.validation_cluster_uid,
            "context_signature": self.context_signature,
            "validation_contexts": list(self.context_signatures),
            "occurrence_uids": list(self.occurrence_uids),
            "alias_occurrence_uids": list(self.occurrence_uids[1:]),
            "occurrences": [item.to_dict() for item in self.occurrences],
            "occurrence_count": len(self.occurrence_uids),
            "grouped_alias_count": max(0, len(self.occurrence_uids) - 1),
            "entry_count": len(
                {item.entry_identity for item in self.occurrences if item.entry_identity}
            ),
            "entries": sorted(
                {item.entry_identity for item in self.occurrences if item.entry_identity}
            ),
            "record_role": self.record_role,
            "candidate_disposition": self.disposition,
            "decision_proof": deepcopy(self.decision_proof),
            "validation_attempt_count": self.validation_attempt_count,
            "evidence_completion_status": self.evidence_completion_status,
            "engine_status": self.engine_status,
            "sources": list(self.sources),
            "call_paths": [list(path) for path in self.call_paths],
            "entry_paths": [list(path) for path in self.call_paths],
            "worker_report_id": self.worker_report_id,
            "ticket": ticket_dict,
        }


@dataclass
class _RecordDedupSets:
    """Per-record O(1) membership sets maintained inside CandidateLedger."""

    evidence_hashes: set[str] = field(default_factory=set)
    provenance_hashes: set[str] = field(default_factory=set)
    context_signatures: set[str] = field(default_factory=set)
    sources: set[str] = field(default_factory=set)
    call_paths: set[Tuple[str, ...]] = field(default_factory=set)
    occurrence_uids: set[str] = field(default_factory=set)
    occurrences: set[CandidateOccurrence] = field(default_factory=set)
    indexed_entry_builds: set[Tuple[str, str]] = field(default_factory=set)


def _extend_unique(existing: List[Any], value: List[Any], *, copy_items: bool = False) -> None:
    """Append unseen items preserving order; O(len) when hashable, fallback otherwise."""
    if not value:
        return
    if len(existing) + len(value) <= 16:
        for item in value:
            if item not in existing:
                existing.append(deepcopy(item) if copy_items else item)
        return
    try:
        seen = set(existing)
    except TypeError:
        for item in value:
            if item not in existing:
                existing.append(deepcopy(item) if copy_items else item)
        return
    for item in value:
        try:
            if item not in seen:
                seen.add(item)
                existing.append(deepcopy(item) if copy_items else item)
        except TypeError:
            if item not in existing:
                existing.append(deepcopy(item) if copy_items else item)


class CandidateLedger:
    """Central de-duplication ledger for semantic, heuristic, and VA candidates."""

    def __init__(
        self,
        *,
        project_id: str = "project",
        project_root: str = "",
        revision: str = "",
    ) -> None:
        self._records_map: Dict[str, CandidateRecord] = {}
        self._by_candidate_id: Dict[str, List[CandidateRecord]] = {}
        self._keys_by_entry_build: Dict[Tuple[str, str], List[str]] = {}
        self._bad_ownership_keys: set[str] = set()
        self._record_sets: Dict[str, _RecordDedupSets] = {}
        self._indexes_dirty: bool = False
        self._lock = threading.RLock()
        from ..reporting.immutable_evidence import ImmutableEvidencePool

        self._terminal_evidence = ImmutableEvidencePool()
        self.project_id = self._normalize_project_id(project_id)
        self.project_root = str(project_root or "")
        self.revision = str(revision or "")
        self._frozen = False
        self._review_appendices: List["CandidateLedger"] = []

    @property
    def _records(self) -> Dict[str, CandidateRecord]:
        return self._records_map

    @_records.setter
    def _records(self, value: Dict[str, CandidateRecord]) -> None:
        self._records_map = value
        self._indexes_dirty = True

    def _ensure_indexes_locked(self) -> None:
        if not self._indexes_dirty:
            return
        self._by_candidate_id = {}
        self._keys_by_entry_build = {}
        self._bad_ownership_keys = set()
        self._record_sets = {}
        for key, record in self._records_map.items():
            self._by_candidate_id.setdefault(record.candidate_id, []).append(record)
            build = record.ticket.evidence.get("build_context_id") if isinstance(record.ticket.evidence, dict) else None
            if not isinstance(build, str) or not build or not record.occurrences:
                self._bad_ownership_keys.add(key)
            else:
                seen_eb: set[Tuple[str, str]] = set()
                for occ in record.occurrences:
                    eb = (occ.entry_identity, build)
                    if eb not in seen_eb:
                        seen_eb.add(eb)
                        self._keys_by_entry_build.setdefault(eb, []).append(key)
        self._indexes_dirty = False

    def _dedup_sets_for_locked(self, key: str, record: CandidateRecord) -> _RecordDedupSets:
        sets = self._record_sets.get(key)
        if sets is None:
            build = record.ticket.evidence.get("build_context_id") if isinstance(record.ticket.evidence, dict) else None
            indexed = (
                {(occ.entry_identity, build) for occ in record.occurrences}
                if isinstance(build, str) and build and record.occurrences
                else set()
            )
            sets = _RecordDedupSets(
                evidence_hashes=set(record.evidence_hashes),
                provenance_hashes=set(record.provenance_hashes),
                context_signatures=set(record.context_signatures),
                sources=set(record.sources),
                call_paths={tuple(p) for p in record.call_paths},
                occurrence_uids=set(record.occurrence_uids),
                occurrences=set(record.occurrences),
                indexed_entry_builds=indexed,
            )
            self._record_sets[key] = sets
            return sets
        if len(sets.evidence_hashes) != len(record.evidence_hashes):
            sets.evidence_hashes = set(record.evidence_hashes)
        if len(sets.provenance_hashes) != len(record.provenance_hashes):
            sets.provenance_hashes = set(record.provenance_hashes)
        if len(sets.context_signatures) != len(record.context_signatures):
            sets.context_signatures = set(record.context_signatures)
        if len(sets.sources) != len(record.sources):
            sets.sources = set(record.sources)
        if len(sets.call_paths) != len(record.call_paths):
            sets.call_paths = {tuple(p) for p in record.call_paths}
        if len(sets.occurrence_uids) != len(record.occurrence_uids):
            sets.occurrence_uids = set(record.occurrence_uids)
        if len(sets.occurrences) != len(record.occurrences):
            sets.occurrences = set(record.occurrences)
        return sets

    def pending_instance_snapshot(
        self,
        *,
        instance: "InstanceKey",
        entry_instances: Mapping[Tuple[str, str], "InstanceKey"],
    ) -> PendingRecordSnapshot:
        """Export all pending members for an exact instance under the ledger lock.

        The independently enumerated live identity list is compared with the
        detached projection before publishing the manifest. Unknown ownership
        or a terminal member invalidates the whole instance; it is never filtered
        away to manufacture an apparently complete empty result.
        """
        from dataclasses import asdict
        from .jobs.instance_results import FrozenJSON, PendingCandidate

        with self._lock:
            if self._frozen or self._review_appendices:
                raise ValueError("pending_export_ledger_not_open")
            self._ensure_indexes_locked()
            if self._bad_ownership_keys:
                raise ValueError("pending_record_ownership_unknown")
            candidate_keys: set[str] = set()
            for (entry_id, eb_build), keys in self._keys_by_entry_build.items():
                owner = entry_instances.get((entry_id, eb_build))
                if owner is None or owner.build_context_id != eb_build:
                    raise ValueError("pending_record_entry_binding_unknown")
                if owner.identity == instance.identity:
                    candidate_keys.update(keys)
            selected: list[tuple[CandidateRecord, tuple["InstanceKey", ...]]] = []
            live_members: list[dict[str, Any]] = []
            for key in sorted(candidate_keys):
                record = self._records_map[key]
                build = record.ticket.evidence.get("build_context_id")
                if not isinstance(build, str) or not build or not record.occurrences:
                    raise ValueError("pending_record_ownership_unknown")
                owners: dict[str, "InstanceKey"] = {}
                for occurrence in record.occurrences:
                    owner = entry_instances.get((occurrence.entry_identity, build))
                    if owner is None or owner.build_context_id != build:
                        raise ValueError("pending_record_entry_binding_unknown")
                    owners[owner.identity] = owner
                if instance.identity not in owners:
                    continue
                if owners[instance.identity] != instance:
                    raise ValueError("pending_record_instance_mismatch")
                if (
                    key != record.validation_cluster_uid
                    or not record.candidate_uid
                    or not record.obligation_uid
                    or record.status not in {"pending", "queued"}
                    or record.record_role not in {"triage_lead", "validation_obligation"}
                    or type(record.disposition) is not str
                    or record.disposition != ""
                    or type(record.decision_proof) is not dict
                    or record.decision_proof != {}
                    or type(record.terminal_issue) is not dict
                    or record.terminal_issue != {}
                    or type(record.validation_attempt_count) is not int
                    or record.validation_attempt_count != 0
                    or type(record.duplicate_count) is not int
                    or record.duplicate_count < 0
                    or record.evidence_completion_status != "not_requested"
                    or record.engine_status != "complete"
                    or record.worker_report_id is not None
                    or record.schema_version != CANDIDATE_SCHEMA_VERSION
                    or record.decision_context_version != DECISION_CONTEXT_VERSION
                ):
                    raise ValueError("pending_record_not_neutral")
                owner_tuple = tuple(owners[name] for name in sorted(owners))
                selected.append((record, owner_tuple))
                live_members.append(
                    {
                        "build_context_id": build,
                        "candidate_uid": record.candidate_uid,
                        "obligation_uid": record.obligation_uid,
                        "validation_cluster_uid": key,
                        "evidence_hash": record.evidence_hash,
                        "context_signature": record.context_signature,
                        "owner_instances": [asdict(owner) for owner in owner_tuple],
                        "record_role": record.record_role,
                        "duplicate_count": record.duplicate_count,
                        "occurrence_uids": list(record.occurrence_uids),
                        "occurrences": [occurrence.to_dict() for occurrence in record.occurrences],
                    }
                )
            result: list["PendingCandidate"] = []
            projections: list[dict[str, Any]] = []
            projected_members: list[dict[str, Any]] = []
            diagnostics: list[dict[str, Any]] = []
            for record, record_owners in selected:
                # to_ticket() updates ticket aliases. Perform that operation
                # only on a detached copy, preserving the live ledger bytes.
                detached = deepcopy(record)
                projection = _pending_json(detached.to_dict(include_context=True))
                projection["terminal_issue"] = {}
                projections.append(projection)
                projected_members.append(
                    {
                        key: projection[key]
                        for key in (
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
                    | {"owner_instances": [asdict(owner) for owner in record_owners]}
                )
                diagnostics.append(
                    {
                        "record_key": list(_pending_merge_key(projection)),
                        "duplicate_count": record.duplicate_count,
                    }
                )
                wire = {key: projection[key] for key in sorted(_PENDING_WIRE_FIELDS)}
                result.append(
                    PendingCandidate(
                        schema="zscope.instance-pending-record.v1",
                        candidate_uid=record.candidate_uid,
                        obligation_uid=record.obligation_uid,
                        validation_cluster_uid=record.validation_cluster_uid,
                        build_context_id=str(projection["build_context_id"]),
                        owner_instances=record_owners,
                        status=cast(Literal["pending", "queued"], record.status),
                        record_role=cast(
                            Literal["triage_lead", "validation_obligation"], record.record_role
                        ),
                        record_json=FrozenJSON(_pending_bytes(wire)),
                    )
                )
            if _pending_bytes(live_members) != _pending_bytes(projected_members):
                raise ValueError("pending_export_membership_changed")
            manifest = {
                "schema": PENDING_MANIFEST_SCHEMA,
                "wire_adapter": PENDING_WIRE_ADAPTER_VERSION,
                "instance": asdict(instance),
                "record_count": len(selected),
                "obligation_count": sum(
                    record.record_role == "validation_obligation" for record, _owners in selected
                ),
                "occurrence_count": sum(
                    len(record.occurrence_uids) for record, _owners in selected
                ),
                "occurrence_row_count": sum(
                    len(record.occurrences) for record, _owners in selected
                ),
                "members": live_members,
                "membership_sha256": hashlib.sha256(_pending_bytes(live_members)).hexdigest(),
                "records_sha256": hashlib.sha256(_pending_bytes(projections)).hexdigest(),
                "diagnostics_sha256": hashlib.sha256(_pending_bytes(diagnostics)).hexdigest(),
            }
            return PendingRecordSnapshot(
                tuple(result),
                FrozenJSON(_pending_bytes(manifest)),
                FrozenJSON(_pending_bytes(diagnostics)),
            )

    def export_pending_instance_records(
        self,
        *,
        instance: "InstanceKey",
        entry_instances: Mapping[Tuple[str, str], "InstanceKey"],
    ) -> Tuple["PendingCandidate", ...]:
        return self.pending_instance_snapshot(
            instance=instance, entry_instances=entry_instances
        ).records

    def export_all_pending_records(self, *, detach: bool = True) -> List[Dict[str, Any]]:
        """Export every open, strictly neutral ledger record for pre-validation recovery.

        Fails closed if the ledger is frozen, has review appendices, or contains
        any terminal/validated record.

        When ``detach`` is False (for immediate single-shot streaming serialization
        before validation mutates any record), nested read-only evidence subtrees
        are referenced without deep-copying multi-gigabyte AST/CFG dicts.
        """
        with self._lock:
            if self._frozen or self._review_appendices:
                raise ValueError("pending_export_ledger_not_open")
            exported: List[Dict[str, Any]] = []
            for key, record in sorted(self._records.items()):
                build = record.ticket.evidence.get("build_context_id")
                if not isinstance(build, str) or not build or not record.occurrences:
                    raise ValueError("pending_record_ownership_unknown")
                if (
                    key != record.validation_cluster_uid
                    or not record.candidate_uid
                    or not record.obligation_uid
                    or record.status not in {"pending", "queued"}
                    or record.record_role not in {"triage_lead", "validation_obligation"}
                    or type(record.disposition) is not str
                    or record.disposition != ""
                    or type(record.decision_proof) is not dict
                    or record.decision_proof != {}
                    or type(record.terminal_issue) is not dict
                    or record.terminal_issue != {}
                    or type(record.validation_attempt_count) is not int
                    or record.validation_attempt_count != 0
                    or type(record.duplicate_count) is not int
                    or record.duplicate_count < 0
                    or record.evidence_completion_status != "not_requested"
                    or record.engine_status != "complete"
                    or record.worker_report_id is not None
                    or record.schema_version != CANDIDATE_SCHEMA_VERSION
                    or record.decision_context_version != DECISION_CONTEXT_VERSION
                ):
                    raise ValueError("pending_record_not_neutral")
                raw_evidence = dict(record.ticket.evidence or {})
                existing_cr = raw_evidence.get("candidate_record")
                raw_cr = dict(existing_cr) if isinstance(existing_cr, Mapping) else {}
                raw_cr.update(
                    {
                        "defect_class": record.defect_class,
                        "canonical_source": record.canonical_source,
                        "canonical_sink": record.canonical_sink,
                        "root_cause_key": record.root_cause_key,
                    }
                )
                raw_evidence["candidate_record"] = raw_cr
                sources_list = list(record.sources)
                call_paths_list = [list(path) for path in record.call_paths]
                ticket_dict: Dict[str, Any] = {
                    "id": record.candidate_id,
                    "skill": record.ticket.skill,
                    "task": record.ticket.task,
                    "trigger": record.ticket.trigger,
                    "line": record.ticket.line,
                    "context_slice": record.ticket.context_slice,
                    "priority_score": record.ticket.priority_score,
                    "priority_reasons": record.ticket.priority_reasons or [],
                    "origin": record.ticket.origin,
                    "sink": record.ticket.sink,
                    "resource_kind": record.ticket.resource_kind,
                    "source": record.ticket.source,
                    "sources": sources_list or ([record.ticket.source] if record.ticket.source else []),
                    "call_paths": call_paths_list or [],
                    "dedup_key": record.dedup_key,
                    "evidence": raw_evidence,
                }
                raw_projection: Dict[str, Any] = {
                    "build_context_id": str((record.ticket.evidence or {}).get("build_context_id") or ""),
                    "candidate_id": record.candidate_id,
                    "dedup_key": record.dedup_key,
                    "status": record.status,
                    "defect_class": record.defect_class,
                    "canonical_source": record.canonical_source,
                    "canonical_sink": record.canonical_sink,
                    "root_cause_key": record.root_cause_key,
                    "candidate_schema_version": record.schema_version,
                    "candidate_uid": record.candidate_uid or record.candidate_id,
                    "history_key": record.history_key,
                    "obligation_uid": record.obligation_uid,
                    "decision_context_version": record.decision_context_version,
                    "evidence_hash": record.evidence_hash,
                    "decision_evidence_hash": record.decision_evidence_hash,
                    "provenance_hashes": list(record.provenance_hashes),
                    "evidence_hashes": list(record.evidence_hashes),
                    "validation_cluster_uid": record.validation_cluster_uid,
                    "context_signature": record.context_signature,
                    "validation_contexts": list(record.context_signatures),
                    "occurrence_uids": list(record.occurrence_uids),
                    "occurrences": [item.to_dict() for item in record.occurrences],
                    "entries": sorted(
                        {item.entry_identity for item in record.occurrences if item.entry_identity}
                    ),
                    "record_role": record.record_role,
                    "sources": sources_list,
                    "call_paths": call_paths_list,
                    "entry_paths": call_paths_list,
                    "ticket": ticket_dict,
                }
                if detach:
                    wire = {
                        field_name: _pending_json(raw_projection[field_name])
                        for field_name in sorted(_PENDING_WIRE_FIELDS)
                    }
                else:
                    wire = {
                        field_name: raw_projection[field_name]
                        for field_name in sorted(_PENDING_WIRE_FIELDS)
                    }
                exported.append(
                    {
                        "candidate_uid": record.candidate_uid,
                        "obligation_uid": record.obligation_uid,
                        "validation_cluster_uid": record.validation_cluster_uid,
                        "build_context_id": str(raw_projection["build_context_id"]),
                        "status": record.status,
                        "record_role": record.record_role,
                        "duplicate_count": record.duplicate_count,
                        "record": wire,
                    }
                )
            return exported

    def restore_all_pending_records(self, exported: Iterable[Mapping[str, Any]]) -> int:
        """Restore strictly neutral open records into an empty, open ledger."""
        from .jobs.instance_results import FrozenJSON, PendingCandidate

        with self._lock:
            if self._frozen or self._review_appendices or self._records:
                raise ValueError("pending_restore_ledger_not_empty_open")
            restored: Dict[str, CandidateRecord] = {}
            for env in exported:
                pending = PendingCandidate(
                    schema="zscope.instance-pending-record.v1",
                    candidate_uid=str(env["candidate_uid"]),
                    obligation_uid=str(env["obligation_uid"]),
                    validation_cluster_uid=str(env["validation_cluster_uid"]),
                    build_context_id=str(env["build_context_id"]),
                    owner_instances=(),
                    status=cast(Literal["pending", "queued"], env["status"]),
                    record_role=cast(
                        Literal["triage_lead", "validation_obligation"], env["record_role"]
                    ),
                    record_json=FrozenJSON(_pending_bytes(env["record"])),
                )
                record = self._pending_record_from_projection(
                    pending, duplicate_count=int(env["duplicate_count"])
                )
                if record.validation_cluster_uid in restored:
                    raise ValueError("pending_restore_duplicate_cluster")
                restored[record.validation_cluster_uid] = record
            self._records_map.update(restored)
            self._indexes_dirty = True
            return len(restored)

    @staticmethod
    def _pending_record_from_projection(
        pending: "PendingCandidate", *, duplicate_count: int
    ) -> CandidateRecord:
        def unique_strings(value: Any) -> list[str]:
            if not isinstance(value, list) or any(type(item) is not str for item in value):
                raise ValueError("pending_import_invalid_string_list")
            if len(set(value)) != len(value):
                raise ValueError("pending_import_duplicate_members")
            return list(value)

        def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
            result: dict[str, Any] = {}
            for key, value in items:
                if key in result:
                    raise ValueError("pending_import_duplicate_json_key")
                result[key] = value
            return result

        raw = json.loads(pending.record_json, object_pairs_hook=pairs)
        if not isinstance(raw, dict) or _pending_bytes(raw) != pending.record_json:
            raise ValueError("pending_import_noncanonical_record")
        if set(raw) != _PENDING_WIRE_FIELDS:
            raise ValueError("pending_import_incomplete_wire_projection")
        if type(duplicate_count) is not int or duplicate_count < 0:
            raise ValueError("pending_import_invalid_diagnostic_count")
        uids = unique_strings(raw.get("occurrence_uids"))
        hashes = unique_strings(raw.get("provenance_hashes"))
        raw.update(
            candidate_disposition="",
            decision_proof={},
            terminal_issue={},
            validation_attempt_count=0,
            evidence_completion_status="not_requested",
            engine_status="complete",
            worker_report_id=None,
            duplicate_count=duplicate_count,
            provenance_hash=hashes[0] if hashes else "",
            alias_occurrence_uids=uids[1:],
            occurrence_count=len(uids),
            grouped_alias_count=max(0, len(uids) - 1),
            entry_count=len(raw["entries"]),
        )
        if (
            raw.get("candidate_schema_version") != CANDIDATE_SCHEMA_VERSION
            or raw.get("decision_context_version") != DECISION_CONTEXT_VERSION
            or raw.get("status") not in {"pending", "queued"}
            or raw.get("record_role") not in {"triage_lead", "validation_obligation"}
            or raw.get("candidate_disposition") != ""
            or raw.get("decision_proof") != {}
            or raw.get("terminal_issue") != {}
            or type(raw.get("validation_attempt_count")) is not int
            or raw.get("validation_attempt_count") != 0
            or raw.get("evidence_completion_status") != "not_requested"
            or raw.get("engine_status") != "complete"
            or raw.get("worker_report_id") is not None
        ):
            raise ValueError("pending_import_not_neutral")
        for key, value in (
            ("candidate_uid", pending.candidate_uid),
            ("obligation_uid", pending.obligation_uid),
            ("validation_cluster_uid", pending.validation_cluster_uid),
            ("build_context_id", pending.build_context_id),
            ("record_role", pending.record_role),
            ("status", pending.status),
        ):
            if raw.get(key) != value or not value:
                raise ValueError("pending_import_coordinate_mismatch")
        text_fields = (
            "candidate_id",
            "dedup_key",
            "history_key",
            "defect_class",
            "canonical_source",
            "canonical_sink",
            "root_cause_key",
            "evidence_hash",
            "decision_evidence_hash",
            "context_signature",
        )
        if any(type(raw.get(key)) is not str for key in text_fields):
            raise ValueError("pending_import_invalid_scalar")
        if not all(
            raw[key]
            for key in (
                "candidate_id",
                "dedup_key",
                "evidence_hash",
                "decision_evidence_hash",
                "context_signature",
            )
        ):
            raise ValueError("pending_import_missing_identity")
        if type(raw.get("duplicate_count")) is not int or raw["duplicate_count"] < 0:
            raise ValueError("pending_import_invalid_duplicate_count")
        ticket_json = raw.get("ticket")
        if not isinstance(ticket_json, dict):
            raise ValueError("pending_import_missing_ticket")
        from dataclasses import fields

        if set(ticket_json) != {item.name for item in fields(SubAgentTicket)}:
            raise ValueError("pending_import_incomplete_ticket")
        ticket = SubAgentTicket(**_pending_json(ticket_json))
        if (
            ticket.id != raw["candidate_id"]
            or ticket.dedup_key != raw["dedup_key"]
            or not isinstance(ticket.evidence, dict)
            or ticket.evidence.get("build_context_id") != pending.build_context_id
        ):
            raise ValueError("pending_import_ticket_identity_mismatch")
        for key in (
            "candidate_uid",
            "obligation_uid",
            "validation_cluster_uid",
            "evidence_hash",
            "context_signature",
        ):
            carried = ticket.evidence.get(key)
            if carried not in (None, "", raw[key]):
                raise ValueError("pending_import_ticket_evidence_identity_mismatch")
        payload = ticket.evidence.get("candidate_payload")
        if (
            not isinstance(payload, dict)
            or payload.get("build_context_id") != pending.build_context_id
        ):
            raise ValueError("pending_import_missing_full_candidate_payload")
        uids = unique_strings(raw.get("occurrence_uids"))
        occurrences: list[CandidateOccurrence] = []
        for occurrence in raw.get("occurrences", ()):
            if not isinstance(occurrence, dict) or set(occurrence) != {
                "occurrence_uid",
                "entry_identity",
                "call_paths",
                "context_signature",
            }:
                raise ValueError("pending_import_invalid_occurrence")
            if any(
                type(occurrence[key]) is not str or not occurrence[key]
                for key in ("occurrence_uid", "entry_identity", "context_signature")
            ):
                raise ValueError("pending_import_incomplete_occurrence")
            paths = occurrence["call_paths"]
            if not isinstance(paths, list) or any(
                not isinstance(path, list) or any(type(item) is not str for item in path)
                for path in paths
            ):
                raise ValueError("pending_import_invalid_call_paths")
            occurrences.append(
                CandidateOccurrence(
                    occurrence_uid=occurrence["occurrence_uid"],
                    entry_identity=occurrence["entry_identity"],
                    call_paths=tuple(tuple(path) for path in paths),
                    context_signature=occurrence["context_signature"],
                )
            )
        if not occurrences or {occurrence.occurrence_uid for occurrence in occurrences} != set(
            uids
        ):
            raise ValueError("pending_import_occurrence_membership_mismatch")
        record = CandidateRecord(
            candidate_id=raw["candidate_id"],
            dedup_key=raw["dedup_key"],
            ticket=ticket,
            status=pending.status,
            sources=unique_strings(raw.get("sources")),
            call_paths=_pending_json(raw["call_paths"]),
            duplicate_count=raw["duplicate_count"],
            defect_class=raw["defect_class"],
            canonical_source=raw["canonical_source"],
            canonical_sink=raw["canonical_sink"],
            root_cause_key=raw["root_cause_key"],
            candidate_uid=pending.candidate_uid,
            history_key=raw["history_key"],
            obligation_uid=pending.obligation_uid,
            decision_context_version=raw["decision_context_version"],
            evidence_hash=raw["evidence_hash"],
            decision_evidence_hash=raw["decision_evidence_hash"],
            provenance_hashes=unique_strings(raw["provenance_hashes"]),
            evidence_hashes=unique_strings(raw["evidence_hashes"]),
            validation_cluster_uid=pending.validation_cluster_uid,
            context_signature=raw["context_signature"],
            context_signatures=unique_strings(raw["validation_contexts"]),
            occurrence_uids=uids,
            occurrences=occurrences,
            record_role=pending.record_role,
        )
        projection = record.to_dict(include_context=True)
        projection["terminal_issue"] = {}
        if (
            _pending_bytes({key: projection[key] for key in sorted(_PENDING_WIRE_FIELDS)})
            != pending.record_json
        ):
            raise ValueError("pending_import_projection_not_lossless")
        return record

    @staticmethod
    def _join_pending_records(
        existing: CandidateRecord, incoming: CandidateRecord
    ) -> CandidateRecord:
        left, right = deepcopy(existing), deepcopy(incoming)
        a, b = left.to_dict(True), right.to_dict(True)
        union_fields = (
            "sources",
            "call_paths",
            "entry_paths",
            "validation_contexts",
            "provenance_hashes",
            "evidence_hashes",
            "occurrence_uids",
            "occurrences",
        )
        derived = (
            "duplicate_count",
            "provenance_hash",
            "alias_occurrence_uids",
            "occurrence_count",
            "grouped_alias_count",
            "entry_count",
            "entries",
        )
        for projection in (a, b):
            for key in (*union_fields, *derived):
                projection.pop(key)
            for key in ("sources", "call_paths", "priority_reasons"):
                projection["ticket"].pop(key)
        if _pending_bytes(a) != _pending_bytes(b):
            raise ValueError("pending_import_conflicting_record_payload")

        def joined(first: list[Any], second: list[Any]) -> list[Any]:
            result = deepcopy(first)
            for item in second:
                if item not in result:
                    result.append(deepcopy(item))
            return result

        for attr in (
            "sources",
            "call_paths",
            "context_signatures",
            "provenance_hashes",
            "evidence_hashes",
            "occurrence_uids",
            "occurrences",
        ):
            setattr(left, attr, joined(getattr(left, attr), getattr(right, attr)))
        left.ticket.priority_reasons = joined(
            left.ticket.priority_reasons, right.ticket.priority_reasons
        )
        left.ticket.sources = list(left.sources)
        left.ticket.call_paths = deepcopy(left.call_paths)
        left.duplicate_count = max(left.duplicate_count, right.duplicate_count)
        return left

    def _stage_pending_instance_records(
        self,
        *,
        records: Tuple["PendingCandidate", ...],
        allowed_instances: Mapping[str, "InstanceKey"],
        diagnostics: Mapping[tuple[str, ...], int],
        entry_instances: Mapping[Tuple[str, str], "InstanceKey"],
    ) -> Dict[str, CandidateRecord]:
        if self._frozen or self._review_appendices:
            raise ValueError("pending_import_ledger_not_open")
        expected_keys = {_pending_merge_key(json.loads(record.record_json)) for record in records}
        if set(diagnostics) != expected_keys:
            raise ValueError("pending_import_orphan_or_missing_diagnostics")
        staged = dict(self._records)
        for pending in records:
            if not pending.owner_instances:
                raise ValueError("pending_import_no_owner")
            for owner in pending.owner_instances:
                if (
                    allowed_instances.get(owner.identity) != owner
                    or owner.build_context_id != pending.build_context_id
                ):
                    raise ValueError("pending_import_owner_not_in_current_plan")
            wire = json.loads(pending.record_json)
            merge_key = _pending_merge_key(wire)
            if merge_key not in diagnostics:
                raise ValueError("pending_import_missing_record_diagnostics")
            incoming = self._pending_record_from_projection(
                pending, duplicate_count=diagnostics[merge_key]
            )
            mapped = {
                entry_instances.get((occurrence.entry_identity, pending.build_context_id))
                for occurrence in incoming.occurrences
            }
            if None in mapped or mapped != set(pending.owner_instances):
                raise ValueError("pending_import_occurrence_owner_mismatch")
            key = pending.validation_cluster_uid
            if key in staged:
                staged[key] = self._join_pending_records(staged[key], incoming)
            else:
                staged[key] = incoming
        return staged

    def restore_pending_instance_records(
        self,
        *,
        records: Tuple["PendingCandidate", ...],
        allowed_instances: Mapping[str, "InstanceKey"],
        diagnostics: Optional[Mapping[tuple[str, ...], int]] = None,
        entry_instances: Optional[Mapping[Tuple[str, str], "InstanceKey"]] = None,
    ) -> None:
        """Commit the complete chosen batch once; a late conflict changes nothing."""
        with self._lock:
            if records and (diagnostics is None or entry_instances is None):
                raise ValueError("pending_import_complete_manifest_required")
            staged = self._stage_pending_instance_records(
                records=records,
                allowed_instances=allowed_instances,
                diagnostics=diagnostics or {},
                entry_instances=entry_instances or {},
            )
            self._records = staged

    def attach_review_appendix(self, ledger: "CandidateLedger") -> None:
        """Attach a separately frozen discovery generation without reopening this ledger."""
        if ledger is self or ledger._review_appendices or not ledger._frozen:
            raise ValueError("review appendix must be frozen and exactly one generation")
        with self._lock:
            if ledger not in self._review_appendices:
                self._review_appendices.append(ledger)

    def restore_review_candidate(self, issue: Dict[str, Any]) -> None:
        """Restore a driver-verified checkpoint without recomputing identity.

        Restoration is distinct from registering a newly discovered candidate:
        the original UID/cluster and evidence hashes bind the prior result.
        """
        if not issue.get("candidate_uid") or not issue.get("validation_cluster_uid"):
            raise ValueError("review restoration requires frozen candidate and cluster identities")
        evidence = deepcopy(issue.get("evidence_pack") or {})
        for key in (
            "build_context_id",
            "identity_build_context_id",
            "candidate_uid",
            "validation_cluster_uid",
            "obligation_uid",
            "evidence_hash",
            "decision_evidence_hash",
            "context_signature",
            "history_key",
            "defect_class",
            "decision_context_version",
            "source",
            "sink",
        ):
            if issue.get(key) is not None:
                evidence[key] = deepcopy(issue[key])
        evidence["candidate_payload"] = {
            key: deepcopy(value)
            for key, value in issue.items()
            if key not in {"evidence_pack", "review_validation_evidence", "review_function_context"}
        }
        ticket = SubAgentTicket(
            id=str(issue.get("id") or issue["candidate_uid"]),
            skill=str(issue.get("skill") or issue.get("category") or "security_review"),
            task=str(issue.get("description") or "Review candidate"),
            trigger=str(issue.get("rule_id") or issue.get("category") or ""),
            context_slice=str(
                issue.get("review_function_context") or issue.get("code_snippet") or ""
            ),
            line=CandidateRegistrar._line_number(issue),
            source=str(issue.get("candidate_source") or "review_checkpoint"),
            origin=str(issue.get("source") or ""),
            sink=str(issue.get("sink") or ""),
            evidence=evidence,
        )
        self.add(
            ticket,
            source=ticket.source,
            record_role="validation_obligation",
            entry_identity=str(issue.get("entry_identity") or issue.get("function") or ""),
        )

    def add(
        self,
        ticket: SubAgentTicket,
        source: str,
        call_path: Optional[Iterable[str]] = None,
        *,
        record_role: str = "triage_lead",
        entry_identity: str = "",
    ) -> Tuple[CandidateRecord, bool]:
        with self._lock:
            if self._frozen:
                raise RuntimeError("candidate ledger is frozen")
            self._ensure_indexes_locked()
            dedup_key = self.canonical_key(ticket)
            normalized_path = [str(item) for item in (call_path or []) if str(item)]
            evidence = ticket.evidence if isinstance(ticket.evidence, dict) else {}
            context_signature = str(
                evidence.get("context_signature") or ""
            ) or self._context_signature(ticket, normalized_path)
            candidate_uid = str(evidence.get("candidate_uid") or "") or self._candidate_uid(
                dedup_key
            )
            history_key = str(evidence.get("history_key") or "") or self._history_key(dedup_key)
            evidence_hash = str(evidence.get("evidence_hash") or "") or self._evidence_hash(ticket)
            decision_evidence_hash = str(
                evidence.get("decision_evidence_hash") or ""
            ) or self._decision_evidence_hash(ticket, candidate_uid)
            obligation_uid = str(evidence.get("obligation_uid") or "") or candidate_uid
            decision_context_version = str(
                evidence.get("decision_context_version") or DECISION_CONTEXT_VERSION
            )
            evidence.setdefault("obligation_uid", obligation_uid)
            evidence.setdefault("decision_context_version", decision_context_version)
            validation_cluster_uid = str(
                evidence.get("validation_cluster_uid") or ""
            ) or validation_cluster_uid_for(
                candidate_uid,
                decision_evidence_hash=decision_evidence_hash,
                validator_contract=evidence.get("validator_contract")
                or evidence.get("validation_requirements"),
                obligation_uid=obligation_uid,
                decision_context_version=decision_context_version,
            )
            provenance_hash = str(evidence.get("provenance_hash") or "") or self._provenance_hash(
                ticket, source
            )
            validation_key = validation_cluster_uid
            record = self._records_map.get(validation_key)
            is_new = record is None
            if record is None:
                record = CandidateRecord(
                    candidate_id=self._candidate_id(validation_key),
                    dedup_key=dedup_key,
                    ticket=ticket,
                    defect_class=self._ticket_defect_class(ticket),
                    canonical_source=self._ticket_source(ticket),
                    canonical_sink=self._ticket_sink(ticket),
                    root_cause_key=self._ticket_root_cause_key(ticket, dedup_key),
                    candidate_uid=candidate_uid,
                    history_key=history_key,
                    obligation_uid=obligation_uid,
                    decision_context_version=decision_context_version,
                    evidence_hash=evidence_hash,
                    decision_evidence_hash=decision_evidence_hash,
                    provenance_hashes=[provenance_hash] if provenance_hash else [],
                    evidence_hashes=[evidence_hash] if evidence_hash else [],
                    validation_cluster_uid=validation_cluster_uid,
                    context_signature=context_signature,
                    context_signatures=[context_signature] if context_signature else [],
                    record_role=(
                        "validation_obligation"
                        if record_role == "validation_obligation"
                        else "triage_lead"
                    ),
                    status=("queued" if record_role == "validation_obligation" else "pending"),
                    disposition=(""),
                )
                self._records_map[validation_key] = record
                self._by_candidate_id.setdefault(record.candidate_id, []).append(record)
                rsets = _RecordDedupSets(
                    evidence_hashes={evidence_hash} if evidence_hash else set(),
                    provenance_hashes={provenance_hash} if provenance_hash else set(),
                    context_signatures={context_signature} if context_signature else set(),
                )
                self._record_sets[validation_key] = rsets
            else:
                rsets = self._dedup_sets_for_locked(validation_key, record)
                record.duplicate_count += 1
                self._merge_ticket_evidence(record.ticket, ticket)
                if (
                    record_role == "validation_obligation"
                    and record.record_role != "validation_obligation"
                ):
                    record.record_role = "validation_obligation"
                    record.status = "queued"
                    record.disposition = ""
                if ticket.priority_score > record.ticket.priority_score:
                    ticket.id = record.ticket.id
                    self._merge_ticket_evidence(ticket, record.ticket)
                    record.ticket = ticket
                if evidence_hash and evidence_hash not in rsets.evidence_hashes:
                    rsets.evidence_hashes.add(evidence_hash)
                    record.evidence_hashes.append(evidence_hash)
                if provenance_hash and provenance_hash not in rsets.provenance_hashes:
                    rsets.provenance_hashes.add(provenance_hash)
                    record.provenance_hashes.append(provenance_hash)
                if context_signature and context_signature not in rsets.context_signatures:
                    rsets.context_signatures.add(context_signature)
                    record.context_signatures.append(context_signature)

            if source and source not in rsets.sources:
                rsets.sources.add(source)
                record.sources.append(source)

            if normalized_path:
                path_tuple = tuple(normalized_path)
                if path_tuple not in rsets.call_paths:
                    rsets.call_paths.add(path_tuple)
                    record.call_paths.append(normalized_path)
            occurrence_uid = str(evidence.get("occurrence_uid") or "") or self._occurrence_uid(
                record.candidate_uid,
                normalized_path,
                entry_identity=str(evidence.get("entry_identity") or ""),
            )
            if occurrence_uid not in rsets.occurrence_uids:
                rsets.occurrence_uids.add(occurrence_uid)
                record.occurrence_uids.append(occurrence_uid)
            resolved_entry = str(
                entry_identity
                or evidence.get("entry_identity")
                or (normalized_path[0] if normalized_path else "")
            )
            occurrence = CandidateOccurrence(
                occurrence_uid=occurrence_uid,
                entry_identity=resolved_entry,
                call_paths=(tuple(normalized_path),) if normalized_path else (),
                context_signature=context_signature,
            )
            if occurrence not in rsets.occurrences:
                rsets.occurrences.add(occurrence)
                record.occurrences.append(occurrence)

            rec_build = (
                record.ticket.evidence.get("build_context_id")
                if isinstance(record.ticket.evidence, dict)
                else None
            )
            if not isinstance(rec_build, str) or not rec_build or not record.occurrences:
                self._bad_ownership_keys.add(validation_key)
            else:
                if validation_key in self._bad_ownership_keys:
                    self._bad_ownership_keys.discard(validation_key)
                    for occ in record.occurrences:
                        eb = (occ.entry_identity, rec_build)
                        if eb not in rsets.indexed_entry_builds:
                            rsets.indexed_entry_builds.add(eb)
                            self._keys_by_entry_build.setdefault(eb, []).append(validation_key)
                else:
                    eb = (occurrence.entry_identity, rec_build)
                    if eb not in rsets.indexed_entry_builds:
                        rsets.indexed_entry_builds.add(eb)
                        self._keys_by_entry_build.setdefault(eb, []).append(validation_key)

            return record, is_new

    def add_many(
        self,
        tickets: Iterable[SubAgentTicket],
        source: str,
        call_path: Optional[Iterable[str]] = None,
    ) -> None:
        for ticket in tickets:
            self.add(ticket, source=source, call_path=call_path)

    def pending_tickets(self) -> List[SubAgentTicket]:
        with self._lock:
            return [
                record.to_ticket()
                for record in self._records.values()
                if record.status == "pending"
            ]

    def mark_planned(self, tickets: Iterable[SubAgentTicket]) -> None:
        ids = {ticket.id for ticket in tickets}
        with self._lock:
            self._ensure_indexes_locked()
            for cid in ids:
                for record in self._by_candidate_id.get(cid, ()):
                    record.status = "planned"

    def claim_pending(self, tickets: Iterable[SubAgentTicket]) -> List[SubAgentTicket]:
        """Atomically claim pending candidates for exactly one worker/entry."""
        requested = [ticket for ticket in tickets]
        requested_ids = {ticket.id for ticket in requested}
        claimed_ids: set[str] = set()
        with self._lock:
            self._ensure_indexes_locked()
            for cid in requested_ids:
                for record in self._by_candidate_id.get(cid, ()):
                    if record.status == "pending":
                        record.status = "planned"
                        claimed_ids.add(record.candidate_id)
        return [ticket for ticket in requested if ticket.id in claimed_ids]

    def mark_unassigned(self, tickets: Iterable[SubAgentTicket]) -> None:
        ids = {ticket.id for ticket in tickets}
        with self._lock:
            self._ensure_indexes_locked()
            for cid in ids:
                for record in self._by_candidate_id.get(cid, ()):
                    if record.status == "pending":
                        # Investigator ticket budgets are soft triage policy.  A
                        # lead that was not assigned is not a failed validation
                        # obligation and must not become a security finding.
                        record.status = "triage_unassigned"
                        record.disposition = ""

    def mark_reported(self, reports: Iterable[Dict[str, Any]]) -> None:
        """Record investigator completion without treating it as validation."""
        with self._lock:
            self._ensure_indexes_locked()
            for report in reports:
                ticket = report.get("ticket") or {}
                candidate_id = ticket.get("id") or ticket.get("candidate_id")
                if not candidate_id:
                    continue
                for record in self._by_candidate_id.get(candidate_id, ()):
                    # A deep worker is an evidence producer, not a proof
                    # authority.  It must never turn a queued validation
                    # obligation into a security review finding.
                    if record.record_role == "validation_obligation":
                        record.evidence_completion_status = "evidence_collected"
                    else:
                        report_status = str(report.get("status") or "analyzed").lower()
                        record.status = (
                            "triage_failed"
                            if report_status in {"failed", "engine_failed"}
                            else "investigated"
                        )
                        record.disposition = ""
                    record.worker_report_id = candidate_id
                    break

    def mark_issue_terminal(
        self,
        issue: Dict[str, Any],
        *,
        disposition: str,
        status: str = "",
    ) -> int:
        """Backfill the main validator disposition into matching records."""

        pack = _as_dict(issue.get("evidence_pack"))
        occurrence_uid = str(issue.get("occurrence_uid") or pack.get("occurrence_uid") or "")
        candidate_uid = str(issue.get("candidate_uid") or pack.get("candidate_uid") or "")
        evidence_hash = str(issue.get("evidence_hash") or pack.get("evidence_hash") or "")
        context_signature = str(
            issue.get("context_signature") or pack.get("context_signature") or ""
        )
        validation_cluster_uid = str(
            issue.get("validation_cluster_uid") or pack.get("validation_cluster_uid") or ""
        )
        has_exact_validation_identity = bool(candidate_uid and evidence_hash and context_signature)
        if not occurrence_uid and not has_exact_validation_identity and not validation_cluster_uid:
            return 0

        updated = 0
        with self._lock:
            candidates: Iterable[CandidateRecord]
            if validation_cluster_uid:
                direct = self._records.get(validation_cluster_uid)
                if direct is not None and direct.validation_cluster_uid == validation_cluster_uid:
                    candidates = (direct,)
                else:
                    candidates = self._records.values()
            else:
                candidates = self._records.values()
            for record in candidates:
                if validation_cluster_uid:
                    matches = record.validation_cluster_uid == validation_cluster_uid
                elif has_exact_validation_identity:
                    matches = bool(
                        record.candidate_uid == candidate_uid
                        and record.evidence_hash == evidence_hash
                        and record.context_signature == context_signature
                    )
                else:
                    matches = occurrence_uid in record.occurrence_uids
                if not matches:
                    continue
                record.disposition = (
                    disposition if disposition in TERMINAL_DISPOSITIONS else "needs_review"
                )
                record.status = status or record.disposition
                # Rebase the original ticket too: a checkpoint-backed view can
                # otherwise retain its entire private decoder after completion.
                record.ticket.evidence = self._terminal_evidence.clone(record.ticket.evidence)
                record.terminal_issue = self._terminal_evidence.clone(issue)
                proof = issue.get("decision_proof") or issue.get("rejection_proof")
                record.decision_proof = (
                    self._terminal_evidence.clone(proof) if isinstance(proof, dict) else {}
                )
                record.evidence_completion_status = str(
                    issue.get("evidence_completion_status") or record.evidence_completion_status
                )
                record.engine_status = str(
                    issue.get("engine_status")
                    or (
                        "failed"
                        if record.disposition == "engine_failed"
                        else "interrupted" if record.disposition == "interrupted" else "complete"
                    )
                )
                updated += 1
        return updated

    def mark_validation_running(self, issue: Mapping[str, Any]) -> int:
        """Claim a validation group without assigning a security disposition."""

        pack = _as_dict(issue.get("evidence_pack"))
        cluster_uid = str(
            issue.get("validation_cluster_uid") or pack.get("validation_cluster_uid") or ""
        )
        if not cluster_uid:
            return 0
        with self._lock:
            record = self._records.get(cluster_uid)
            if record is None or record.record_role != "validation_obligation":
                return 0
            if record.disposition in TERMINAL_DISPOSITIONS:
                return 0
            record.status = "running"
            record.validation_attempt_count += 1
            return 1

    def records(self) -> List[CandidateRecord]:
        with self._lock:
            return list(self._records.values())

    def lifecycle_snapshot(
        self,
        *,
        entry_identity: str = "",
        include_triage: bool = False,
    ) -> Dict[str, Any]:
        """Atomically project immutable lifecycle data for reporting.

        Report assemblers consume this snapshot and never traverse the shared
        mutable ledger directly.
        """

        with self._lock:
            projected: List[Dict[str, Any]] = []
            for record in self._records.values():
                if not include_triage and record.record_role != "validation_obligation":
                    continue
                value = record.to_dict(include_context=False)
                occurrences = [
                    item.to_dict()
                    for item in record.occurrences
                    if not entry_identity or item.entry_identity == entry_identity
                ]
                if entry_identity and not occurrences:
                    continue
                if occurrences:
                    value["occurrences"] = occurrences
                    value["occurrence_uids"] = [item["occurrence_uid"] for item in occurrences]
                    value["call_paths"] = [
                        path for item in occurrences for path in item.get("call_paths", [])
                    ]
                    value["entries"] = sorted(
                        {
                            str(item.get("entry_identity") or "")
                            for item in occurrences
                            if item.get("entry_identity")
                        }
                    )
                    value["entry_count"] = len(value["entries"])
                    value["occurrence_count"] = len(value["occurrence_uids"])
                projected.append(value)
            projected.sort(
                key=lambda item: (
                    str(item.get("validation_cluster_uid") or ""),
                    str(item.get("candidate_uid") or ""),
                )
            )
            outcomes = []
            for record in self._records.values():
                if record.record_role != "validation_obligation":
                    continue
                outcome = self._outcome_for_record(
                    record,
                    entry_identity=entry_identity,
                )
                if outcome is not None:
                    outcomes.append(outcome)
            outcomes.sort(key=lambda item: item.validation_cluster_uid)
            result: Dict[str, Any] = {
                "candidate_schema_version": CANDIDATE_SCHEMA_VERSION,
                "entry_identity": entry_identity,
                "records": projected,
                "outcomes": [item.to_dict() for item in outcomes],
                "summary": self._summary_unlocked(),
            }
            for appendix in self._review_appendices:
                extra = appendix.lifecycle_snapshot(
                    entry_identity=entry_identity, include_triage=include_triage
                )
                result["records"].extend(extra["records"])
                result["outcomes"].extend(extra["outcomes"])
                result["summary"]["review_appendix_count"] = int(
                    result["summary"].get("review_appendix_count", 0)
                ) + len(extra["records"])
                for key in (
                    "total",
                    "validation_group_count",
                    "triage_lead_count",
                    "raw_occurrence_count",
                    "nonterminal_validation_count",
                    "duplicates_merged",
                ):
                    result["summary"][key] += extra["summary"][key]
                for key in ("by_status", "by_disposition", "triage_by_status"):
                    for status, count in extra["summary"][key].items():
                        result["summary"][key][status] = (
                            result["summary"][key].get(status, 0) + count
                        )
                result["summary"]["incomplete"] |= extra["summary"]["incomplete"]
            return result

    def freeze(self) -> Dict[str, Any]:
        """Seal candidate discovery and return the final atomic snapshot."""

        with self._lock:
            self._frozen = True
            return self.lifecycle_snapshot()

    @property
    def is_frozen(self) -> bool:
        """Whether the discovery generation is immutable and safe to query."""
        with self._lock:
            return self._frozen

    def frozen_records(self) -> List[Dict[str, Any]]:
        """Return an immutable projection including terminal validator output.

        LLM-facing readers must use this method rather than traversing mutable
        records or private ledger state while candidate discovery is running.
        """
        with self._lock:
            if not self._frozen:
                raise RuntimeError("candidate ledger is not frozen")
            projected = []
            for record in self._records.values():
                item = record.to_dict(include_context=False)
                item["terminal_issue"] = deepcopy(record.terminal_issue)
                projected.append(item)
            for appendix in self._review_appendices:
                projected.extend(appendix.frozen_records())
            projected.sort(
                key=lambda item: (
                    str(item.get("validation_cluster_uid") or ""),
                    str(item.get("candidate_uid") or ""),
                )
            )
            return projected

    def to_context(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            records = sorted(
                self._records.values(),
                key=lambda item: (-item.ticket.priority_score, item.candidate_id),
            )
            return [record.to_dict(include_context=False) for record in records[:limit]]

    def summary(self) -> Dict[str, Any]:
        with self._lock:
            return (
                self.lifecycle_snapshot()["summary"]
                if self._review_appendices
                else self._summary_unlocked()
            )

    def _summary_unlocked(self) -> Dict[str, Any]:
        counts: Dict[str, int] = {}
        obligations = [
            record
            for record in self._records.values()
            if record.record_role == "validation_obligation"
        ]
        triage = [
            record
            for record in self._records.values()
            if record.record_role != "validation_obligation"
        ]
        for record in obligations:
            counts[record.status] = counts.get(record.status, 0) + 1
        return {
            "total": len(self._records),
            "validation_group_count": len(obligations),
            "triage_lead_count": len(triage),
            "raw_occurrence_count": sum(
                len(record.occurrence_uids) for record in self._records.values()
            ),
            "by_status": counts,
            "triage_by_status": {
                status: sum(1 for record in triage if record.status == status)
                for status in sorted({record.status for record in triage})
            },
            "by_disposition": {
                disposition: sum(1 for record in obligations if record.disposition == disposition)
                for disposition in sorted(
                    {record.disposition for record in obligations if record.disposition}
                )
            },
            "incomplete": any(
                record.disposition in {"deferred_budget", "engine_failed", "interrupted"}
                or (self._frozen and record.status in NONTERMINAL_STATUSES)
                for record in obligations
            ),
            "nonterminal_validation_count": sum(
                1 for record in obligations if record.status in NONTERMINAL_STATUSES
            ),
            "duplicates_merged": sum(record.duplicate_count for record in self._records.values()),
        }

    def _outcome_for_record(
        self,
        record: CandidateRecord,
        *,
        entry_identity: str = "",
    ) -> Optional[ValidationGroupOutcome]:
        """Create the only reportable projection for a closed validation group."""

        if record.disposition not in TERMINAL_DISPOSITIONS:
            return None
        occurrences = [
            item
            for item in record.occurrences
            if not entry_identity or item.entry_identity == entry_identity
        ]
        if entry_identity and not occurrences:
            return None
        occurrence_uids = sorted(
            {item.occurrence_uid for item in occurrences} or set(record.occurrence_uids)
        )
        primary = occurrence_uids[0] if occurrence_uids else ""
        issue = deepcopy(record.terminal_issue)
        if not issue:
            ticket_evidence = (
                record.ticket.evidence if isinstance(record.ticket.evidence, dict) else {}
            )
            issue = deepcopy(ticket_evidence.get("candidate_payload") or {})
        canonical = record.to_dict(include_context=False)
        # Preserve validator-produced content but make lifecycle identity and
        # disposition authoritative.
        issue.update(
            {
                key: deepcopy(value)
                for key, value in canonical.items()
                if key
                not in {"ticket", "occurrence_uids", "occurrences", "call_paths", "entry_paths"}
            }
        )
        issue.update(
            {
                "candidate_disposition": record.disposition,
                "status": record.status,
                "validation_cluster_uid": record.validation_cluster_uid,
                "occurrence_uid": primary,
                "occurrence_uids": occurrence_uids,
                "alias_occurrence_uids": occurrence_uids[1:],
                "occurrences": [item.to_dict() for item in occurrences],
                "occurrence_count": len(occurrence_uids),
                "entry_count": len(
                    {item.entry_identity for item in occurrences if item.entry_identity}
                ),
                "entries": sorted(
                    {item.entry_identity for item in occurrences if item.entry_identity}
                ),
                "entry_paths": [list(path) for item in occurrences for path in item.call_paths],
                "decision_proof": deepcopy(record.decision_proof),
                "validation_attempt_count": record.validation_attempt_count,
                "evidence_completion_status": record.evidence_completion_status,
                "engine_status": record.engine_status,
            }
        )
        return ValidationGroupOutcome(
            validation_cluster_uid=record.validation_cluster_uid,
            terminal_disposition=record.disposition,
            decision_evidence_hash=record.decision_evidence_hash,
            primary_occurrence_uid=primary,
            alias_occurrence_uids=tuple(occurrence_uids[1:]),
            decision_proof=record.decision_proof,
            validation_attempt_count=record.validation_attempt_count,
            evidence_completion_status=record.evidence_completion_status,
            engine_status=record.engine_status,
            issue=issue,
        )

    @classmethod
    def canonical_key(cls, ticket: SubAgentTicket) -> str:
        from ..common.issue_identity import issue_build_context_id

        key = cls._ticket_root_cause_key(ticket, "")
        scope = issue_build_context_id(ticket.evidence or {})
        if scope:
            key += "|build=" + hashlib.sha256(scope.encode("utf-8")).hexdigest()
        return key

    @staticmethod
    def _candidate_id(validation_key: str) -> str:
        digest = hashlib.sha256(validation_key.encode("utf-8")).hexdigest()[:12]
        return f"CAND_{digest}"

    def _candidate_uid(self, dedup_key: str) -> str:
        payload = {
            "project": self.project_id,
            "revision": self.revision,
            "root": dedup_key,
        }
        digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()[
            :24
        ]
        return f"CAND_{digest}"

    def _history_key(self, dedup_key: str) -> str:
        payload = {
            "project": self.project_id,
            "root": dedup_key,
        }
        digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()[
            :24
        ]
        return f"HIST_{digest}"

    @staticmethod
    def _evidence_hash(ticket: SubAgentTicket) -> str:
        import json

        payload = {
            "skill": ticket.skill,
            "origin": ticket.origin,
            "sink": ticket.sink,
            "trigger": ticket.trigger,
            "resource_kind": ticket.resource_kind,
            "evidence": ticket.evidence or {},
        }
        stable = json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str)
        return hashlib.sha256(stable.encode("utf-8")).hexdigest()

    @staticmethod
    def _decision_evidence_hash(
        ticket: SubAgentTicket,
        candidate_uid: str,
    ) -> str:
        evidence = ticket.evidence if isinstance(ticket.evidence, dict) else {}
        path = _as_dict(evidence.get("path"))
        payload = {
            "candidate_uid": candidate_uid,
            "negative_evidence": evidence.get("negative_evidence") or [],
            "path_constraints": evidence.get("path_constraints")
            or path.get("path_constraints")
            or [],
            "guards": evidence.get("guards") or evidence.get("guard"),
            "sanitizers": evidence.get("sanitizers") or evidence.get("sanitizer"),
            "ownership_facts": evidence.get("ownership_facts"),
            "reachability_facts": evidence.get("reachability_facts"),
            "concurrency_facts": evidence.get("concurrency_facts"),
            "value_domain_facts": evidence.get("value_domain_facts"),
            "dependency_code_hash": evidence.get("dependency_code_hash")
            or evidence.get("code_hash")
            or evidence.get("source_fingerprint"),
            "evidence_models": evidence.get("evidence_models") or {},
        }
        stable = json.dumps(
            payload,
            ensure_ascii=False,
            sort_keys=True,
            default=str,
        )
        return hashlib.sha256(stable.encode("utf-8")).hexdigest()

    @staticmethod
    def _provenance_hash(ticket: SubAgentTicket, source: str) -> str:
        payload = {
            "display_id": ticket.id,
            "source": source,
            "skill": ticket.skill,
            "origin": ticket.origin,
            "sink": ticket.sink,
            "trigger": ticket.trigger,
            "task": ticket.task,
        }
        stable = json.dumps(
            payload,
            ensure_ascii=False,
            sort_keys=True,
            default=str,
        )
        return hashlib.sha256(stable.encode("utf-8")).hexdigest()

    @staticmethod
    def _occurrence_uid(
        candidate_uid: str,
        call_path: List[str],
        *,
        entry_identity: str = "",
    ) -> str:
        return occurrence_uid_for(
            candidate_uid,
            entry=entry_identity or (call_path[0] if call_path else ""),
            entry_paths=[call_path] if call_path else [],
        )

    @classmethod
    def _context_signature(
        cls,
        ticket: SubAgentTicket,
        call_path: List[str],
    ) -> str:
        evidence = ticket.evidence if isinstance(ticket.evidence, dict) else {}
        path = _as_dict(evidence.get("path"))
        return context_signature_for(
            entry=str(evidence.get("entry_identity") or "") or (call_path[0] if call_path else ""),
            entry_paths=[call_path] if call_path else [],
            constraints=(
                path.get("path_constraints")
                or evidence.get("path_constraints")
                or evidence.get("path")
            ),
        )

    @staticmethod
    def _validation_key(
        candidate_uid: str,
        evidence_hash: str,
        context_signature: str,
    ) -> str:
        return f"{candidate_uid}|evidence={evidence_hash}" f"|context={context_signature}"

    @staticmethod
    def _merge_ticket_evidence(
        primary: SubAgentTicket,
        secondary: SubAgentTicket,
    ) -> None:
        primary_evidence = primary.evidence if isinstance(primary.evidence, dict) else {}
        secondary_evidence = secondary.evidence if isinstance(secondary.evidence, dict) else {}
        for key, value in secondary_evidence.items():
            if key not in primary_evidence or primary_evidence.get(key) in (
                None,
                "",
                [],
                {},
            ):
                primary_evidence[key] = value
                continue
            existing = primary_evidence.get(key)
            if isinstance(existing, list) and isinstance(value, list):
                _extend_unique(existing, value, copy_items=False)
            elif isinstance(existing, dict) and isinstance(value, dict):
                CandidateLedger._merge_evidence_mapping(existing, value)
        primary.evidence = primary_evidence
        _extend_unique(primary.priority_reasons, secondary.priority_reasons, copy_items=False)

    @staticmethod
    def _merge_evidence_mapping(primary: Dict[str, Any], secondary: Mapping[str, Any]) -> None:
        """Recursively preserve multi-producer attribution as set-like lists."""

        for key, value in secondary.items():
            if key not in primary or primary.get(key) in (None, "", [], {}):
                primary[key] = deepcopy(value)
                continue
            existing = primary.get(key)
            if isinstance(existing, list) and isinstance(value, list):
                _extend_unique(existing, value, copy_items=True)
            elif isinstance(existing, dict) and isinstance(value, Mapping):
                CandidateLedger._merge_evidence_mapping(existing, value)

    @staticmethod
    def _normalize_project_id(value: Any) -> str:
        text = str(value or "project").strip().replace("\\", "/").rstrip("/")
        if re.match(r"^[A-Za-z]:/", text) or text.startswith("/"):
            text = text.rsplit("/", 1)[-1]
        return re.sub(r"\s+", " ", text.lower()) or "project"

    @staticmethod
    def _infer_resource_kind(ticket: SubAgentTicket) -> str:
        text = f"{ticket.skill} {ticket.trigger} {ticket.task}".lower()
        if any(word in text for word in ("malloc", "calloc", "realloc", "free", "memory")):
            return "memory"
        if any(word in text for word in ("open", "close", "fopen", "fclose", "file", "socket")):
            return "handle"
        if any(word in text for word in ("lock", "mutex", "rwlock", "spin")):
            return "lock"
        if any(word in text for word in ("string", "strcmp", "strlen", "format")):
            return "string"
        return "unknown"

    @staticmethod
    def _site_key(value: Any) -> str:
        text = str(value or "").strip()
        match = re.match(r"^([^:\s]+):(\d+)(?::.*)?$", text)
        if match:
            return f"{match.group(1)}:{match.group(2)}"
        return text

    @staticmethod
    def _normalize(value: Any) -> str:
        text = str(value or "").strip().lower()
        text = re.sub(r"\s+", " ", text)
        return text

    @classmethod
    def _ticket_defect_class(cls, ticket: SubAgentTicket) -> str:
        evidence = ticket.evidence or {}
        return cls._normalize(
            evidence.get("defect_class") or evidence.get("subcategory") or ticket.skill
        )

    @classmethod
    def _ticket_source(cls, ticket: SubAgentTicket) -> str:
        evidence = ticket.evidence or {}
        source = evidence.get("source")
        if isinstance(source, dict):
            source = source.get("expression") or source.get("object") or source.get("line")
        return cls._normalize(source or ticket.origin)

    @classmethod
    def _ticket_sink(cls, ticket: SubAgentTicket) -> str:
        evidence = ticket.evidence or {}
        sink = evidence.get("sink")
        if isinstance(sink, dict):
            sink = sink.get("operation") or sink.get("line")
        return cls._normalize(sink or ticket.sink)

    @classmethod
    def _ticket_root_cause_key(cls, ticket: SubAgentTicket, fallback: str) -> str:
        evidence = ticket.evidence or {}
        explicit = evidence.get("root_cause_key") or evidence.get("dedup_key")
        defect = cls._ticket_defect_class(ticket)
        source = cls._ticket_source(ticket)
        sink = cls._ticket_sink(ticket)
        location = cls._site_key(ticket.origin or ticket.sink or f"{ticket.task}:{ticket.line}")
        parts = [
            explicit,
            defect,
            ticket.resource_kind or cls._infer_resource_kind(ticket),
            location,
            source,
            sink,
        ]
        key = "|".join(cls._normalize(part) for part in parts if cls._normalize(part))
        return key or fallback
