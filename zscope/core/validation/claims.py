"""Deterministic replay of Validator positive and counter claims.

The Validator is allowed to make a semantic judgement, but the policy layer
only promotes that judgement when its citations resolve to the current
candidate's immutable evidence slice.  Numeric scores remain useful for
ranking; they are deliberately absent from this module.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Mapping, Sequence, Tuple

from ...common.issue_identity import issue_build_context_id
from ...common.validator_protocol import VALIDATOR_RESULT_VERSION
from ...rules.validation_obligations import binding_for_issue
from .evidence import normalize_missing_fact_kinds, validation_verdict


CLAIM_REPLAY_VERSION = "zscope.validation-claim-replay.v1"

_AUTHORITATIVE_REF_KINDS = frozenset(
    {
        "decision_fact",
        "decision_edge",
        "path_edge",
        "proof_fact",
        "candidate_evidence",
        "positive_evidence",
        "negative_evidence",
        "call_path",
        "source_location",
        "semantic_claim",
        "semantic_claim_evidence",
        "evidence_delta",
        "evidence_delta_fact",
    }
)
_CURRENT_FACT_REF_KINDS = frozenset(
    {
        "decision_fact",
        "decision_edge",
        "path_edge",
        "proof_fact",
        "evidence_delta_fact",
    }
)

@dataclass(frozen=True)
class ClaimReplayResult:
    accepted: bool
    claim_kind: str
    checker: str
    cited_refs: Tuple[str, ...]
    replayed_roles: Tuple[str, ...]
    failures: Tuple[str, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": CLAIM_REPLAY_VERSION,
            "accepted": self.accepted,
            "claim_kind": self.claim_kind,
            "checker": self.checker,
            "cited_refs": list(self.cited_refs),
            "replayed_roles": list(self.replayed_roles),
            "failures": list(self.failures),
        }


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _nonempty(value: Any) -> bool:
    if value in (None, "", (), [], {}):
        return False
    return bool(str(value).strip()) if isinstance(value, str) else True


def _strings(value: Any) -> Tuple[str, ...]:
    if not isinstance(value, Sequence) or isinstance(value, str):
        return ()
    return tuple(str(item).strip() for item in value if str(item).strip())


def _fact_kinds(issue: Mapping[str, Any]) -> set[str]:
    fact_slice = _mapping(issue.get("decision_fact_slice"))
    result: set[str] = set()
    for fact in fact_slice.get("facts") or []:
        if not isinstance(fact, Mapping):
            continue
        if fact.get("provider_outcome") == "proven_absent" and fact.get("exhaustive") is True:
            result.add("absent:" + str(fact.get("requested_fact_kind") or ""))
        if (fact.get("condition_outcome") == "refuted" or fact.get("provider_outcome") == "proven_absent"
                or fact.get("polarity") == "negative"):
            continue
        kind = str(fact.get("fact_kind") or fact.get("kind") or "").strip().lower()
        if kind:
            result.add(kind)
        for value in fact.get("satisfies_fact_kinds") or []:
            if str(value).strip():
                result.add(str(value).strip().lower())
    return result


def _role_presence(issue: Mapping[str, Any]) -> set[str]:
    fact_slice = _mapping(issue.get("decision_fact_slice"))
    security = _mapping(issue.get("security_obligation"))
    fact_kinds = _fact_kinds(issue)
    source = (
        issue.get("source_identity")
        or issue.get("canonical_source")
        or issue.get("source")
        or security.get("source_uid")
    )
    sink = (
        issue.get("sink_identity")
        or issue.get("canonical_sink")
        or issue.get("sink")
        or security.get("sink_uid")
    )
    roles: set[str] = set()
    if _nonempty(source) or "source" in fact_kinds or "event:acquire" in fact_kinds:
        roles.add("source")
    if _nonempty(sink) or "sink" in fact_kinds or "event:exit" in fact_kinds:
        roles.add("sink")
    if (
        fact_slice.get("edge_uids")
        or issue.get("path_constraints")
        or issue.get("call_path")
        or issue.get("call_paths")
        or ({"source", "sink"} <= roles and fact_slice.get("fact_uids"))
    ):
        roles.add("path")
    if issue.get("guard") or issue.get("guards") or issue.get("path_constraints"):
        roles.add("guard")
    if "guard_dominance" in fact_kinds:
        roles.add("guard")
    # A complete local source/sink slice plus explicit Validator discussion of
    # negative evidence can represent the absence of the required guard.  The
    # claim replay still requires the cited facts below; this does not turn an
    # absent guard into a free-form model assertion.
    if {"source", "sink"} <= roles and str(fact_slice.get("coverage") or "") == "complete":
        roles.add("guard")
    # Roles identify questions addressed by current evidence. An exhaustive negative
    # answer can support a claim when the Validator cites and explains the source path.
    if issue.get("resource_identity") or {"object_identity", "absent:object_identity"} & fact_kinds:
        roles.add("object_identity")
    if {
        "ownership_transfer",
        "ownership_transition",
        "absent:ownership_transfer",
        "event:acquire",
        "event:allocation",
        "event:fd_open",
        "event:realloc_assign",
    } & fact_kinds or (
        issue.get("resource_identity")
        and {"source", "sink"} <= roles
        and fact_slice.get("coverage") == "complete"
    ):
        roles.add("ownership")
    if {
        "event:exit",
        "event:exit_without_release",
        "event:return_without_release",
        "cleanup_path",
        "cleanup_coverage",
        "absent:cleanup_coverage",
    } & fact_kinds:
        roles.add("exit")
    if {
        "event:release",
        "event:free",
        "event:deallocate",
        "absent:cleanup_coverage",
        "event:destroy",
        "cleanup_path",
        "cleanup_coverage",
    } & fact_kinds:
        roles.add("release")
    if issue.get("lock_identity"):
        roles.add("lock")
    if {"lockset", "happens_before", "event:lock", "event:unlock"} & fact_kinds:
        roles.update({"synchronization", "lock"})
    if {"absent:lockset", "absent:happens_before"} & fact_kinds:
        roles.add("synchronization")
    if (
        source
        or sink
        or {"event:shared_state_access", "shared_state_access", "access"} & fact_kinds
    ):
        roles.add("access")
    if (
        {"source", "sink", "path"} <= roles
        or {"caller_contract", "source_sink_reachability"} & fact_kinds
        or any(kind.startswith("event:") for kind in fact_kinds)
    ):
        roles.add("state")
    if {
        "caller_contract",
        "contract",
        "contract_precondition",
        "contract_postcondition",
        "event:use_before_status_guard",
        "event:unchecked_allocation_use",
        "event:probe_status",
        "absent:caller_contract",
        "caller_responsibility",
    } & fact_kinds:
        roles.add("contract")
    return roles


def _catalog_checks(
    issue: Mapping[str, Any],
    val_data: Mapping[str, Any],
) -> tuple[Tuple[str, ...], list[str]]:
    refs = _strings(val_data.get("evidence_refs"))
    catalog = _mapping(issue.get("validator_evidence_ref_catalog"))
    failures: list[str] = []
    if not refs:
        failures.append("positive_claim_has_no_evidence_refs")
        return refs, failures
    if not catalog:
        failures.append("evidence_ref_catalog_missing")
        return refs, failures
    authoritative = 0
    current_fact_refs = 0
    fact_slice = _mapping(issue.get("decision_fact_slice"))
    current_ids = {
        str(value)
        for value in (
            list(fact_slice.get("fact_uids") or []) + list(fact_slice.get("edge_uids") or [])
        )
        if str(value)
    }
    for ref in refs:
        record = _mapping(catalog.get(ref))
        if not record:
            failures.append(f"unknown_evidence_ref:{ref}")
            continue
        kind = str(record.get("kind") or "")
        if kind in _AUTHORITATIVE_REF_KINDS:
            authoritative += 1
            if record.get("summary") in (None, "", {}, []):
                failures.append(f"unreadable_evidence_ref:{ref}")
        if kind in _CURRENT_FACT_REF_KINDS and ref in current_ids:
            current_fact_refs += 1
    if authoritative == 0:
        failures.append("no_authoritative_fact_or_edge_cited")
    if current_fact_refs == 0:
        failures.append("no_current_fact_or_edge_cited")
    return refs, failures


def _identity_checks(issue: Mapping[str, Any], val_data: Mapping[str, Any]) -> list[str]:
    failures: list[str] = []
    expected_candidate = str(
        issue.get("candidate_uid") or issue.get("candidate_id") or issue.get("id") or ""
    )
    expected_cluster = str(issue.get("validation_cluster_uid") or "")
    if not expected_candidate or str(val_data.get("candidate_uid") or "") != expected_candidate:
        failures.append("candidate_uid_mismatch")
    if (
        not expected_cluster
        or str(val_data.get("validation_cluster_uid") or "") != expected_cluster
    ):
        failures.append("validation_cluster_uid_mismatch")
    build = issue_build_context_id(issue)
    scoped = str(issue.get("scoped_build_context_id") or "")
    if (scoped or issue.get("instance_scoped")) and not build:
        failures.append("build_context_missing")
    elif (scoped and build != scoped) or _mapping(issue.get("evidence_pack")).get(
        "build_context_id"
    ) not in (None, "", build):
        failures.append("build_context_mismatch")
    elif any(
        fact.get("build_context_id") and fact["build_context_id"] != build
        for fact in _mapping(issue.get("decision_fact_slice")).get("facts") or []
        if isinstance(fact, Mapping)
    ):
        failures.append("build_context_mismatch")
    return failures


def _remaining_assumptions(issue: Mapping[str, Any], verdict: Mapping[str, Any]) -> set[str]:
    from ...tools.read_code import current_read_line

    contract = _mapping(_mapping(issue.get("evidence_pack")).get("hierarchical_contract"))
    remaining = set(_strings(_mapping(contract.get("hypothesis")).get("assumptions")))
    if not remaining:
        return remaining
    decision = _mapping(issue.get("decision_fact_slice"))
    current = set(_strings(decision.get("fact_uids"))) & set(_strings(verdict.get("evidence_refs")))
    dependencies = set(_strings(decision.get("dependency_code_hashes")))
    observations = _mapping(issue.get("v3_tool_fact_catalog"))
    build = issue_build_context_id(issue)
    for fact in issue.get("v3_investigation_facts") or []:
        if not isinstance(fact, Mapping) or fact.get("fact_uid") not in current:
            continue
        witness = _mapping(fact.get("assumption_witness"))
        ref = str(witness.get("source_ref") or "")
        observation = _mapping(observations.get(ref))
        if (
            fact.get("producer_engine") == "validator_readonly_tool_session"
            and (fact.get("build_context_id") or "") == build
            and fact.get("condition_outcome") != "refuted"
            and fact.get("dependency_code_hash") in dependencies
            and ref in (fact.get("evidence_refs") or ())
            and observation.get("tool_name") == "read_code"
            and observation.get("source_revision") == observation.get("dependency_code_hash")
            and observation.get("source_revision")
            and witness.get("source_line_hash")
            and current_read_line(
                str(observation.get("read_receipt") or ""),
                build,
                str(observation["source_revision"]),
                str(witness["source_line_hash"]),
                str(witness.get("source_quote") or ""),
            )
        ):
            remaining.discard(str(witness.get("assumption") or ""))
    return remaining


def replay_positive_claim(
    issue: Mapping[str, Any],
    val_data: Mapping[str, Any],
) -> ClaimReplayResult:
    """Replay a verified result against the current typed obligation."""

    binding = binding_for_issue(issue)
    failures: list[str] = []
    checker = binding.profile.positive_checker if binding is not None else "unbound"
    if binding is None:
        failures.append("validation_obligation_profile_missing")
    failures.extend(_identity_checks(issue, val_data))
    if str(val_data.get("schema_version") or "") != VALIDATOR_RESULT_VERSION:
        failures.append("validator_protocol_not_current")
    if validation_verdict(dict(val_data)) != "verified":
        failures.append("validator_verdict_not_verified")
    if str(val_data.get("stop_reason") or "") not in {
        "decision_complete",
        "investigation_complete",
    }:
        failures.append("validator_decision_not_complete")
    if val_data.get("missing_fact_request") is not None:
        failures.append("validator_still_requests_fact")
    if val_data.get("blocking_negative_evidence") is not False:
        failures.append("blocking_counterfact_present_or_unspecified")
    if not _strings(val_data.get("positive_evidence")):
        failures.append("positive_claim_missing")
    if issue.get("evidence_conflict"):
        failures.append("evidence_conflict")
    if _remaining_assumptions(issue, val_data):
        failures.append("unresolved_semantic_hypothesis_assumptions")
    if issue.get("build_scope_rejection"):
        failures.append("build_context_not_current")
    omissions = _strings(issue.get("validator_decision_critical_omissions"))
    if omissions and _mapping(issue.get("v3_evidence_closure")).get("complete") is not True:
        failures.append("decision_critical_omissions:" + ",".join(omissions))
    missing = normalize_missing_fact_kinds(
        issue.get("missing_fact_kinds")
        or _mapping(issue.get("decision_fact_slice")).get("missing_fact_kinds")
        or []
    )
    if missing:
        failures.append("missing_required_facts:" + ",".join(sorted(missing)))

    fact_slice = _mapping(issue.get("decision_fact_slice"))
    if not fact_slice.get("fact_uids"):
        failures.append("decision_fact_slice_empty")
    if not fact_slice.get("dependency_code_hashes"):
        failures.append("dependency_code_hash_missing")

    cited_refs, catalog_failures = _catalog_checks(issue, val_data)
    failures.extend(catalog_failures)

    present_roles = _role_presence(issue)
    required_roles = set(binding.profile.required_roles if binding is not None else ())
    missing_roles = sorted(required_roles - present_roles)
    if missing_roles:
        failures.append("required_roles_not_replayable:" + ",".join(missing_roles))

    if str(val_data.get("pass") or "") == "investigation_synthesis":
        closure = _mapping(issue.get("v3_evidence_closure"))
        if closure.get("complete") is not True or not closure.get("fact_uids"):
            failures.append("investigation_evidence_closure_incomplete")

    # Preserve stable order for report/replay comparisons.
    unique_failures = tuple(dict.fromkeys(failures))
    return ClaimReplayResult(
        accepted=not unique_failures,
        claim_kind="positive",
        checker=checker,
        cited_refs=cited_refs,
        replayed_roles=tuple(sorted(required_roles & present_roles)),
        failures=unique_failures,
    )


def replay_semantic_counter_claim(
    issue: Mapping[str, Any], val_data: Mapping[str, Any]
) -> ClaimReplayResult:
    """Admit a bounded semantic refutation, separately from a program proof.

    Only runtime-admitted, cited investigation facts can support it. Universal
    absence claims remain with the coverage/proof path; a model cannot turn a
    partial source read into an exhaustive scope receipt.
    """
    failures = _identity_checks(issue, val_data)
    refs, catalog_failures = _catalog_checks(issue, val_data)
    failures.extend(catalog_failures)
    if binding_for_issue(issue) is None:
        failures.append("validation_obligation_profile_missing")
    if issue.get("validation_mode") not in {"balanced", "deep"}:
        failures.append("autonomous_validation_disabled")
    if val_data.get("schema_version") != VALIDATOR_RESULT_VERSION:
        failures.append("validator_protocol_not_current")
    if validation_verdict(dict(val_data)) != "rejected":
        failures.append("validator_verdict_not_rejected")
    if val_data.get("pass") != "investigation_synthesis":
        failures.append("not_autonomous_investigation")
    if val_data.get("stop_reason") not in {"decision_complete", "investigation_complete"}:
        failures.append("investigation_not_complete")
    if val_data.get("missing_fact_request") is not None:
        failures.append("validator_still_requests_fact")
    if not _strings(val_data.get("negative_evidence")):
        failures.append("counter_claim_missing")
    if _remaining_assumptions(issue, val_data):
        failures.append("unresolved_semantic_hypothesis_assumptions")
    if issue.get("evidence_conflict") or issue.get("build_scope_rejection"):
        failures.append("evidence_conflict_or_stale_build")
    if (
        issue.get("validator_decision_critical_omissions")
        and _mapping(issue.get("v3_evidence_closure")).get("complete") is not True
    ):
        failures.append("decision_critical_omissions")
    closure = _mapping(issue.get("v3_evidence_closure"))
    admitted = set(closure.get("fact_uids") or [])
    if closure.get("complete") is not True:
        failures.append("investigation_evidence_closure_incomplete")
    facts = [f for f in issue.get("v3_investigation_facts") or [] if isinstance(f, Mapping)]
    counters = [f for f in facts if f.get("fact_kind") == "counterexample"
                and f.get("fact_uid") in refs and f.get("fact_uid") in admitted
                and f.get("producer_engine") == "validator_readonly_tool_session"]
    subject = str(_mapping(issue.get("security_obligation")).get("subject_uid")
                  or issue.get("resource_identity") or issue.get("source_identity") or "")
    if not subject or any(
        f.get("subject_uid") != subject
        or (f.get("build_context_id") or "") != issue_build_context_id(issue)
        for f in counters
    ):
        failures.append("counterclaim_object_or_build_mismatch")
    if not counters or any(f.get("claim_scope") != "candidate_premise" for f in counters):
        failures.append("concrete_candidate_refutation_missing_or_universal_scope")
    return ClaimReplayResult(
        accepted=not failures, claim_kind="semantic_counter",
        checker="evidence_grounded_llm.v1", cited_refs=refs,
        replayed_roles=("candidate_premise",) if counters else (),
        failures=tuple(dict.fromkeys(failures)),
    )


def replay_local_semantic_counter_claim(
    issue: Mapping[str, Any], val_data: Mapping[str, Any]
) -> ClaimReplayResult:
    """Admit a grounded single-pass rejection in ``fast`` mode for complete local slices.

    Unlike V3 autonomous refutation (``replay_semantic_counter_claim``), ``fast``
    runs single-pass V1 validation without read-only tool sessions.  When the
    local decision slice is already complete with no missing facts, no omissions,
    and no unresolved assumptions, a ``rejected`` verdict with explicit blocking
    negative evidence and valid readable citations can close clear local FPs as
    ``rejected_with_evidence`` rather than piling them into ``needs_review``.
    """
    failures = _identity_checks(issue, val_data)
    refs, catalog_failures = _catalog_checks(issue, val_data)
    failures.extend(catalog_failures)
    if binding_for_issue(issue) is None:
        failures.append("validation_obligation_profile_missing")
    if issue.get("validation_mode") != "fast":
        failures.append("not_fast_validation_mode")
    if val_data.get("schema_version") != VALIDATOR_RESULT_VERSION:
        failures.append("validator_protocol_not_current")
    if validation_verdict(dict(val_data)) != "rejected":
        failures.append("validator_verdict_not_rejected")
    if str(val_data.get("pass") or "") != "initial":
        failures.append("not_initial_local_pass")
    if val_data.get("stop_reason") not in {"decision_complete", "investigation_complete"}:
        failures.append("investigation_not_complete")
    if val_data.get("missing_fact_request") is not None:
        failures.append("validator_still_requests_fact")
    if not _strings(val_data.get("negative_evidence")):
        failures.append("counter_claim_missing")
    if val_data.get("blocking_negative_evidence") is not True:
        failures.append("blocking_negative_evidence_not_asserted")
    if not refs:
        failures.append("evidence_refs_missing")
    fact_slice = _mapping(issue.get("decision_fact_slice"))
    if str(fact_slice.get("coverage") or "") != "complete":
        failures.append("local_slice_incomplete")
    if normalize_missing_fact_kinds(issue.get("missing_fact_kinds")) or normalize_missing_fact_kinds(
        fact_slice.get("missing_fact_kinds")
    ):
        failures.append("missing_decision_facts")
    if _remaining_assumptions(issue, val_data):
        failures.append("unresolved_semantic_hypothesis_assumptions")
    if issue.get("evidence_conflict") or issue.get("build_scope_rejection"):
        failures.append("evidence_conflict_or_stale_build")
    if issue.get("validator_decision_critical_omissions"):
        failures.append("decision_critical_omissions")
    return ClaimReplayResult(
        accepted=not failures,
        claim_kind="local_semantic_counter",
        checker="evidence_grounded_llm_local.v1",
        cited_refs=refs,
        replayed_roles=("local_slice_refutation",) if not failures else (),
        failures=tuple(dict.fromkeys(failures)),
    )


def replay_counter_claim(
    issue: Mapping[str, Any],
    val_data: Mapping[str, Any],
    *,
    deterministic_counterfact_replayed: bool = False,
) -> ClaimReplayResult:
    """Replay a cited counter-claim through the deterministic proof checker."""

    binding = binding_for_issue(issue)
    failures: list[str] = []
    checker = binding.profile.rejection_checker if binding is not None else "unbound"
    if binding is None:
        failures.append("validation_obligation_profile_missing")
    failures.extend(_identity_checks(issue, val_data))
    if str(val_data.get("schema_version") or "") != VALIDATOR_RESULT_VERSION:
        failures.append("validator_protocol_not_current")
    if validation_verdict(dict(val_data)) != "rejected":
        failures.append("validator_verdict_not_rejected")
    if not _strings(val_data.get("negative_evidence")):
        failures.append("counter_claim_missing")
    cited_refs, catalog_failures = _catalog_checks(issue, val_data)
    failures.extend(catalog_failures)
    # A model statement and readable citations are not a counter-proof.  The
    # current fact graph must reproduce one of the governed guard,
    # reachability, cleanup, lock/HB, object-identity, or API-identity proof
    # shapes.  Keeping this in the replay result prevents telemetry from
    # calling an unproven rejection "accepted" even though policy correctly
    # leaves it in needs_review.
    from .proofs import deterministic_decision_proof

    proof = deterministic_decision_proof(dict(issue), outcome="reject")
    if proof is None and not deterministic_counterfact_replayed:
        failures.append("deterministic_counterfact_not_replayed")
    unique_failures = tuple(dict.fromkeys(failures))
    return ClaimReplayResult(
        accepted=not unique_failures,
        claim_kind="counter",
        checker=checker,
        cited_refs=cited_refs,
        replayed_roles=(
            (proof.proof_kind,)
            if proof is not None
            else (("external_deterministic_checker",) if deterministic_counterfact_replayed else ())
        ),
        failures=unique_failures,
    )
