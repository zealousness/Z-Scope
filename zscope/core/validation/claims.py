"""Deterministic replay of Validator positive and counter claims.

The Validator is allowed to make a semantic judgement, but the policy layer
only promotes that judgement when its citations resolve to the current
candidate's immutable evidence slice.  Numeric scores remain useful for
ranking; they are deliberately absent from this module.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Dict, Mapping, Sequence, Tuple

from ...common.issue_identity import issue_build_context_id
from ...common.validator_protocol import (
    VALIDATOR_RESULT_VERSION,
    current_input_fact_records,
    inconclusive_provider_result,
)
from ...rules.validation_obligations import PROTOCOL_EFFECT_CONDITIONS, binding_for_issue
from .condition_tasks import supports_verified_fact
from .evidence import normalize_missing_fact_kinds, validation_verdict
from .indexed_evidence import UNLINK_RULES, current_local_premises, current_scope, requires_object_scope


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
    build = issue_build_context_id(issue)
    admitted = set(_mapping(issue.get("v3_evidence_closure")).get("fact_uids") or ())
    result: set[str] = set()
    for fact in fact_slice.get("facts") or []:
        if not isinstance(fact, Mapping) or inconclusive_provider_result(fact, build):
            continue
        if fact.get("provider_outcome") == "proven_absent":
            result.add("absent:" + str(fact["requested_fact_kind"]))
            continue
        if fact.get("polarity") == "negative":
            continue
        if fact.get("condition_outcome") == "refuted":
            kind = fact.get("fact_kind")
            if (fact.get("fact_uid") in admitted
                    and fact.get("producer_engine") == "validator_readonly_tool_session"
                    and kind and kind in (fact.get("satisfies_fact_kinds") or ())
                    and supports_verified_fact(fact, issue.get("obligation_positive_conditions") or (),
                                               issue.get("obligation_counterfact_kinds") or ())):
                result.add(kind)
            continue
        kind = str(fact.get("fact_kind") or fact.get("kind") or "").strip().lower()
        if kind and not kind.startswith("absent:"):
            result.add(kind)
        for value in fact.get("satisfies_fact_kinds") or []:
            name = str(value).strip().lower()
            if name and not name.startswith("absent:"):
                result.add(name)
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
    build = issue_build_context_id(issue)
    complete = fact_slice.get("coverage") == "complete" and not any(
        inconclusive_provider_result(fact, build)
        for fact in fact_slice.get("facts") or ()
        if isinstance(fact, Mapping)
    )
    if {"source", "sink"} <= roles and complete:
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
        and complete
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
    if {"lockset", "indexed_access_locksets", "happens_before", "event:lock", "event:unlock"} & fact_kinds:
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


def _current_rule_witness(fact: Mapping, catalog: Mapping, build: str) -> tuple[str, tuple[str, str]] | None:
    from ...tools.read_code import current_read_line

    witness = _mapping(fact.get("rule_witness"))
    ref = str(witness.get("source_ref") or "")
    observation = _mapping(catalog.get(ref))
    revision = str(observation.get("source_revision") or "")
    line = str(witness.get("source_line_hash") or "")
    quote = str(witness.get("source_quote") or "").strip()
    if (ref in (fact.get("evidence_refs") or ()) and observation.get("tool_name") == "read_code"
            and quote and hashlib.sha256(quote.encode()).hexdigest() == line
            and current_read_line(str(observation.get("read_receipt") or ""), build, revision, line)):
        return str(witness.get("condition") or ""), (revision, line)
    return None


def _protocol_counter_at_candidate(issue: Mapping, fact: Mapping, catalog: Mapping) -> bool:
    """Tie a semantic refutation to a source line or function on the cited candidate path."""
    witness = _mapping(fact.get("rule_witness"))
    read = _mapping(catalog.get(witness.get("source_ref")))
    location = _mapping(read.get("location"))
    owner = str(issue.get("function") or "")
    path = _mapping(_mapping(issue.get("evidence_pack")).get("path"))
    functions = {owner, *(str(name) for name in path.get("call_path") or ())}
    symbol = str(location.get("function") or "")
    if symbol and symbol != owner and symbol in functions:
        return True
    candidate_file = str(issue.get("file_path") or str(issue.get("location") or "").rpartition(":")[0]).replace("\\", "/")
    read_file = str(location.get("file") or "").replace("\\", "/")
    if not read_file or not candidate_file or not (
        read_file == candidate_file or candidate_file.endswith("/" + read_file)
        or read_file.endswith("/" + candidate_file)
    ):
        return False
    if symbol:
        return symbol == owner
    # Line-range reads may span several functions in the same file. Only the
    # candidate's own excerpt can bind an otherwise unscoped quote to its site.
    quote = str(witness.get("source_quote") or "").strip()
    return any(re.sub(r"^\s*\d+\s*\|\s?", "", line).strip() == quote
               for line in str(issue.get("code_snippet") or "").splitlines())


def _missing_rule_conditions(issue: Mapping[str, Any], refs: Sequence[str]) -> set[str]:
    from ...rules.validation_obligations import RULE_EFFECT_CONDITIONS

    rule = str(issue.get("rule_id") or issue.get("rule") or "")
    missing = set(RULE_EFFECT_CONDITIONS.get(rule, ()))
    if not missing:
        return missing
    build = issue_build_context_id(issue)
    pack = _mapping(issue.get("evidence_pack"))
    if build and "rule-effect:" + rule in refs:
        flow = _mapping(pack.get("status_flow"))
        if flow.get("build_context_id") == build and flow.get("callee_failure_returns"):
            missing.discard("fallible_status")
            if flow.get("observed_output_uses"):
                missing.discard("failure_changes_output_or_success_contract")
        origin = _mapping(pack.get("size_origin"))
        if origin.get("build_context_id") == build and origin.get("network_size_witness"):
            missing.discard("untrusted_size_origin")
            if origin.get("uncapped_direct_flow"):
                missing.discard("size_reaches_allocation_without_cap")
    accepted = _mapping(issue.get("v3_evidence_closure")).get("fact_uids") or []
    catalog = _mapping(issue.get("v3_tool_fact_catalog"))
    witness_lines: dict[str, set[tuple[str, str]]] = {}
    for fact in issue.get("v3_investigation_facts") or ():
        if (
            fact.get("fact_uid") not in refs
            or fact.get("fact_uid") not in accepted
            or fact.get("build_context_id") != build
            or fact.get("condition_outcome") == "refuted"
        ):
            continue
        witness = _current_rule_witness(fact, catalog, build)
        if witness:
            condition, line = witness
            witness_lines.setdefault(condition, set()).add(line)
    if not missing:
        return set()
    # A partial native receipt (for example, a callee returning -1) cannot
    # supply both halves of a model-grounded source-to-effect explanation.
    required = RULE_EFFECT_CONDITIONS[rule]
    if all(witness_lines.get(kind) for kind in required) and len(set().union(
        *(witness_lines[kind] for kind in required)
    )) >= len(required):
        return set()
    return missing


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

    if (issue.get("rule_id") or issue.get("rule")) in UNLINK_RULES and not any(
        row.get("borrow_witness") and row["fact_uid"] in cited_refs for row in current_scope(issue)
    ):
        failures.append("concurrent_reader_or_escaped_borrow_missing")
    for condition in sorted(_missing_rule_conditions(issue, cited_refs)):
        failures.append("rule_condition_not_replayed:" + condition)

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


def _site_local_refutation(issue: Mapping, fact: Mapping) -> bool:
    """A partial investigation needs a self-contained contradiction at the reported site."""
    from .condition_tasks import UNIVERSAL_COUNTERFACTS
    from ...tools.read_code import current_tool_build

    fact_cids = set(fact.get("condition_ids") or ())
    outcome = fact.get("condition_outcome")
    contradicted_positive = set(issue.get("obligation_positive_conditions") or ()).intersection(
        fact_cids
    )
    local_counterfacts = (
        set(issue.get("obligation_counterfact_kinds") or ()) - set(UNIVERSAL_COUNTERFACTS)
    ).intersection(fact_cids)
    refuted_positive = bool(contradicted_positive and outcome == "refuted")
    supported_counterfact = bool(local_counterfacts and outcome in (None, "", "supported"))
    if not (refuted_positive or supported_counterfact):
        return False
    binding = binding_for_issue(issue)
    if binding and binding.profile.mechanism_family == "protocol":
        allowed_protocol = {
            "current_protocol_state",
            "current_state",
            "feasible_path",
            "path_unreachable",
        }
        matched = contradicted_positive if refuted_positive else local_counterfacts
        if matched.isdisjoint(allowed_protocol):
            # Source can contradict the starting state or path. Calling a transition
            # harmless does not establish the caller's protocol or unit contract.
            return False
    absolute, _, number = str(issue.get("location") or "").rpartition(":")
    filename = str(issue.get("file_path") or issue.get("file") or absolute).replace("\\", "/")
    path_hash = hashlib.sha256(absolute.encode()).hexdigest() if absolute else ""
    line = issue.get("line") or issue.get("start_line") or (int(number) if number.isdecimal() else 0)
    catalog = _mapping(issue.get("v3_tool_fact_catalog"))
    at_site = False
    build = issue_build_context_id(issue)
    ast = _mapping(_mapping(issue.get("evidence_pack")).get("ast_cfg"))
    owner = _mapping(ast.get("clang_tooling"))
    span = _mapping(owner.get("range")) if owner.get("function") == issue.get("function") else {}
    if not span:
        for read in catalog.values():
            known = _mapping(_mapping(read).get("candidate_function_span"))
            if known and issue.get("candidate_uid") and known.get("candidate_uid") == issue["candidate_uid"]:
                span = known
                break
    lower, upper = span.get("start_line"), span.get("end_line")
    backing = fact.get("evidence_refs") or ()
    inputs = {}
    if set(backing).difference(catalog):
        inputs = current_input_fact_records(_mapping(issue.get("validator_evidence_ref_catalog")),
                                            _mapping(issue.get("decision_fact_slice")), build)
    obligation = _mapping(issue.get("security_obligation"))
    allowed_subjects = {
        value
        for value in (
            issue.get("source_identity"),
            issue.get("sink_identity"),
            issue.get("resource_identity"),
            obligation.get("source_uid"),
            obligation.get("sink_uid"),
            obligation.get("subject_uid"),
        )
        if value
    }
    for ref in backing:
        endpoint = inputs.get(ref, {})
        role = str(endpoint.get("fact_kind") or "")
        if role in ("source", "sink") and endpoint.get("subject_uid") and endpoint["subject_uid"] in (
            issue.get(role + "_identity"), obligation.get(role + "_uid"), obligation.get("subject_uid")
        ):
            continue
        if (
            (
                role.startswith(("event:", "indexed_"))
                or role in {"type_layout", "guard_dominance", "value_range"}
            )
            and (not endpoint.get("subject_uid") or endpoint["subject_uid"] in allowed_subjects)
        ):
            # Authoritative input facts from the candidate's current decision_fact_slice
            # (e.g. indexed_type_layout, indexed_guard_dominance, event:expression) may
            # accompany a site read without replacing at_site proof.
            continue
        observation = _mapping(catalog.get(ref))
        tool_name = observation.get("tool_name")
        if (
            tool_name in {"search_code", "query_validation_facts"}
            and observation.get("dependency_code_hash")
            and (not build or current_tool_build(dict(observation), build))
        ):
            # Auxiliary navigation observations may accompany a site read without
            # invalidating a local refutation, but cannot replace at_site proof.
            continue
        if tool_name != "read_code" or not observation.get("dependency_code_hash"):
            return False
        if (issue.get("candidate_uid") and observation.get("local_dependency_of") == issue["candidate_uid"]
                and observation.get("read_receipt")):
            continue
        if (
            issue.get("candidate_uid")
            and observation.get("same_tu_non_callable_decl_of") == issue["candidate_uid"]
            and observation.get("same_tu_dependency") is True
            and observation.get("read_receipt")
            and (not build or build in (observation.get("build_context_ids") or ()))
        ):
            # Same-TU non-callable declarations (struct/typedef/enum/macro/static table
            # lines outside any function body in the candidate's file) are direct local
            # dependencies when paired with a site read.
            continue
        if (
            observation.get("same_tu_dependency") is True
            and observation.get("read_receipt")
            and (not build or build in (observation.get("build_context_ids") or ()))
        ):
            # Included macro/header definitions compiled into this TU's exact build
            # context (e.g. .inc/.h macro bodies longer than prefetch limits) are
            # direct local site dependencies when paired with a site read.
            loc = _mapping(observation.get("location"))
            source = str(loc.get("file") or "").replace("\\", "/")
            exact_file = source == filename or (path_hash and loc.get("absolute_path_hash") == path_hash)
            if not exact_file:
                continue
        loc = _mapping(observation.get("location"))
        source = str(loc.get("file") or "").replace("\\", "/")
        start, end = loc.get("start_line"), loc.get("end_line")
        exact_file = source == filename or (path_hash and loc.get("absolute_path_hash") == path_hash)
        if (
            not source
            or not exact_file
            or (build and build not in (observation.get("build_context_ids") or ()))
        ):
            return False
        if type(start) is not int or type(end) is not int or type(line) is not int:
            return False
        if start <= 0 or end <= 0 or line <= 0:
            return False
        within_function = (type(lower) is int and type(upper) is int
                           and lower <= line <= upper and lower <= start <= end <= upper)
        verified_site_read = (
            bool(issue.get("candidate_uid"))
            and observation.get("site_local_read_of") == issue.get("candidate_uid")
            and observation.get("same_tu_dependency") is True
            and bool(observation.get("read_receipt"))
            and start <= line <= end
        )
        if not within_function and not verified_site_read and not (start == line == end):
            return False
        at_site |= start <= line <= end
    return at_site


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
    covered_scopes = {row["fact_uid"] for row in current_scope(issue)
                      if row.get("complete") is True and row.get("same_lock_covers_all_accesses") and row["fact_uid"] in refs}
    admitted = set(closure.get("fact_uids") or [])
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
    rule = str(issue.get("rule_id") or issue.get("rule") or "")
    if rule in PROTOCOL_EFFECT_CONDITIONS:
        # Lock coverage remains available as context. Only a contradiction of
        # a mechanism-specific premise can justify this semantic rejection.
        covered_scopes.clear()
        catalog = _mapping(issue.get("v3_tool_fact_catalog"))
        local_refuted = any(
            f.get("condition_outcome") == "refuted"
            and (witness := _current_rule_witness(f, catalog, issue_build_context_id(issue)))
            and witness[0] in PROTOCOL_EFFECT_CONDITIONS[rule]
            and witness[0] in (f.get("condition_ids") or ())
            and _protocol_counter_at_candidate(issue, f, catalog)
            for f in counters
        )
        if not local_refuted:
            failures.append("protocol_premise_not_refuted")
    elif requires_object_scope(issue):
        local = current_local_premises(issue)
        local_refuted = bool(counters) and all(
            f.get("claim_scope") == "candidate_premise"
            and local.intersection(f.get("evidence_refs") or ()) for f in counters
        )
        if not covered_scopes and not local_refuted:
            failures.append("shared_object_counterfact_incomplete")
    else:
        local_refuted = closure.get("complete") is True or any(
            _site_local_refutation(issue, f) for f in counters
        )
    allowed_scopes = {"candidate_premise"}
    if covered_scopes:
        allowed_scopes.add("all_accessors")
    if not counters or any(f.get("claim_scope") not in allowed_scopes for f in counters):
        failures.append("concrete_candidate_refutation_missing_or_universal_scope")
    if closure.get("complete") is not True:
        # Scope-specific rules above already have independent, current local witnesses.
        # Global refutations and incomplete investigations for any other reason retain
        # their full closure requirement.
        if (closure.get("reason") != "required_facts_still_missing"
                or not closure.get("remaining_fact_kinds")
                or any(f.get("claim_scope") != "candidate_premise" for f in counters)):
            failures.append("investigation_evidence_closure_incomplete")
        elif not local_refuted:
            failures.append("candidate_premise_not_refuted_at_site")
    return ClaimReplayResult(
        accepted=not failures, claim_kind="semantic_counter",
        checker="evidence_grounded_llm.v1", cited_refs=refs,
        replayed_roles=("candidate_premise",) if counters else (),
        failures=tuple(dict.fromkeys(failures)),
    )


_LOCAL_REFUTATION_CONDITION = {
    "arithmetic_size_before_sink": ("integer_overflow", "safe_value_range"),
    "clang_cfg_allocation_result_used_without_null_check": ("unchecked_allocation", "sink_independent"),
}


def _local_counter_condition(issue: Mapping[str, Any]) -> str:
    rule = str(issue.get("rule_id") or issue.get("rule") or "")
    if rule not in _LOCAL_REFUTATION_CONDITION or "critical" in {
        str(issue.get(k)).lower() for k in ("impact_level", "severity")
    }:
        return ""
    category, condition = _LOCAL_REFUTATION_CONDITION[rule]
    if any(issue.get(k) not in (None, "", category) for k in ("category", "defect_class")):
        return ""
    return condition


def local_obligation_counterfact(issue: Mapping[str, Any], index: Any) -> dict[str, Any]:
    """Build a narrow, readable witness from the pinned function before the V1 request."""
    rule = issue.get("rule_id") or issue.get("rule")
    if not _local_counter_condition(issue):
        return {}
    build = issue_build_context_id(issue)
    binding = binding_for_issue(issue)
    get = getattr(index, "get_function_program_facts", None)
    if (
        not build
        or not binding
        or getattr(index, "pinned_build_context_id", "") != build
        or not callable(get)
    ):
        return {}
    loc = str(issue.get("location") or "").rpartition(":")
    filename = str(issue.get("file_path") or issue.get("file") or loc[0])
    function = str(issue.get("function") or "")
    if not filename or not function:
        return {}
    facts = get(function, filename, build_context_id=build) or {}
    bodies = facts.get("functions") or []
    if facts.get("build_context_id") != build or not facts.get("complete") or len(bodies) != 1:
        return {}
    body = _mapping(bodies[0])
    owner = _mapping(body.get("owner"))
    if (
        not body.get("complete")
        or owner.get("usr") != (facts.get("function_identity") or {}).get("usr")
        or not owner.get("usr")
    ):
        return {}
    memory = body.get("memory_bounds") or {}
    if memory.get("schema") != "zscope.memory-bounds-facts.v1" or not all(
        isinstance(memory.get(k), list)
        for k in ("assignments", "derefs", "calls", "returns", "arith_ops")
    ):
        return {}
    line = int(loc[2]) if loc[2].isdigit() else issue.get("line")
    condition = ""
    witness: dict[str, Any] = {}
    if rule == "arithmetic_size_before_sink":
        # Require a single literal operation, its exact initializer, and a
        # representable result both before and after assignment conversion.
        ops = [x for x in memory["arith_ops"] if x["location"]["line"] == line]
        if len(ops) != 1:
            return {}
        op = ops[0]
        left, right = op["left"], op["right"]
        if op["op"] not in {"+", "*"} or any(
            x.get("kind") != "IntegerLiteral" for x in (left, right)
        ):
            return {}
        if not all(str(x.get("constant", "")).isdecimal() for x in (left, right)):
            return {}
        a, b = int(left["constant"]), int(right["constant"])
        computed = a + b if op["op"] == "+" else a * b
        expr = re.sub(r"\s+", "", str(issue.get("source") or ""))
        if expr != f"{a}{op['op']}{b}":
            return {}
        assignments = [
            x
            for x in memory["assignments"]
            if x["location"]["line"] == line
            and x.get("value", {}).get("offset") == op["location"]["offset"]
        ]
        if len(assignments) != 1 or not assignments[0].get("target_usr"):
            return {}
        for typ in (op["result"], assignments[0]["value"]):
            bits = typ.get("bits", 0)
            if not 0 < bits <= 128 or computed >= 1 << (bits - int(not typ["is_unsigned"])):
                return {}
        condition = "safe_value_range"
        witness = {
            "expression": expr,
            "result": computed,
            "type": op["result"]["type"],
            "destination_type": assignments[0]["value"]["type"],
            "site": op["location"],
        }
    else:
        # The alleged use is the null test of the stored result itself. Do
        # not extrapolate this sink-specific fact to an ownership/exit claim.
        events = _mapping(_mapping(issue.get("evidence_pack")).get("ast_cfg")).get("events") or []
        sources = [e for e in events if e.get("kind") == "allocation_result"]
        sinks = [
            e
            for e in events
            if e.get("kind") == "unchecked_allocation_use" and e.get("line") == line
        ]
        if (
            len(sources) != 1
            or len(sinks) != 1
            or sources[0].get("variable") != sinks[0].get("variable")
        ):
            return {}
        reads = [x for x in memory["derefs"] if x["location"]["line"] == line]
        if len(reads) != 1 or reads[0]["kind"] != "deref" or reads[0]["access"] != "read":
            return {}
        read = reads[0]
        base = read["base"]
        name, usr = base.get("name"), base.get("usr")
        if not usr or base.get("kind") != "DeclRefExpr" or name != sinks[0].get("variable"):
            return {}
        stores = [
            x
            for x in memory["assignments"]
            if x["block"] == read["block"]
            and x["location"]["line"] == sources[0]["line"]
            and x.get("left", {}).get("operand_usr") == usr
            and x["left"].get("op") == "*"
            and x.get("value", {}).get("kind") == "CallExpr"
            and x["value"].get("is_pointer")
        ]
        if len(stores) != 1 or stores[0]["end"]["offset"] >= read["location"]["offset"]:
            return {}
        call_offset = stores[0]["value"].get("offset")
        if not any(
            c.get("forwarded_allocation_extent") is not None
            or (
                c["callee"] in {"malloc", "calloc", "realloc"}
                and any(
                    (e.get("callee") or {}).get("is_system_header")
                    and e["callee"]["usr"] == c["callee_usr"]
                    for e in body["events"]
                )
            )
            for c in memory["calls"]
            if c["location"].get("offset") == call_offset
        ):
            return {}
        if any(
            stores[0]["end"]["offset"] < x["location"]["offset"] < read["location"]["offset"]
            for x in memory["calls"] + memory["assignments"]
        ):
            return {}
        guards = [
            e
            for e in body["cfg_edges"]
            if e["from"] == read["block"]
            and e["branch"] == "true"
            and re.sub(r"\s+", "", e.get("condition", "")) == "!*" + name
            and e["condition_location"]["line"] == line
            and e["condition_end"] == read["end"]
        ]
        if len(guards) != 1:
            return {}
        exits = [e for e in body["cfg_edges"] if e["from"] == guards[0]["to"]]
        failure = [r for r in memory["returns"] if r["block"] == guards[0]["to"]]
        if not exits or any(e["to"] != body["cfg_exit"] for e in exits) or len(failure) != 1:
            return {}
        if any(
            x["block"] == guards[0]["to"]
            for x in memory["calls"] + memory["assignments"] + memory["derefs"]
        ):
            return {}
        if any(c["location"]["line"] == line for c in memory["calls"]):
            return {}
        condition = "sink_independent"
        witness = {
            "store": sources[0]["expression"],
            "store_site": stores[0]["location"],
            "object_usr": usr,
            "guard": guards[0]["condition"],
            "site": read["location"],
            "failure_return": failure[0]["location"],
        }
    if condition not in binding.profile.counterfact_kinds:
        return {}
    return {
        "rule": rule,
        "binding": binding.binding_uid,
        "candidate": issue.get("candidate_uid"),
        "build": build,
        "function_usr": owner["usr"],
        "condition": condition,
        **witness,
    }


def local_counterfact_ref(witness: Mapping[str, Any]) -> str:
    return "LOCAL_" + hashlib.sha256(json.dumps(witness, sort_keys=True).encode()).hexdigest()[:32]


def replay_local_semantic_counter_claim(
    issue: Mapping[str, Any], val_data: Mapping[str, Any]
) -> ClaimReplayResult:
    """Replay a fast local rejection or a balanced rule-specific counterfact."""
    failures = _identity_checks(issue, val_data)
    refs, catalog_failures = _catalog_checks(issue, val_data)
    failures.extend(catalog_failures)
    if binding_for_issue(issue) is None:
        failures.append("validation_obligation_profile_missing")
    if issue.get("validation_mode") in {"balanced", "deep"}:
        binding = binding_for_issue(issue)
        catalog = _mapping(issue.get("validator_evidence_ref_catalog"))
        witnesses = [
            _mapping(_mapping(catalog.get(ref)).get("summary"))
            for ref in refs
            if _mapping(catalog.get(ref)).get("kind") == "local_rule_counterfact"
        ]
        if (
            not binding
            or binding.origin != "deterministic_rule"
            or issue.get("rule_revision") not in (None, binding.rule_revision)
            or not any(
                w.get("binding") == binding.binding_uid
                and w.get("rule") == binding.rule_id
                and w.get("build") == issue_build_context_id(issue)
                and w.get("candidate") == issue.get("candidate_uid")
                and w.get("condition") == _local_counter_condition(issue)
                and w.get("condition") in binding.profile.counterfact_kinds
                and local_counterfact_ref(w) in refs
                for w in witnesses
            )
        ):
            failures.append("rule_local_refutation_incomplete")
    elif issue.get("validation_mode") != "fast":
        failures.append("local_rejection_disabled_at_depth")
    if val_data.get("schema_version") != VALIDATOR_RESULT_VERSION:
        failures.append("validator_protocol_not_current")
    if validation_verdict(dict(val_data)) != "rejected":
        failures.append("validator_verdict_not_rejected")
    if (issue.get("rule_id") or issue.get("rule")) in PROTOCOL_EFFECT_CONDITIONS:
        failures.append("protocol_premise_requires_replay")
    elif requires_object_scope(issue) and not any(
        row.get("same_lock_covers_all_accesses") and row["fact_uid"] in refs for row in current_scope(issue)
    ):
        failures.append("shared_object_counterfact_incomplete")
    v2 = val_data.get("pass") == "evidence_recheck" and issue.get("validation_mode") in {"balanced", "deep"}
    if v2 and (
        requires_object_scope(issue) or "critical" in (issue.get("severity"), issue.get("impact_level"))
        or not issue.get("validator_indexed_delta") or issue.get("analysis_scope") == "conditional_source_branch"
    ):
        failures.append("v2_refutation_requires_full_investigation")
    if not v2 and str(val_data.get("pass") or "") != "initial":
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
    if normalize_missing_fact_kinds(
        issue.get("missing_fact_kinds")
    ) or normalize_missing_fact_kinds(fact_slice.get("missing_fact_kinds")):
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
