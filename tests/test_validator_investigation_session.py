from types import SimpleNamespace

import pytest

from zscope.agents.validator_agent.investigation import InvestigationSession
from zscope.agents.validator_agent.output import DecisionOutput
from zscope.common.cancellation import CancellationError, CancellationToken, bind_cancellation_token
from zscope.common.validator_protocol import ValidatorResultV3
from zscope.tools.contracts import tool_result
from zscope.core.validation.review_protocol import REVIEW_VERSION
from zscope.core.validation.review_session import ReviewSession


def _session(execute=None, **overrides):
    return InvestigationSession(
        {
            "candidate_subject_uid": "OBJECT_1",
            "candidate_build_context_id": "BUILD_1",
            "evidence_slice": {
                "obligation": {"candidate_uid": "CAND_1", "validation_cluster_uid": "VAL_1"},
                "allowed_missing_fact_kinds": ["value_range"],
                "evidence_ref_catalog": {},
            },
            **overrides,
        },
        execute_tool=execute or (lambda name, args: {"success": True, "data": {"code": "n < 8"}}),
        tools_schema=[],
        pass_kind="investigation_synthesis",
    )


def _fact(session):
    result = session("read_code", {"file_path": "demo.c"})
    return {
        "fact_kind": "value_range",
        "evidence_refs": [result["evidence_ref"]],
        "summary": "n is bounded by 8",
    }


@pytest.mark.parametrize(
    "kind,outcome,named_rule,condition_ids",
    [
        ("type_layout", None, False, []),
        ("guard_dominance", "supported", False, []),
        ("guard_dominance", "supported", False, ["fallible_status"]),
        ("type_layout", "refuted", False, []),
        ("counterexample", "refuted", False, ["fallible_status"]),
        ("counterexample", "refuted", True, []),
        ("counterexample", "refuted", True, ["fallible_status"]),
    ],
)
def test_optional_source_line_records_facts_without_a_positive_witness(
    kind, outcome, named_rule, condition_ids
):
    session = _session(
        autonomous_validation=True,
        evidence_slice={"obligation": {
            "rule_id": "error_probe_can_return_success", "positive_conditions": ["fallible_status"],
        }},
    )
    args = {**_fact(session), "fact_kind": kind, "source_line": "12 | if (n < 8)"}
    if outcome:
        args["condition_outcome"] = outcome
    if condition_ids:
        args["condition_ids"] = condition_ids
    if named_rule:
        args["rule_condition"] = "fallible_status"
    if kind == "counterexample":
        args.update(subject_uid="OBJECT_1", claim_scope="candidate_premise")

    result = session(session.fact_tool_name, args)
    assert result["success"], result
    fact = result["fact"]
    assert fact["fact_uid"] in session.allowed_refs
    assert fact.get("condition_outcome", "supported") == (outcome or "supported")
    assert "rule_witness" not in fact and "assumption_witness" not in fact
    assert fact["satisfies_fact_kinds"] == ([] if outcome == "refuted" else [kind])
    if condition_ids:
        assert session.conditions.rows["fallible_status"]["status"] == outcome
    args.pop("source_line")
    if outcome == "supported":
        args.pop("condition_outcome")
    assert session.record_fact(args) == result


@pytest.mark.parametrize(
    "field,value",
    [("rule_condition", "fallible_status"), ("discharge_assumption", "caller checks the bound")],
)
def test_positive_source_witness_error_identifies_the_requested_proof(field, value):
    session = _session(evidence_slice={
        "obligation": {"rule_id": "error_probe_can_return_success"},
        "hierarchical_contract": {"hypothesis": {"assumptions": ["caller checks the bound"]}},
    })
    # This test tool supplies code but has no build-bound read_code receipt.
    args = {**_fact(session), field: value, "source_line": "n < 8"}
    result = session.record_fact(args)
    assert not result["success"]
    assert result["error"].startswith(f"{field} requires a current build-bound read_code source_line")
    assert not session.investigation_facts


def test_soft_budget_joins_trailing_user_instruction_only_on_investigation_turns():
    session = _session(scan_depth="balanced", v3_soft_token_budget=10)
    original = {"role": "user", "content": "One investigative turn remains."}
    messages = [original]
    session.project_investigation_messages(messages, spent_tokens=10)
    assert len(messages) == 1 and messages[0]["role"] == "user"
    assert messages[0]["content"].startswith(original["content"] + "\n\n")
    assert "advisory token budget" in messages[0]["content"]
    assert original["content"] == "One investigative turn remains."

    messages = [original]
    session.project_investigation_messages(messages, spent_tokens=10, final_iteration=True)
    assert messages == [original]


def test_fact_registration_deduplicates_and_does_not_cross_sessions():
    first, second = _session(), _session(candidate_build_context_id="BUILD_2")
    args = _fact(first)
    result = first(first.fact_tool_name, args)
    assert result["success"]
    assert first(first.fact_tool_name, args) == result
    assert len(first.investigation_facts) == len(first.fact_ids) == 1
    assert result["fact"]["fact_uid"] in first.allowed_refs
    rejected = second(second.fact_tool_name, args)
    assert not rejected["success"]
    assert "prior TOOLFACT" in rejected["error"]
    assert not second.fact_ids


@pytest.mark.parametrize(
    "mutation",
    [
        {"extra": "not allowed"},
        {"summary": 123},
        {"summary": " "},
        {"fact_kind": "invented"},
        {"evidence_refs": [None]},
        {"evidence_refs": []},
    ],
)
def test_fact_recording_validates_arguments_before_mutating_evidence(mutation):
    session = _session()
    args = {**_fact(session), **mutation}
    assert not session(session.fact_tool_name, args)["success"]
    assert not session.investigation_facts
    assert session.allowed_refs == set(session.tool_fact_catalog)


def test_fact_reference_limit_is_enforced_locally():
    session = _session()
    args = _fact(session)
    args["evidence_refs"] *= 9
    assert not session(session.fact_tool_name, args)["success"]
    assert not session.investigation_facts


@pytest.mark.parametrize(
    "subject,build,scope,accepted",
    [
        ("OBJECT_1", "BUILD_1", "candidate_premise", True),
        ("OTHER_OBJECT", "BUILD_1", "candidate_premise", False),
        ("OBJECT_1", "", "candidate_premise", True),
        ("OBJECT_1", "BUILD_1", None, False),
        ("OBJECT_1", "BUILD_1", "invented_scope", False),
    ],
)
def test_counterexample_requires_exact_subject_scope_and_checks_available_build(
    subject, build, scope, accepted
):
    session = _session(autonomous_validation=True, candidate_build_context_id=build)
    args = {**_fact(session), "fact_kind": "counterexample", "subject_uid": subject}
    if scope is not None:
        args["claim_scope"] = scope
    assert session(session.fact_tool_name, args)["success"] == accepted
    assert bool(session.investigation_facts) == accepted


@pytest.mark.parametrize("subject,accepted", [("FALLBACK_OBJECT", True), ("OTHER", False)])
def test_counterexample_uses_the_resolved_obligation_subject(subject, accepted):
    session = _session(
        candidate_subject_uid="",
        autonomous_validation=True,
        evidence_slice={
            "obligation": {
                "candidate_uid": "CAND_1",
                "validation_cluster_uid": "VAL_1",
                "subject_uid": "FALLBACK_OBJECT",
            },
            "allowed_missing_fact_kinds": [],
            "evidence_ref_catalog": {},
        },
    )
    args = {
        **_fact(session),
        "fact_kind": "counterexample",
        "subject_uid": subject,
        "claim_scope": "candidate_premise",
    }
    assert session(session.fact_tool_name, args)["success"] is accepted
    assert bool(session.investigation_facts) is accepted


def test_failed_queries_cannot_be_registered_as_evidence():
    session = _session(lambda name, args: {"success": False, "error": "read failed"})
    result = session("read_code", {"file_path": "demo.c"})
    assert result["validator_new_evidence"] is False
    assert not session.tool_fact_catalog
    assert not session.observed_queries


@pytest.mark.parametrize("status", ["unavailable", "unsupported", "not_found"])
@pytest.mark.parametrize("data", [None, {"code": "misleading source"}])
def test_incomplete_tool_status_never_authorizes_evidence(status, data):
    session = _session(lambda name, args: tool_result(status=status, data=data))
    result = session("read_code", {"file_path": "demo.c"})
    assert result["validator_new_evidence"] is False
    assert "evidence_ref" not in result
    assert not session.tool_fact_catalog


@pytest.mark.parametrize("data", [None, {}, [], {"results": []}])
def test_envelope_diagnostics_are_not_evidence_or_progress(data):
    session = _session(
        lambda name, args: tool_result(
            data=data,
            providers=[args["file_path"]],
            warnings=["try another read"],
            next_actions=["search again"],
            coverage_details={"snapshot": args["file_path"]},
        )
    )
    for iteration in (1, 2, 3):
        assert not session._zscope_start_iteration(iteration)
        result = session("read_code", {"file_path": f"query{iteration}.c"})
        assert result["validator_new_evidence"] is False
    assert session._zscope_start_iteration(4)
    assert not session.tool_fact_catalog


@pytest.mark.parametrize("status", ["ok", "partial"])
def test_partial_coverage_preserves_concrete_source_evidence(status):
    session = _session(
        lambda name, args: tool_result(
            status=status,
            data={"source": {"code": "n < 8", "status": "current"}},
        )
    )
    assert session(session.fact_tool_name, _fact(session))["success"]


@pytest.mark.parametrize(
    "name,data",
    [
        ("read_code", {"latency_ms": 12}),
        ("read_code", {"source": {"latency_ms": 12}}),
        ("query_code_graph", {"edges": "not a record list", "latency_ms": 12}),
        ("query_code_graph", {"rows": [{"latency_ms": 12}]}),
        ("get_callers", {"callers": [], "caller_count": 0, "truncated": False}),
        ("custom_read", {"latency_ms": 12}),
    ],
)
def test_diagnostics_and_unrelated_fields_do_not_advance_an_investigation(name, data):
    session = _session(lambda *_: tool_result(data=data))
    assert not session(name, {})["validator_new_evidence"]
    assert not session.tool_fact_catalog


def test_same_source_at_different_latency_is_a_single_observation():
    session = _session(
        lambda name, args: tool_result(
            data={
                "source": {
                    "code": "n < 8",
                    "file": "demo.c",
                    "start_line": 1,
                    "latency_ms": args["max_lines"],
                },
                "latency_ms": args["max_lines"],
            }
        )
    )
    assert session("read_code", {"max_lines": 1})["validator_new_evidence"]
    assert not session("read_code", {"max_lines": 2})["validator_new_evidence"]


def test_supported_review_check_needs_backing_refs_to_become_an_observation():
    data = {"status": "supported", "claim_kind": "guard_bounds", "reason": "checked bound"}
    session = _session(lambda name, args: tool_result(data={**data, "evidence_refs": args["refs"]}))
    assert not session("check_validation_claim", {"refs": []})["validator_new_evidence"]
    assert session("check_validation_claim", {"refs": ["current-store"]})["validator_new_evidence"]


def test_error_body_cannot_authorize_an_otherwise_successful_payload():
    session = _session(
        lambda name, args: tool_result(
            data={"code": "untrusted response"},
            error={"code": "failed"},
        )
    )
    assert session("read_code", {"file_path": "demo.c"})["validator_new_evidence"] is False


@pytest.mark.parametrize(
    "tool,collection",
    [
        ("get_semantic_context", "records"),
        ("query_code_graph", "edges"),
        ("trace_data_flow", "paths"),
        ("query_static_findings", "findings"),
        ("search_code", "symbols"),
        ("search_code", "matches"),
        ("query_guard_coverage", "rows"),
        ("query_validation_facts", "items"),
        ("get_callers", "callers"),
    ],
)
@pytest.mark.parametrize("has_records", [False, True])
def test_collection_metadata_cannot_replace_missing_records(tool, collection, has_records):
    session = _session(
        lambda name, args: tool_result(
            status="partial",
            data={
                collection: [{"file": "demo.c", "code": "n < 8"}] if has_records else [],
                "subject": {"file": "demo.c", "name": "f"},
                "kind": "program_facts",
                "relation": "call",
                "summary": {"build_context_id": "BUILD_1", "freshness": "stale"},
                "provenance": {"revision": "current"},
            },
        )
    )
    result = session(tool, {"file_path": "demo.c"})
    assert result["validator_new_evidence"] is has_records
    assert bool(session.tool_fact_catalog) is has_records


def test_rephrasing_keeps_claims_but_does_not_reset_progress():
    session = _session()
    assert not session._zscope_start_iteration(1)
    fact = _fact(session)
    for iteration in (1, 2, 3):
        if iteration > 1:
            assert not session._zscope_start_iteration(iteration)
        assert session(
            session.fact_tool_name,
            {
                **fact,
                "summary": f"n is bounded by 8 (restatement {iteration})",
            },
        )["success"]
    assert not session._zscope_start_iteration(4)
    assert session._zscope_start_iteration(5)
    assert len(session.investigation_facts) == 3


def test_new_fact_kind_and_source_each_advance_progress():
    session = _session(
        lambda name, args: tool_result(data={"code": args["file_path"]}),
        autonomous_validation=True,
    )
    session._zscope_start_iteration(1)
    first = _fact(session)
    session(session.fact_tool_name, first)
    assert not session._zscope_start_iteration(2)
    session(session.fact_tool_name, {**first, "fact_kind": "guard_dominance"})
    assert not session._zscope_start_iteration(3)
    assert session.consecutive_no_evidence_fact_iterations == 0
    second = session("read_code", {"file_path": "caller.c"})
    assert not session._zscope_start_iteration(4)
    assert session.consecutive_no_evidence_fact_iterations == 0
    second_fact = {**first, "evidence_refs": [second["evidence_ref"]]}
    session(session.fact_tool_name, second_fact)
    assert not session._zscope_start_iteration(5)
    for refs in (
        [*first["evidence_refs"], second["evidence_ref"]],
        [second["evidence_ref"], *first["evidence_refs"]],
    ):
        session(session.fact_tool_name, {**first, "evidence_refs": refs})
    assert not session._zscope_start_iteration(6)
    assert not session._zscope_start_iteration(7)
    assert session._zscope_start_iteration(8)


def test_cancellation_during_query_cannot_publish_partial_evidence():
    token = CancellationToken()

    def execute(name, args):
        token.cancel("scan_cancelled")
        return {"success": True, "data": {"code": "partial evidence"}}

    session = _session(execute)
    with bind_cancellation_token(token), pytest.raises(CancellationError, match="scan_cancelled"):
        session("read_code", {"file_path": "demo.c"})
    assert not session.tool_fact_catalog
    assert not session.observed_queries


def test_review_receives_registered_fact_with_the_fact_tool_name():
    records = []
    review = SimpleNamespace(
        schemas=lambda: [],
        record_result=lambda name, args, result: records.append((name, result)),
    )
    session = _session(_review_session=review)
    session(session.fact_tool_name, _fact(session))
    name, result = records[-1]
    assert name == session.fact_tool_name
    assert result["fact"]["fact_uid"] in session.fact_ids


@pytest.mark.parametrize("bad_field", [{"limit": 101}, {"extra": 1}])
def test_review_query_checks_its_declared_schema_before_dispatch(bad_field):
    calls = []

    def query(uid, **arguments):
        calls.append(arguments)
        return {"complete": True, "items": [{"value": 8}]}

    review = ReviewSession(SimpleNamespace(store=SimpleNamespace(query=query)), {"function": "f"})
    session = _session(_review_session=review)
    args = {"kind": "types", "symbol": "f", "offset": 0, "limit": 100}
    rejected = session("query_validation_facts", args | bad_field)
    assert rejected["success"] is False and next(iter(bad_field)) in rejected["error"]
    assert not calls and not session.tool_fact_catalog
    accepted = session("query_validation_facts", args)
    assert calls == [args] and accepted["evidence_ref"] in session.tool_fact_catalog


@pytest.mark.parametrize("at_limit", [False, True])
def test_proposal_receipt_is_audited_but_never_becomes_evidence(tmp_path, at_limit):
    source = tmp_path / "subject.c"
    source.write_text("int f(void) { return 1; }\n", encoding="utf-8")
    fn = {"name": "f", "loc": {"file": str(source), "line": 1}, "range": {"end": {"line": 1}}}
    checker = SimpleNamespace(
        store=SimpleNamespace(load=lambda _: {"complete": True, "source": str(source)}),
        _functions=lambda _: {"f": fn},
    )
    issue = {
        "function": "f",
        "review_related_proposals": [{} for _ in range(16 if at_limit else 0)],
    }
    review = ReviewSession(checker, issue, related=True)
    session = _session(_review_session=review, review_protocol_enabled=True)
    ref = _fact(session)["evidence_refs"][0]
    args = dict(
        function="f",
        category="review",
        source="value",
        sink="return",
        line=1,
        description="Review a neighboring claim",
        trigger_condition="call f",
        analysis_scope="current_build",
        evidence_refs=[ref],
    )
    session._zscope_start_iteration(1)
    receipt = session("propose_related_candidate", args)
    assert receipt["data"]["accepted"] is (not at_limit)
    assert issue["review_tool_results"][-1]["result"] == receipt
    assert not receipt["validator_new_evidence"] and "evidence_ref" not in receipt
    session._zscope_start_iteration(2)
    assert session.consecutive_no_evidence_fact_iterations == 1
    assert session.allowed_refs == session.tool_fact_catalog.keys() == {ref}


def _terminal(**changes):
    return {
        **ValidatorResultV3(
            candidate_uid="CAND_1",
            validation_cluster_uid="VAL_1",
            validation_pass="investigation_synthesis",
            verdict="uncertain",
            reasoning="The condition remains unknown",
            positive_evidence=(),
            negative_evidence=(),
            evidence_refs=(),
            blocking_negative_evidence=False,
            missing_fact_request=None,
            stop_reason="investigation_exhausted",
        ).to_dict(),
        **changes,
    }


@pytest.mark.parametrize(
    "changes",
    [
        {"evidence_refs": [{}]},
        {"verdict": {}},
        {"candidate_uid": "OTHER_CANDIDATE"},
        {"validation_cluster_uid": "OTHER_CLUSTER"},
        {"pass": "initial"},
    ],
)
def test_invalid_terminals_are_rejected_without_raising(changes):
    assert _session().accept_result(_terminal(**changes))["valid"] is False


def test_terminal_missing_fact_request_respects_candidate_policy():
    result = _session().accept_result(
        _terminal(
            stop_reason="missing_fact",
            missing_fact_request={"fact_kind": "caller_contract", "reason": "need callers"},
        )
    )
    assert not result["valid"]
    assert result["error"] == "unsupported investigation fact kind"


def _decision(**changes):
    result = _terminal(**changes)
    return {
        key: result[key]
        for key in (
            "verdict",
            "reasoning",
            "positive_evidence",
            "negative_evidence",
            "evidence_refs",
            "blocking_negative_evidence",
            "missing_fact_request",
        )
    }


@pytest.mark.parametrize("verdict", ["verified", "rejected", "uncertain"])
def test_compact_terminal_binds_public_identity_and_stop_reason(verdict):
    session = _session()
    raw = _decision(verdict=verdict)
    accepted = session.accept_result(raw)
    assert accepted["valid"]
    public = accepted["payload"]
    assert public["candidate_uid"] == "CAND_1"
    assert public["validation_cluster_uid"] == "VAL_1"
    assert public["pass"] == "investigation_synthesis"
    assert public["stop_reason"] == (
        "no_evidence_gain" if verdict == "uncertain" else "decision_complete"
    )
    assert session.accepted_result == public
    assert session.terminal_output.payload is raw
    assert "stop_reason" not in raw


def test_compact_missing_fact_request_binds_supplied_subject_and_function():
    session = _session(
        candidate_subject_uid="",
        evidence_slice={
            "obligation": {
                "candidate_uid": "CAND_1",
                "validation_cluster_uid": "VAL_1",
                "subject_uid": "OBJECT_FROM_OBLIGATION",
                "function_uid": "FUNCTION_1",
            },
            "allowed_missing_fact_kinds": ["value_range"],
        },
    )
    accepted = session.accept_result(
        _decision(missing_fact_request={"fact_kind": "value_range", "reason": "需要上界"})
    )
    assert accepted["valid"]
    assert accepted["payload"]["stop_reason"] == "missing_fact"
    assert accepted["payload"]["missing_fact_request"] == {
        "fact_kind": "value_range",
        "reason": "需要上界",
        "subject_uid": "OBJECT_FROM_OBLIGATION",
        "function_uid": "FUNCTION_1",
    }


@pytest.mark.parametrize(
    "changes",
    [
        {"candidate_uid": "OTHER"},
        {"stop_reason": "decision_complete"},
        {
            "missing_fact_request": {
                "fact_kind": "value_range",
                "reason": "上界",
                "subject_uid": "INVENTED",
            }
        },
        {
            "verdict": "verified",
            "missing_fact_request": {"fact_kind": "value_range", "reason": "上界"},
        },
    ],
)
def test_compact_terminal_rejects_mixed_scope_and_inconsistent_requests(changes):
    session = _session()
    assert not session.accept_result({**_decision(), **changes})["valid"]
    assert session.accepted_result is None


def test_terminal_reuses_decoded_output_and_clears_an_earlier_verdict(monkeypatch):
    session = _session()
    decoded = DecisionOutput.from_payload(_decision())
    monkeypatch.setattr(DecisionOutput, "from_payload", lambda value: pytest.fail("decoded twice"))
    assert session.accept_result(decoded)["valid"]
    assert session.terminal_output is decoded
    invalid = DecisionOutput({"verdict": "invalid"}, None)
    assert not session.accept_result(invalid)["valid"]
    assert session.terminal_output is invalid
    assert session.accepted_result is None


def _review(decision, *, version=True):
    result = {
        "decision": decision,
        "prior_rejection": {
            "assessment": "not_applicable",
            "reason": "无先前拒绝",
            "evidence_refs": [],
        },
        "defect_case": {
            "status": "incomplete",
            "subject": "对象",
            "source": "入口",
            "sink": "访问",
            "path": "入口到访问",
            "trigger": "上界未知",
            "guard_analysis": "待核实",
            "evidence_refs": [],
            "missing_conditions": ["上界"],
        },
    }
    if version:
        result["schema_version"] = REVIEW_VERSION
    return result


@pytest.mark.parametrize(
    "compact,version,accepted",
    [
        (True, False, True),
        (True, True, True),
        (False, True, True),
        (False, False, False),
    ],
)
def test_review_accepts_new_wire_and_preserves_historical_envelope_contract(
    compact, version, accepted
):
    session = _session(review_protocol_enabled=True)
    raw = _review(_decision() if compact else _terminal(), version=version)
    result = session.accept_result(raw)
    assert result["valid"] == accepted
    if accepted:
        assert session.accepted_result == result["payload"]
        assert session.accepted_review["envelope"]["schema_version"] == REVIEW_VERSION
        assert session.accepted_review["envelope"]["decision"]["candidate_uid"] == "CAND_1"
        assert session.terminal_output.payload is raw


@pytest.mark.parametrize("compact", [False, True])
def test_review_rejects_wrong_version_and_clears_old_review(compact):
    session = _session(review_protocol_enabled=True)
    decision = _decision() if compact else _terminal()
    assert session.accept_result(_review(decision))["valid"]
    invalid = {**_review(decision), "schema_version": "unsupported"}
    assert not session.accept_result(invalid)["valid"]
    assert session.accepted_result is None
    assert session.accepted_review == {}


def test_review_caches_adjudicated_decision_instead_of_the_proposed_verdict():
    session = _session(review_protocol_enabled=True)
    raw = _review(_decision(verdict="verified"), version=False)
    result = session.accept_result(raw)
    assert result["valid"]
    assert raw["decision"]["verdict"] == "verified"
    assert session.accepted_result["verdict"] == "uncertain"
    assert session.accepted_result["stop_reason"] == "unsupported_fact"


@pytest.mark.parametrize("value", [0, -1, False, 8, 0.5])
def test_numeric_and_boolean_program_values_are_evidence(value):
    session = _session(lambda name, args: tool_result(data={"records": [{"value": value}]}))
    assert session("get_semantic_context", {"query": "f"})["validator_new_evidence"]


def test_progress_preserves_record_associations_and_source_whitespace():
    bodies = iter(
        [
            {"records": [{"name": "a", "value": 0}, {"name": "b", "value": 1}]},
            {"records": [{"name": "a", "value": 1}, {"name": "b", "value": 0}]},
            {"code": 'puts("a b");'},
            {"code": 'puts("a  b");'},
        ]
    )
    session = _session(lambda name, args: tool_result(data=next(bodies)))
    for index in range(4):
        name = "get_semantic_context" if index < 2 else "read_code"
        assert session(name, {"start_line": index + 1})["validator_new_evidence"]


def test_record_reordering_and_pagination_metadata_are_not_progress():
    session = _session(
        lambda name, args: tool_result(
            data={
                "records": (
                    [{"name": "a"}, {"name": "b"}]
                    if args["offset"] == 0
                    else [{"name": "b"}, {"name": "a"}]
                ),
                "summary": {"version": args["offset"]},
            }
        )
    )
    assert session("get_semantic_context", {"offset": 0})["validator_new_evidence"]
    assert not session("get_semantic_context", {"offset": 2})["validator_new_evidence"]


def test_semantic_cache_diagnostics_without_payload_are_not_evidence():
    session = _session(
        lambda name, args: tool_result(
            status="partial",
            data={
                "kind": "function",
                "subject": {"name": args["symbol_id"]},
                "snapshot": {"status": "stale", "data": {"value": 8}, "reason": "changed"},
                "contract": {},
            },
        )
    )
    assert not session("get_semantic_context", {"symbol_id": "f"})["validator_new_evidence"]


def test_semantic_record_reordering_is_not_progress():
    session = _session(
        lambda name, args: tool_result(
            data={
                "kind": "program_facts",
                "records": args["records"],
            }
        )
    )
    assert session("get_semantic_context", {"records": [{"id": "a"}, {"id": "b"}]})[
        "validator_new_evidence"
    ]
    assert not session("get_semantic_context", {"records": [{"id": "b"}, {"id": "a"}]})[
        "validator_new_evidence"
    ]


def test_review_fact_page_without_items_is_not_evidence():
    session = _session(
        lambda name, args: {
            "success": True,
            "data": {
                "items": [],
                "file_path": "demo.c",
                "function": "f",
                "complete": True,
                "fact_store_id": "STORE_1",
                "total": 0,
                "next_offset": None,
            },
        }
    )
    assert not session("query_validation_facts", {})["validator_new_evidence"]


@pytest.mark.parametrize(
    "data",
    [
        {"complete": False, "reason": "stale_fact_dependencies", "file_path": "demo.c"},
        {"rows": [], "complete": False, "known_call_site_count": 0, "file_path": "demo.c"},
        {
            "claim_kind": "auto",
            "status": "unknown",
            "reason": "incomplete_compiler_facts",
            "file_path": "demo.c",
        },
    ],
)
def test_review_diagnostics_cannot_authorize_facts(data):
    session = _session(lambda name, args: {"success": True, "data": data})
    assert not session("check_validation_claim", {})["validator_new_evidence"]


def test_symbol_read_uses_returned_location_and_actual_truncation():
    session = _session(
        lambda name, args: tool_result(
            data={
                "symbol": {
                    "name": "f",
                    "location": {"file": "demo.c", "start_line": 3, "end_line": 20},
                },
                "source": {"file": "demo.c", "start_line": 3, "end_line": 8, "code": "n < 8"},
            }
        )
    )
    result = session("read_code", {"symbol_id": "SYMBOL_1", "end_line": 20})
    record = session.tool_fact_catalog[result["evidence_ref"]]
    assert record["location"] == {"file": "demo.c", "function": "f", "start_line": 3, "end_line": 8}


def test_graph_evidence_retains_callsite_location():
    session = _session(
        lambda name, args: tool_result(
            data={
                "edges": [
                    {
                        "source": {"name": "f", "location": {"file": "demo.c", "start_line": 2}},
                        "target": {"name": "g"},
                        "site": {"file": "demo.c", "line": 9, "column": 2},
                    }
                ]
            }
        )
    )
    result = session("query_code_graph", {"symbol_id": "SYMBOL_1"})
    assert session.tool_fact_catalog[result["evidence_ref"]]["location"]["start_line"] == 9


def test_non_counterexample_cannot_invent_subjects_to_extend_progress():
    session = _session(autonomous_validation=True)
    args = _fact(session)
    result = session(session.fact_tool_name, {**args, "subject_uid": "OTHER_OBJECT"})
    assert not result["success"]
    assert not session.fact_progress


def test_redundant_fact_refs_do_not_create_a_second_claim():
    session = _session()
    args = _fact(session)
    first = session(session.fact_tool_name, args)
    second = session(session.fact_tool_name, {**args, "evidence_refs": args["evidence_refs"] * 2})
    assert first == second
    assert len(session.investigation_facts) == 1


def test_fact_cannot_relabel_evidence_from_another_build():
    session = _session(
        lambda name, args: tool_result(
            data={"source": {"code": "n < 8", "build_context_id": "BUILD_2"}}
        )
    )
    args = _fact(session)
    result = session(session.fact_tool_name, args)
    assert result == {"success": False, "error": "fact evidence belongs to a different build"}
    assert not session.fact_ids
    assert not session.fact_progress


@pytest.fixture
def compiled_read_tool(tmp_path):
    import json
    from cpp_memory_tools import compiler
    from test_single_slot_pool import native_index
    from zscope.tools.read_code import ReadCodeTool
    from zscope.tools.source_access import ProjectSourceAccess
    from zscope.tools.symbols import SymbolCatalog

    source = tmp_path / "demo.c"
    source.write_text(
        """#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
void f(unsigned n,int fd) {
    if (n >= 8) return;
    read(fd,&n,sizeof(n));
    n = (unsigned long)read(fd,&n,sizeof(n));
    while (read(fd,&n,sizeof(n)) > 0) break;
    scanf("%u",&n);
    /* read(fd,&n,sizeof(n)); */
    const char *message="read(fd,&n,sizeof(n))";
    int exposed(unsigned long n);
    n = strtoul("10",0,10);
    if (fd < 0) return;
    pread(fd,&n,sizeof(n),0);
    fscanf(stdin,"%u",&n);
    /* example:
       read(fd,&n,sizeof(n));
    */
}
extern ssize_t
read(int,void *,size_t);
void compound(int fd) {
    char b[8];
    if (!fgets(b, sizeof b, stdin)) return;
    if (fd >= 0 && read(fd,b,1) > 0) return;
    if (fd < 0 || read(fd,b,1) <= 0) return;
    /* if (!fgets(b,sizeof b,stdin)) return; */
    const char *msg = "ok && read(fd,b,1)";
}
"""
    )
    other = tmp_path / "caller.c"
    other.write_text("int caller(int n) {\n    if (n < 0)\n        return 0;\n    return n;\n}\n")
    db = tmp_path / "compile_commands.json"
    db.write_text(
        json.dumps(
            [
                {
                    "file": str(tu),
                    "directory": str(tmp_path),
                    "arguments": [compiler(), "-c", str(tu)],
                }
                for tu in (source, other)
            ]
        )
    )
    backend, index = native_index(tmp_path, source, db)
    try:
        build = index.get_function_program_facts("f", str(source))["build_context_id"]
        tool = ReadCodeTool(index, SymbolCatalog(index), ProjectSourceAccess(tmp_path))

        def execute(name, args):
            assert name == "read_code" and not tool.validate_arguments(args)
            result = tool.execute(args)
            assert not tool.validate_result(result)
            return result

        yield execute, build, source
    finally:
        backend.close()


def test_read_code_explicit_null_build(compiled_read_tool):
    execute, build, _ = compiled_read_tool
    args = {"file_path": "demo.c", "start_line": 5, "end_line": 5, "build_context_id": None}
    direct = execute("read_code", args)["data"]["source"]
    assert "read_receipt" not in direct
    session = _session(execute, candidate_build_context_id=build, autonomous_validation=True)
    observation = session("read_code", args)
    record = session.tool_fact_catalog[observation["evidence_ref"]]
    assert record["build_context_ids"] == [build] and record["read_receipt"]


@pytest.mark.parametrize("inline", [False, True])
def test_source_bound_input_fact_and_tool_read_survive_runner_replay(compiled_read_tool, inline):
    from zscope.core.validation.claims import replay_positive_claim
    from zscope.core.validation.runner import ValidationRunner

    execute, build, source = compiled_read_tool
    decision = {
        "fact_uids": ["base"],
        "dependency_code_hashes": ["source-hash"],
        "facts": [
            {
                "fact_uid": "base",
                "code_hash": "source-hash",
                "function_uid": "f",
                "build_context_id": build,
                "fact_kind": "sink",
            }
        ],
    }
    catalog = {"base": {"kind": "decision_fact", "summary": "call at f"}}
    assumption = "the caller checks the bound"
    contract = {
        "hypothesis": {"assumptions": [assumption, "the caller rejects a negative descriptor"]}
    }
    session = _session(
        execute,
        candidate_build_context_id=build,
        autonomous_validation=True,
        evidence_slice={
            "obligation": {"candidate_uid": "candidate", "validation_cluster_uid": "cluster"},
            "hierarchical_contract": contract,
            "decision_facts": decision,
            "evidence_ref_catalog": catalog,
        },
    )
    observed = session("read_code", {"file_path": "demo.c", "start_line": 5})
    args = {"summary": "caller checks range", "evidence_refs": [observed["evidence_ref"]]}
    args.update(fact_kind="caller_contract", evidence_refs=["base", *args["evidence_refs"]])
    args.update(discharge_assumption=assumption, source_line="unobserved line")
    assert not session.record_fact(args)["success"]
    args["source_line"] = "5 |     if (n >= 8) return;"
    if inline:
        submitted = session.accept_result({**_decision(), "recorded_facts": [args, args]})
        assert submitted["valid"]
        (fact,) = session.investigation_facts
        assert submitted["payload"]["evidence_refs"] == [fact["fact_uid"]]
        assert "recorded_facts" not in submitted["payload"]
    else:
        fact = session.record_fact(args)["fact"]
    raw = {
        "candidate_uid": "candidate",
        "validation_cluster_uid": "cluster",
        "validator_evidence_ref_catalog": catalog,
        "build_context_id": build,
        "decision_fact_slice": decision,
        "source": "result",
        "sink": "use",
        "evidence_pack": {"hierarchical_contract": contract},
        "rule_id": "clang_cfg_out_param_used_before_success_check",
    }
    verdict = {
        "schema_version": "zscope.validator-result.v3",
        "candidate_uid": "candidate",
        "validation_cluster_uid": "cluster",
        "verdict": "verified",
        "pass": "investigation_synthesis",
        "stop_reason": "investigation_complete",
        "evidence_refs": [fact["fact_uid"]],
        "positive_evidence": ["checked contract"],
        "blocking_negative_evidence": False,
    }
    invalid = {
        **fact,
        "fact_uid": "FACT_V3_invalid",
        "evidence_refs": ["absent"],
        "build_context_id": "other",
    }
    ValidationRunner._apply_v3_investigation_facts(
        raw,
        verdict,
        {
            "validator_investigation_facts": [fact, invalid],
            "validator_tool_fact_catalog": session.tool_fact_catalog,
        },
    )
    assert raw["v3_fact_rejection_reasons"] == [
        {
            "fact_uid": "FACT_V3_invalid",
            "reasons": ["unknown_backing_ref:absent", "build_context_mismatch"],
        }
    ]
    assert fact["fact_uid"] in raw["decision_fact_slice"]["fact_uids"]
    contract["hypothesis"]["assumptions"] = [assumption]
    result = replay_positive_claim(raw, verdict)
    assert result.accepted, result.failures
    contract["hypothesis"]["assumptions"].append("the caller rejects a negative descriptor")
    assert (
        "unresolved_semantic_hypothesis_assumptions" in replay_positive_claim(raw, verdict).failures
    )

    other = "the caller rejects a negative descriptor"
    args.update(
        discharge_assumption=other, source_line="if (fd < 0) return;", summary="second check"
    )
    second = session.record_fact(args)["fact"]
    verdict["evidence_refs"].append(second["fact_uid"])
    ValidationRunner._apply_v3_investigation_facts(
        raw,
        verdict,
        {
            "validator_investigation_facts": [fact, second],
            "validator_tool_fact_catalog": session.tool_fact_catalog,
        },
    )
    assert replay_positive_claim(raw, verdict).accepted
    foreign = _session(
        execute,
        candidate_build_context_id="other",
        autonomous_validation=True,
        evidence_slice={"hierarchical_contract": contract, "obligation": {}},
    )
    result = foreign("read_code", {"file_path": "demo.c", "start_line": 5})
    assert not foreign.record_fact({**args, "evidence_refs": [result["evidence_ref"]]})["success"]
    forged = dict(verdict, evidence_refs=[second["fact_uid"]])
    assert not replay_positive_claim(raw, forged).accepted
    observation = raw["v3_tool_fact_catalog"][observed["evidence_ref"]]
    original_receipt = observation["read_receipt"]
    observation["read_receipt"] = "unissued"
    assert not replay_positive_claim(raw, verdict).accepted
    observation["read_receipt"] = original_receipt
    source.write_text(source.read_text().replace("n >= 8", "n >= 9"))
    assert not replay_positive_claim(raw, verdict).accepted


def test_lockset_fact_can_cite_the_reported_line_range(compiled_read_tool):
    execute, build, source = compiled_read_tool
    session = _session(
        execute,
        candidate_build_context_id=build,
        autonomous_validation=True,
        evidence_slice={
            "obligation": {
                "rule_id": "clang_cfg_unlock_without_matching_lock",
                "location": f"{source}:14-16",
            }
        },
    )
    read = session("read_code", {"file_path": "demo.c", "start_line": 14, "end_line": 16})
    fact = session.record_fact(
        {
            "fact_kind": "lockset",
            "summary": "unlock at the reported site",
            "evidence_refs": [read["evidence_ref"]],
        }
    )
    assert fact["success"] and fact["fact"]["fact_kind"] == "lockset"


def test_raw_evidence_identity_is_bound_to_the_current_candidate_build():
    first, second = _session(), _session(candidate_build_context_id="BUILD_2")
    assert _fact(first)["evidence_refs"] != _fact(second)["evidence_refs"]


@pytest.mark.parametrize("code", ["int exposed(unsigned long n);", "n = SSL_read(ctx, buf, size);"])
def test_source_controllability_uses_cited_observations(code):
    session = _session(lambda name, args: tool_result(data={"code": code}), autonomous_validation=True)
    args = {**_fact(session), "fact_kind": "source_controllability"}
    assert session.record_fact(args)["success"]
    assert not session.record_fact({**args, "evidence_refs": ["missing_read"]})["success"]


def test_fact_can_use_current_build_evidence():
    session = _session(
        lambda name, args: tool_result(
            data={"source": {"code": "n < 8", "build_context_id": "BUILD_1"}}
        )
    )
    result = session(session.fact_tool_name, _fact(session))
    assert result["success"]
    assert result["fact"]["build_context_id"] == "BUILD_1"


def test_query_build_cannot_be_hidden_by_a_result_without_build_ids():
    session = _session()
    read = session("read_code", {"file_path": "demo.c", "build_context_id": "BUILD_2"})
    result = session(
        session.fact_tool_name,
        {
            "fact_kind": "value_range",
            "evidence_refs": [read["evidence_ref"]],
            "summary": "n < 8",
        },
    )
    assert not result["success"]
    assert not session.fact_ids


def test_failed_query_can_retry_but_does_not_extend_no_gain_budget():
    calls = []

    def fail(name, args):
        calls.append(args)
        return {"success": False, "error": "temporarily unavailable"}

    session = _session(fail)
    for iteration in (1, 2, 3):
        assert not session._zscope_start_iteration(iteration)
        result = session("read_code", {"file_path": "demo.c"})
        assert result["error"] == "temporarily unavailable"
    assert session._zscope_start_iteration(4)
    assert session("read_code", {"file_path": "demo.c"})["error"].startswith("validator_v3_no_new")
    assert len(calls) == 3


def test_exception_does_not_lock_query_or_publish_evidence():
    calls = []

    def execute(name, args):
        calls.append(args)
        if len(calls) == 1:
            raise RuntimeError("broken read")
        return tool_result(data={"code": "n < 8"})

    session = _session(execute)
    with pytest.raises(RuntimeError, match="broken read"):
        session("read_code", {"file_path": "demo.c"})
    assert not session.tool_fact_catalog
    assert not session.observed_queries
    assert session("read_code", {"file_path": "demo.c"})["validator_new_evidence"]

def test_input_fact_can_be_bound_by_file_and_line_without_a_function_uid():
    from zscope.common.validator_protocol import current_input_fact_records

    base = {"fact_uid": "src", "code_hash": "current-digest", "build_context_id": "current"}
    decision = {"fact_uids": ["src"], "dependency_code_hashes": ["current-digest"],
                "facts": [{**base, "locations": [{"file": "module.c", "line": 17}]}]}
    catalog = {"src": {"kind": "decision_fact"}}
    assert current_input_fact_records(catalog, decision, "current")["src"]["location"]["start_line"] == 17
    assert current_input_fact_records(catalog, decision, "stale") == {}
    decision["facts"] = [base]
    assert current_input_fact_records(catalog, decision, "current") == {}


def test_current_other_tu_receipt_and_multiline_assumption(compiled_read_tool):
    from zscope.core.validation.condition_tasks import observation_view
    from zscope.tools.read_code import current_tool_build

    execute, build, _ = compiled_read_tool
    assumption = "negative values return zero"
    session = _session(
        execute,
        candidate_build_context_id=build,
        autonomous_validation=True,
        evidence_slice={
            "obligation": {"candidate_uid": "C", "validation_cluster_uid": "V"},
            "hierarchical_contract": {"hypothesis": {"assumptions": [assumption]}},
        },
    )
    assert assumption in session.prompt(5)
    args = {"file_path": "caller.c", "start_line": 1, "end_line": 4, "build_context_id": build}
    first, second = execute("read_code", args), execute("read_code", args)
    assert first["data"]["source"]["read_receipt"] != second["data"]["source"]["read_receipt"]
    assert observation_view(first) == observation_view(second)
    result = session("read_code", args)
    ref = result["evidence_ref"]
    record = session.tool_fact_catalog[ref]
    assert record["build_context_ids"] and build not in record["build_context_ids"]
    assert current_tool_build(record, build) and not current_tool_build(record, "other-variant")
    request = dict(
        fact_kind="caller_contract",
        evidence_refs=[ref],
        summary=assumption,
        discharge_assumption=assumption,
        source_line="(n < 0)   return 0;",
    )
    assert session.record_fact(request)["success"]
    assert not session.record_fact({**request, "source_line": "(n > 0) return 0;"})["success"]


def test_raw_tool_citation_survives_positive_replay_without_inventing_missing_kinds(
    compiled_read_tool,
):
    from test_validation_claims import _issue, _verified
    from zscope.core.validation.claims import replay_positive_claim
    from zscope.core.validation.runner import ValidationRunner

    execute, build, _ = compiled_read_tool
    session = _session(execute, candidate_build_context_id=build)
    ref = session("read_code", {"file_path": "demo.c", "start_line": 5, "end_line": 6})[
        "evidence_ref"
    ]
    decision = {**_verified(), "pass": "investigation_synthesis", "evidence_refs": [ref]}
    for missing in ([], ["value_range"]):
        issue = {**_issue(), "build_context_id": build, "missing_fact_kinds": missing}
        ValidationRunner._apply_v3_investigation_facts(
            issue, decision, {"validator_tool_fact_catalog": session.tool_fact_catalog}
        )
        assert issue["v3_evidence_closure"]["complete"] is (not missing)
        assert replay_positive_claim(issue, decision).accepted is (not missing)


def test_final_turn_registers_existing_source_and_then_only_submits(compiled_read_tool):
    import json
    from test_validator_v3_wire import loopback_gateway

    execute, build, _ = compiled_read_tool
    assumption = "negative inputs return zero"
    session = _session(
        execute,
        candidate_build_context_id=build,
        autonomous_validation=True,
        evidence_slice={
            "obligation": {"candidate_uid": "C", "validation_cluster_uid": "V"},
            "allowed_missing_fact_kinds": ["caller_contract", "counterexample"],
            "hierarchical_contract": {"hypothesis": {"assumptions": [assumption]}},
        },
    )
    ref = session(
        "read_code",
        {"file_path": "caller.c", "start_line": 1, "end_line": 4, "build_context_id": build},
    )["evidence_ref"]
    offered = []
    terminal = "emit_validator_result_v3"

    def reply(payload):
        offered.append({tool["function"]["name"] for tool in payload["tools"]})
        if len(offered) == 1:
            name, args = session.fact_tool_name, {
                "fact_kind": "caller_contract",
                "evidence_refs": [ref],
                "summary": assumption,
                "discharge_assumption": assumption,
                "source_line": "(n < 0)   return 0;",
            }
        else:
            name, args = terminal, _decision(evidence_refs=sorted(session.fact_ids))
        message = {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                {
                    "id": str(len(offered)),
                    "type": "function",
                    "function": {"name": name, "arguments": json.dumps(args)},
                }
            ],
        }
        return 200, {"choices": [{"finish_reason": "tool_calls", "message": message}]}

    with loopback_gateway(reply) as client:
        result = client.run_conversation_with_tools(
            messages=[{"role": "user", "content": session.prompt(1)}],
            tools_schema=[
                session.fact_tool_schema,
                {
                    "type": "function",
                    "function": {"name": terminal, "parameters": {"type": "object"}},
                },
            ],
            tool_executor=session,
            terminal_tool_name=terminal,
            terminal_tool_handler=session.accept_result,
            terminal_tool_required=True,
            max_iterations=1,
        )
    assert offered == [{session.fact_tool_name, terminal}, {terminal}]
    assert len(session.fact_ids) == 1 and result["terminal_tool_valid"]
    assert session.accepted_result["evidence_refs"] == sorted(session.fact_ids)


@pytest.mark.parametrize("depth,size,warm", [("balanced", 3, False), ("deep", 25, True)])
def test_local_prefetch_reads_current_symbols_and_completes_in_one_model_turn(tmp_path, depth, size, warm):
    import json
    from copy import deepcopy

    from cpp_memory_tools import compiler
    from test_single_slot_pool import native_index
    from test_validator_v3_wire import loopback_gateway
    from zscope.agents.validator_agent.agent import ValidatorAgent
    from zscope.core.validation.investigation_reuse import PROTOCOL
    from zscope.tools.code_graph_query import QueryCodeGraphTool
    from zscope.tools.read_code import ReadCodeTool
    from zscope.tools.symbols import SymbolCatalog, valid_symbol_id

    source = tmp_path / "prefetch.c"
    helpers = "".join(
        f"static int helper_{i}(int n) {{\n" + "    n += 1;\n" * (size - 3) + "    return n;\n}\n"
        for i in range(8)
    )
    call_chain = " + ".join(f"helper_{i}(value)" for i in range(8))
    body = f"int candidate(int value) {{ /* ONLY_COMMENT */\n    return KEEP(value) + {call_chain};\n}}\n"
    source.write_text(
        "#define KEEP(n) (n)\n#define ONLY_COMMENT 17\n" + helpers + body
        + "int entry(int value) { return candidate(value); }\n",
        encoding="utf-8",
    )
    database = tmp_path / "compile_commands.json"
    database.write_text(json.dumps([{
        "file": str(source), "directory": str(tmp_path), "arguments": [compiler(), "-c", str(source)],
    }]))
    backend, index = native_index(tmp_path, source, database)
    try:
        catalog = SymbolCatalog(index)

        class ReadRecorder(ReadCodeTool):
            requests: list[dict] = []

            def execute(self, arguments):
                self.requests.append(arguments)
                return super().execute(arguments)

        reader = ReadRecorder(index, catalog)
        graph = QueryCodeGraphTool(index, catalog)
        (candidate,) = catalog.search("candidate", ["function"], "exact", None)
        sid = candidate["symbol_id"]
        build = index.get_function_program_facts("candidate", str(source))["build_context_id"]
        start, end = candidate["start_line"], candidate["end_line"]
        evidence = {
            "obligation": {"function": "candidate", "location": f"{source}:{start + 1}:3"},
            "allowed_missing_fact_kinds": ["value_range"],
            "code": {
                "function_context": body,
                "function_code": body,
                "location_snippet": index.get_file_snippet(source.name, start, end + 1),
                "callers": index.get_callers("candidate", limit=8),
                "callees": index.get_callees("candidate", limit=12),
            },
        }
        original = deepcopy(evidence)
        data = {
            "scan_depth": depth, "finding_uid": "C", "validation_cluster_uid": "V",
            "candidate_build_context_id": build, "evidence_slice": evidence,
        }
        if warm:
            # Replay locates the same source using a file range instead of the symbol.
            args = {"file_path": source.name, "start_line": start, "end_line": end}
            observation = reader.execute({**args, "build_context_id": build})
            reader.requests.clear()
            data["_investigation_query_plan"] = {
                "schema_version": PROTOCOL,
                "queries": [{"name": "read_code", "arguments": args, "observation": observation}],
            }
        else:
            evidence["obligation"]["positive_conditions"] = ["returned_value"]
            original = deepcopy(evidence)

        requests = []
        prefix = "Current local source prefetch."

        def submit(payload):
            messages = [msg["content"] for msg in payload["messages"] if msg["role"] == "user"]
            wire = messages[0]
            block, _ = json.JSONDecoder().raw_decode(wire.split(prefix, 1)[1].split("\n", 1)[1])
            requests.append((messages, block))
            args = {
                **_decision(),
                "recorded_facts": [{
                    "fact_kind": "value_range", "summary": "Current source was read.",
                    "evidence_refs": [block["candidate"]["evidence_ref"]],
                    **({"condition_ids": ["returned_value"]} if not warm else {}),
                }],
            }
            return 200, {"choices": [{"finish_reason": "tool_calls", "message": {
                "role": "assistant", "content": "", "tool_calls": [{
                    "id": "terminal", "type": "function",
                    "function": {"name": "emit_validator_result_v3", "arguments": json.dumps(args)},
                }],
            }}]}

        sessions = []

        class TrackingAgent(ValidatorAgent):
            def _run_tool_conversation(self, *args, **kwargs):
                sessions.append(kwargs["tool_executor"])
                return super()._run_tool_conversation(*args, **kwargs)

        with loopback_gateway(submit) as client:
            agent = TrackingAgent(client, [reader, graph])
            response = agent.investigate(data)
        assert response.success, response.error
        ((messages, block),) = requests
        (wire,) = messages
        assert wire.count("return KEEP(value)") == 1
        wire_slice, _ = json.JSONDecoder().raw_decode(wire.split("\n\n", 1)[1])
        ref = block["candidate"]["evidence_ref"]
        assert ref.startswith("TOOLFACT_")
        for key in ("function_context", "function_code", "location_snippet"):
            assert wire_slice["code"][key]["evidence_ref"] == ref
        assert "int entry(" in wire_slice["code"]["location_snippet"]["surrounding_code"]
        assert evidence == original
        assert block["candidate"]["symbol_id"] == sid
        assert block["candidate"]["file"] == source.name
        assert {entry["name"] for entry in block["callers"]} == {"entry"}
        assert {entry["name"] for entry in block["callees"]} == {f"helper_{i}" for i in range(8)}
        for entry in [block["candidate"], *block["callers"], *block["callees"]]:
            assert valid_symbol_id(entry["symbol_id"]) and catalog.resolve(entry["symbol_id"])
            assert not graph.validate_arguments({"symbol_id": entry["symbol_id"], "relation": "call"})
            assert not reader.validate_arguments({"file_path": entry["file"], "start_line": entry["start_line"]})
        assert graph.execute({"symbol_id": sid, "relation": "call"})["success"]

        (session,) = sessions
        receipts = session.tool_fact_catalog
        assert receipts[ref]["read_receipt"] and receipts[ref]["dependency_code_hash"]
        assert session.evidence_facts_at_iteration_start == len(receipts)
        assert session.last_started_iteration == 1
        assert response.metadata["validator_query_reuse"]["replayed_queries"] == int(warm)
        (saved_query,) = response.metadata["validator_observed_queries"]
        if warm:
            assert saved_query["arguments"]["file_path"] == source.name
        else:
            assert saved_query["arguments"] == {"symbol_id": sid}
            assert response.metadata["validator_condition_plan"]["recipes"]
        assert response.metadata["tool_call_count"] == len(reader.requests)
        assert sum(args.get("symbol_id") == sid for args in reader.requests) == int(not warm)
        assert sum(args.get("file_path") == source.name for args in reader.requests) == int(warm)
        short = [row for row in block["reads"] if row["evidence_ref"] != ref]
        assert len(short) == (5 if warm else 6)
        assert sum(row["end_line"] - row["start_line"] + 1 for row in short) <= 120
        # Short callees fill all six slots. The longer ones leave room for KEEP.
        assert any("#define KEEP" in row["code"] for row in short) is warm
        assert all("#define ONLY_COMMENT" not in row["code"] for row in short)
        assert all("read_receipt" not in row for row in block["reads"])
        assert all(
            receipts[row["evidence_ref"]]["read_receipt"]
            and receipts[row["evidence_ref"]]["dependency_code_hash"]
            for row in short
        )
        (fact,) = response.metadata["validator_investigation_facts"]
        assert response.data["evidence_refs"] == [fact["fact_uid"]]
        assert fact["evidence_refs"] == [ref] and "recorded_facts" not in response.data
        extra = []
        session.prefetch_local_context(extra, read_tool=reader)
        assert not extra and len(reader.requests) == response.metadata["tool_call_count"]
        assert not any(session._zscope_start_iteration(i) for i in range(2, 5))
        assert session._zscope_start_iteration(5)

        fallback_input = deepcopy(data)
        fallback_input.pop("_investigation_query_plan", None)
        fallback_input["evidence_slice"]["obligation"]["function"] = "not_indexed"
        fallback_input["evidence_slice"]["code"]["callees"] = []
        fallback = InvestigationSession(
            fallback_input, execute_tool=agent._tool_executor,
            tools_schema=[reader.get_schema()], pass_kind="investigation_synthesis",
        )
        fallback_context = []
        assert fallback.prefetch_local_context(fallback_context, read_tool=reader) is None
        last_request = reader.requests[-1]
        assert last_request["file_path"] == source.name and "symbol_id" not in last_request
        assert fallback_context and next(iter(fallback.tool_fact_catalog.values()))["read_receipt"]
    finally:
        backend.close()


@pytest.mark.parametrize("use_build", [True, False])
def test_local_prefetch_resolves_header_declarations_and_limits_macros_to_scope(tmp_path, use_build):
    import json

    from cpp_memory_tools import compiler
    from test_single_slot_pool import native_index
    from zscope.tools.read_code import ReadCodeTool, current_read_line
    from zscope.tools.symbols import SymbolCatalog

    (tmp_path / "common.h").write_text(
        "int helper(int);\n#define static static\n#define ACTIVE(n) (n)\n"
        "#define BARE(n) (n)\n#define IN_TEXT(n) (n)\n#define VALUE 9\n"
    )
    (tmp_path / "orphan.h").write_text("#define SPARE_HEADER 1\n")
    cmake = tmp_path / "build" / "CMakeFiles"
    cmake.mkdir(parents=True)
    (cmake / "probe.h").write_text("#define GENERATED 1\n")
    unrelated = cmake / "CMakeCCompilerId.c"
    unrelated.write_text(
        '#include "../../orphan.h"\n#include "probe.h"\n'
        "# define const\n#define FOREIGN 1\nint unrelated(void) { return FOREIGN; }\n"
    )
    helper = tmp_path / "helper.c"
    helper.write_text(
        '#include "common.h"\nint helper(int n) { return n; }\n'
        "int outside_hint(int n) { return n; }\n"
    )
    source = tmp_path / "candidate.c"
    source.write_text(
        '#include "common.h"\n#define OWN 7\n'
        "static int candidate(const int value) {\n"
        '    const char *text = "IN_TEXT(";\n'
        "    int BARE = 0, FOREIGN = 0, SPARE_HEADER = 0, GENERATED = 0;\n"
        "    return helper(value) + ACTIVE   (value) + VALUE + OWN\n"
        "        + BARE + FOREIGN + SPARE_HEADER + GENERATED + (text == 0);\n"
        "}\nint entry(int value) { return candidate(value); }\n"
    )
    database = tmp_path / "compile_commands.json"
    database.write_text(json.dumps([
        {"file": str(tu), "directory": str(tmp_path), "arguments": [compiler(), "-c", str(tu)]}
        for tu in (source, helper, unrelated)
    ]))
    backend, index = native_index(tmp_path, source, database)
    try:
        catalog = SymbolCatalog(index)
        reader = ReadCodeTool(index, catalog)
        (definition,) = catalog.search("helper", ["function"], "exact", None)
        assert definition["file"] == "helper.c"
        assert catalog.search("outside_hint", ["function"], "exact", None)
        # Ensure excluded macros are present in the real index.
        for macro in ("const", "static", "BARE", "IN_TEXT", "FOREIGN", "SPARE_HEADER", "GENERATED"):
            assert catalog.search(macro, ["macro"], "exact", None), macro
        build = index.get_function_program_facts("candidate", str(source))["build_context_id"]
        dependencies = index.get_build_context(build)["dependencies"]
        assert str(tmp_path / "common.h") in dependencies and str(tmp_path / "orphan.h") not in dependencies

        def execute(name, args):
            assert name == "read_code" and not reader.validate_arguments(args)
            return reader.execute(args)

        evidence = {
            "obligation": {"function": "candidate", "location": f"{source}:6"},
            "code": {
                "callees": [
                    {"name": "helper", "filename": "common.h", "call_type": "direct"},
                    {"name": "outside_hint", "filename": "/usr/include/system.h", "call_type": "direct"},
                ],
            },
        }
        session = InvestigationSession(
            {
                "evidence_slice": evidence,
                "candidate_build_context_id": build if use_build else "",
            },
            execute_tool=execute,
            tools_schema=[reader.get_schema()],
            pass_kind="investigation_synthesis",
        )
        messages = []
        session.prefetch_local_context(messages, read_tool=reader)
        (message,) = messages
        block = json.loads(message["content"].split("\n", 1)[1])
        assert [row["symbol_id"] for row in block["callees"]] == [definition["symbol_id"]]
        reads = block["reads"]
        names = [catalog.resolve(row["symbol_id"])["name"] for row in reads]
        expected = ["candidate", "helper", "ACTIVE", "OWN", "VALUE"]
        assert names == expected + ([] if use_build else ["SPARE_HEADER"])
        assert all("read_receipt" not in row for row in reads)
        if use_build:
            for row in reads:
                record = session.tool_fact_catalog[row["evidence_ref"]]
                assert current_read_line(record["read_receipt"], build, record["source_revision"], "")
    finally:
        backend.close()


@pytest.mark.parametrize("link", ["observed", "missing", "ambiguous"])
def test_scoped_prefetch_uses_current_native_ranges_and_observed_links(tmp_path, link):
    import json
    from copy import deepcopy

    from test_link_targets import build_project
    from test_single_slot_pool import native_index
    from zscope.core.validation.investigation_reuse import PROTOCOL
    from zscope.retrieval.instance_index import InstanceScope, ScopedCodeIndex
    from zscope.retrieval.link_targets import record_link
    from zscope.tools.read_code import current_read_line
    from zscope.tools.registry import build_tool_registry

    (tmp_path / "common.h").write_text(
        "int helper(int);\n#define VALUE 7\n#define SAFE_FREE(p) \\\n    ((p) = 0)\n"
        "#define BARE(n) (n)\n#if 0\n#define VALUE 99\n#endif\n"
    )
    (tmp_path / "orphan.h").write_text("#define ORPHAN 12\n")
    cmake = tmp_path / "build" / "CMakeFiles"
    cmake.mkdir(parents=True)
    (cmake / "CMakeCCompilerId.c").write_text("# define const\n")
    body = (
        "int candidate(const int n) {\n    int p = n, BARE = 1, ORPHAN = 2;\n"
        + "    p += n;\n" * 26
        + "    SAFE_FREE\n        (p);\n    return helper(p) + VALUE + local(n) + ORPHAN + BARE;\n}\n"
    )
    source = tmp_path / "candidate.c"
    database, command, _ = build_project(tmp_path, {
        "candidate.c": '#include "common.h"\nstatic int local(int n) {return n;}\n'
                       + body + "int main(void) {return candidate(0);}\n",
        "helper.c": '#include "common.h"\nint helper(int v) {return v;}\n',
    })
    if link == "missing":
        (receipt,) = (tmp_path / ".zscope-link-targets").glob("*.json")
        receipt.unlink()
    else:
        # Same source and USR, two distinct native builds. Only actual object
        # membership distinguishes the first build until a second target links the other.
        rows = json.loads(database.read_text())
        variant = deepcopy(rows[1])
        variant["arguments"].insert(1, "-DALTERNATE=1")
        variant["arguments"][-1] = str(tmp_path / "alternate.o")
        database.write_text(json.dumps([*rows, variant]))
        if link == "ambiguous":
            record_link(tmp_path, database, [
                command[0], command[1], variant["arguments"][-1], "-o", str(tmp_path / "other-app"),
            ], directory=tmp_path)

    backend, index = native_index(tmp_path, source, database)
    try:
        facts = index.get_function_program_facts("candidate", str(source))
        build = facts["build_context_id"]
        usr = facts["function_identity"]["usr"]
        scoped = ScopedCodeIndex(index, InstanceScope(build, usr, f"{build}:{usr}", str(source), ("candidate",)))
        registry = build_tool_registry(scoped, None)
        reader = registry["read_code"]
        assert reader.catalog.snapshot().records == ()
        callees = scoped.get_callees("candidate")
        helper = next(r for r in callees if r["name"] == "helper")
        assert helper["filename"].endswith("common.h")
        resolved = index.linked_targets().resolve(build, helper["usr"])
        if link == "observed":
            assert resolved["complete"] and resolved["link_target"]["target_id"]
            assert len(index.get_build_contexts(str(tmp_path / "helper.c"))) == 2
        elif link == "missing":
            assert resolved["link_resolution"] == "unique_project_usr_fallback"
        else:
            assert not resolved["complete"]
        start, end = 3, 2 + len(body.splitlines())
        evidence = {
            "obligation": {"candidate_uid": "CAND_SITE", "function": "candidate", "location": f"{source}:{start + 2}"},
            "code": {
                "function_context": body, "function_code": body,
                "location_snippet": index.get_file_snippet(source.name, end - 1, end + 1),
                "callees": [*callees, {"name": "main", "usr": "c:@F@main", "filename": "/usr/include/common.h"}],
                "callers": scoped.get_callers("candidate"),
            },
        }
        data = {"candidate_build_context_id": build, "evidence_slice": evidence}
        if link == "missing":
            args = {"file_path": source.name, "start_line": start, "end_line": end}
            data["_investigation_query_plan"] = {"schema_version": PROTOCOL, "queries": [{
                "name": "read_code", "arguments": args,
                "observation": reader.execute({**args, "build_context_id": build}),
            }]}
        session = InvestigationSession(
            data,
            execute_tool=lambda name, args: registry[name].execute(args),
            tools_schema=[reader.get_schema()], pass_kind="investigation_synthesis",
        )
        messages = []
        replayed = session.replay_queries(messages, read_tool=reader)
        projected = session.prefetch_local_context(messages, read_tool=reader, replayed=replayed)
        assert all("read_receipt" not in msg["content"] for msg in messages)
        prompt, payload = messages[-1]["content"].split("\n", 1)
        assert 'scope="text"' in prompt and "project-relative file_path" in prompt
        assert "Do not guess" in prompt and "zs1:" not in prompt
        assert "read_receipt" not in payload and "symbol_id" not in payload
        block = json.loads(payload)
        ref = block["candidate"]["evidence_ref"]
        assert session.tool_fact_catalog[ref]["candidate_function_span"] == {
            "candidate_uid": "CAND_SITE", "file": source.name, "start_line": start, "end_line": end,
        }
        assert block["candidate"] == {
            "file": source.name, "name": "candidate", "kind": "function",
            "start_line": start, "end_line": end, "evidence_ref": ref,
        }
        assert [r["name"] for r in block["callers"]] == ["main"]
        assert {r["name"] for r in block["callees"]} == (
            {"local", "helper"} if link == "observed" else {"local"}
        )
        assert projected["code"]["function_context"] == projected["code"]["function_code"] == {"evidence_ref": ref}
        assert "int main" in projected["code"]["location_snippet"]["surrounding_code"]
        assert evidence["code"]["function_context"] == body
        expected = [(source.name, start, end), (source.name, 2, 2)]
        if link == "missing":
            expected.pop(0)
            assert replayed[0]["current_result"]["evidence_ref"] == ref
            assert session.tool_fact_catalog[ref]["read_receipt"]
        if link == "observed":
            expected.append(("helper.c", 2, 2))
        expected.extend([("common.h", 3, 4), ("common.h", 2, 2)])
        assert [(r["file_path"], r["start_line"], r["end_line"]) for r in block["reads"]] == expected
        for row in block["reads"]:
            assert row["evidence_ref"].startswith("TOOLFACT_") and not row["truncated"]
            record = session.tool_fact_catalog[row["evidence_ref"]]
            assert record.get("local_dependency_of") == (None if row["evidence_ref"] == ref else "CAND_SITE")
            assert row["dependency_code_hash"] == record["source_revision"]
            assert record["build_context_ids"] == [
                resolved["build_context_id"] if row["file_path"] == "helper.c" else build
            ]
            assert current_read_line(record["read_receipt"], build, row["dependency_code_hash"], "")
        if link == "observed":
            # The name is real, but line 2 belongs to local(), outside candidate().
            fallback = InvestigationSession(
                {"candidate_build_context_id": build, "evidence_slice": {
                    "obligation": {"function": "candidate", "location": f"{source}:2"},
                    "code": {"function_context": body},
                }},
                execute_tool=lambda name, args: registry[name].execute(args),
                tools_schema=[reader.get_schema()], pass_kind="investigation_synthesis",
            )
            messages = []
            assert fallback.prefetch_local_context(messages, read_tool=reader) is None
            window = json.loads(messages[0]["content"].split("\n", 1)[1])
            assert window["candidate"] == {
                "name": "candidate", "kind": "source_range", "file": source.name,
                "start_line": 1, "end_line": 14, "evidence_ref": window["reads"][0]["evidence_ref"],
            }
    finally:
        backend.close()


def test_local_prefetch_is_a_noop_without_a_catalog():
    session = _session()
    messages = [{"role": "user", "content": "original"}]
    assert session.prefetch_local_context(messages, read_tool=SimpleNamespace()) is None
    assert messages == [{"role": "user", "content": "original"}]
    assert not session.tool_fact_catalog and session.local_prefetch_queries == 0
