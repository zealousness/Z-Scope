import pytest

from zscope.core.validation.claims import (
    replay_counter_claim,
    replay_positive_claim,
    replay_semantic_counter_claim,
)
from zscope.core.validation.pipeline import ValidationPipeline
from zscope.rules.validation_obligations import (
    PROTOCOL_EFFECT_CONDITIONS,
    attach_obligation_binding,
    binding_for_rule,
)
from test_validation_claims import _Config, _issue, _rejected, _verified


@pytest.mark.parametrize(
    "rule,profile,family,old_revision",
    [
        ("queued_local_event_without_scheduler_wakeup", "state_transition", "concurrency", 7),
        (
            "clang_cfg_path_state_key_generation_before_locked_registration",
            "protocol",
            "concurrency",
            8,
        ),
        ("path_state_checked_separately_from_key_generation", "protocol", "concurrency", 7),
        ("callee_path_state_checked_separately_from_key_generation", "protocol", "concurrency", 7),
        ("signal_path_uses_locking_and_formatting", "protocol", "lock_path", 8),
    ],
)
def test_rule_profile_replaces_the_previous_binding(rule, profile, family, old_revision):
    from zscope.rules.validation_obligations import (
        _make_binding,
        PROFILES,
        builtin_obligation_coverage,
    )

    binding = binding_for_rule(rule)
    assert binding and binding.rule_revision == old_revision + 1
    assert (binding.profile.profile_id, binding.profile.mechanism_family) == (profile, family)
    assert (
        binding.binding_uid
        != _make_binding(rule, old_revision, PROFILES[family], "deterministic_rule").binding_uid
    )
    assert builtin_obligation_coverage()["complete"]


def issue_for(rule):
    issue = _issue()
    issue.update(
        rule=rule,
        rule_id=rule,
        validation_mode="balanced",
        resource_identity="subject",
        defect_class={
            "queued_local_event_without_scheduler_wakeup": "lost_wakeup",
            "signal_path_uses_locking_and_formatting": "signal_deadlock",
        }.get(rule, "key_generation_race"),
    )
    attach_obligation_binding(issue)
    return issue


@pytest.mark.parametrize(
    "rule,proof,facts",
    [
        (
            "signal_path_uses_locking_and_formatting",
            "balanced_lock_return_paths",
            ["all_return_paths_unlocked"],
        ),
        (
            "queued_local_event_without_scheduler_wakeup",
            "source_lockset_dominates_access",
            ["lock_dominates_access", "all_writes_guarded"],
        ),
        (
            "clang_cfg_path_state_key_generation_before_locked_registration",
            "single_shared_access_not_race",
            ["single_shared_access_event"],
        ),
        (
            "clang_cfg_path_state_key_generation_before_locked_registration",
            "distinct_object_identity",
            ["distinct_object_identity"],
        ),
    ],
)
def test_shared_lock_fact_leaves_protocol_premises_open(rule, proof, facts):
    issue = issue_for(rule)
    issue["deterministic_proofs"] = [
        {
            "outcome": "reject",
            "proof_kind": proof,
            "producer_engine": "decision_fact_graph_v1",
            "facts": facts,
            "fact_ids": ["FACT_SOURCE", "FACT_SINK"],
            "code_hash": "SNAP_CURRENT",
            "completeness": "complete",
        }
    ]
    verdict = {**_rejected(), "blocking_negative_evidence": True}
    assert not replay_counter_claim(issue, verdict).accepted
    positive = replay_positive_claim(issue, _verified())
    for condition in PROTOCOL_EFFECT_CONDITIONS[rule]:
        assert "rule_condition_not_replayed:" + condition in positive.failures
    # The same shared-lock explanation is insufficient even after an investigation.
    observed = "FACT_V3_observed"
    issue["v3_evidence_closure"] = {"complete": True, "fact_uids": [observed]}
    issue["v3_investigation_facts"] = [
        {
            "fact_kind": "counterexample",
            "producer_engine": "validator_readonly_tool_session",
            "fact_uid": observed,
            "claim_scope": "candidate_premise",
            "subject_uid": "subject",
            "build_context_id": "build-current",
            "condition_ids": [
                (
                    "object_not_shared"
                    if proof == "distinct_object_identity"
                    else "same_lock_covers_all_accesses"
                )
            ],
        }
    ]
    issue["validator_evidence_ref_catalog"][observed] = {
        "kind": "investigation_fact",
        "summary": "shared lock",
    }
    investigation = {
        **verdict,
        "pass": "investigation_synthesis",
        "evidence_refs": [*verdict["evidence_refs"], observed],
    }
    assert (
        "protocol_premise_not_refuted"
        in replay_semantic_counter_claim(issue, investigation).failures
    )
    result = ValidationPipeline(_Config()).apply_validator_result(
        issue, verdict, verdict="rejected", score_data={"final_score": 0}
    )
    assert (
        result.report_bucket == "observations" and issue["candidate_disposition"] == "needs_review"
    )


def test_path_key_confirmation_and_refutation_require_current_source_lines(tmp_path):
    from test_fast_precision_optimization import _status_database, _status_index
    from zscope.tools.read_code import ReadCodeTool
    from zscope.tools.source_access import ProjectSourceAccess
    from zscope.tools.symbols import SymbolCatalog
    from zscope.agents.validator_agent.investigation import InvestigationSession
    from zscope.core.validation.runner import ValidationRunner

    source = tmp_path / "a.c"
    dependent = "int key = path_state();"
    registration = "return register_key(key);"
    independent = "return register_key(7);"
    db = _status_database(
        tmp_path,
        caller=f"""int path_state(void);
int register_key(int);
int derive(void) {{
    {dependent}
    {registration}
}}
int fixed(void) {{
    {independent}
}}
""",
    )
    rule = "clang_cfg_path_state_key_generation_before_locked_registration"
    first, second = PROTOCOL_EFFECT_CONDITIONS[rule]
    with _status_index(db) as index:
        build = index.get_function_program_facts("derive", str(source))["build_context_id"]
        issue = issue_for(rule)
        issue.update(
            build_context_id=build,
            security_obligation={"subject_uid": "subject"},
            function="derive",
            file_path=str(source),
            code_snippet=dependent + "\n" + registration,
        )
        tool = ReadCodeTool(index, SymbolCatalog(index), ProjectSourceAccess(tmp_path))
        session = InvestigationSession(
            {
                "scan_depth": "balanced",
                "candidate_build_context_id": build,
                "autonomous_validation": True,
                "evidence_slice": {
                    "obligation": {
                        "candidate_uid": "CAND_1",
                        "validation_cluster_uid": "VAL_1",
                        "subject_uid": "subject",
                        "rule_id": rule,
                        "positive_conditions": list(PROTOCOL_EFFECT_CONDITIONS[rule]),
                    }
                },
            },
            execute_tool=lambda name, args: tool.execute(args),
            tools_schema=[],
            pass_kind="investigation_synthesis",
        )
        read = session("read_code", {"file_path": "a.c", "start_line": 1, "end_line": 10})

        def register(condition, line, refuted=False):
            result = session.record_fact(
                {
                    "fact_kind": "counterexample" if refuted else "caller_contract",
                    "summary": line,
                    "rule_condition": condition,
                    "condition_ids": [condition],
                    "condition_outcome": "refuted" if refuted else "supported",
                    **(
                        {"subject_uid": "subject", "claim_scope": "candidate_premise"}
                        if refuted
                        else {}
                    ),
                    "source_line": line,
                    "evidence_refs": [read["evidence_ref"]],
                }
            )
            assert result["success"], result
            return result["fact"]

        def replay(facts, reject=False):
            from copy import deepcopy

            row = deepcopy(issue)
            verdict = {
                **(_rejected() if reject else _verified()),
                "pass": "investigation_synthesis",
                "blocking_negative_evidence": reject,
                "evidence_refs": ["FACT_SOURCE", "FACT_SINK", *(f["fact_uid"] for f in facts)],
            }
            ValidationRunner._apply_v3_investigation_facts(
                row,
                verdict,
                {
                    "validator_investigation_facts": facts,
                    "validator_tool_fact_catalog": session.tool_fact_catalog,
                },
            )
            return (replay_semantic_counter_claim if reject else replay_positive_claim)(
                row, verdict
            )

        state = register(first, dependent)
        assert not replay([state]).accepted
        consequence = register(second, registration)
        assert replay([state, consequence]).accepted
        contradiction = register(first, independent, True)
        assert not replay([contradiction], True).accepted
        issue.update(function="fixed", code_snippet=independent)
        counter = replay([contradiction], True)
        assert counter.accepted, counter.failures
        source.write_text(
            source.read_text().replace(independent, "return register_key(path_state());")
        )
        assert not replay([contradiction], True).accepted
