from __future__ import annotations

import pytest

from zscope.core.validation.claims import _fact_kinds, replay_counter_claim, replay_positive_claim
from zscope.core.validation.pipeline import ValidationPipeline
from zscope.rules.validation_obligations import attach_obligation_binding


class _Config:
    @staticmethod
    def get_user_feedback(_issue):
        return None


def _issue() -> dict:
    issue = {
        "id": "CLAIM_1",
        "candidate_uid": "CAND_1",
        "validation_cluster_uid": "VAL_1",
        "rule": "clang_cfg_free_derived_pointer_alias",
        "category": "invalid_free",
        "defect_class": "invalid_free",
        "build_context_id": "build-current",
        "source": "base + 4",
        "sink": "free(base + 4)",
        "decision_context_version": "zscope.decision-context.v3.3",
        "decision_fact_coverage": "complete",
        "missing_fact_kinds": [],
        "decision_fact_slice": {
            "fact_uids": ["FACT_SOURCE", "FACT_SINK"],
            "edge_uids": [],
            "dependency_code_hashes": ["SNAP_CURRENT"],
            "coverage": "complete",
            "missing_fact_kinds": [],
            "facts": [
                {"fact_uid": "FACT_SOURCE", "fact_kind": "source"},
                {"fact_uid": "FACT_SINK", "fact_kind": "sink"},
            ],
        },
        "validator_evidence_ref_catalog": {
            "FACT_SOURCE": {"kind": "decision_fact", "summary": "base pointer"},
            "FACT_SINK": {"kind": "decision_fact", "summary": "derived free"},
            "SNAP_CURRENT": {"kind": "code_hash", "summary": ""},
        },
    }
    attach_obligation_binding(issue)
    return issue


def _verified() -> dict:
    return {
        "schema_version": "zscope.validator-result.v3",
        "candidate_uid": "CAND_1",
        "validation_cluster_uid": "VAL_1",
        "pass": "initial",
        "verdict": "verified",
        "reasoning": "派生指针被直接释放。",
        "positive_evidence": ["FACT_SOURCE 与 FACT_SINK 证明同一局部路径。"],
        "negative_evidence": [],
        "evidence_refs": ["FACT_SOURCE", "FACT_SINK", "SNAP_CURRENT"],
        "blocking_negative_evidence": False,
        "missing_fact_request": None,
        "stop_reason": "decision_complete",
    }


def _rejected() -> dict:
    return {
        **_verified(),
        "verdict": "rejected",
        "positive_evidence": [],
        "negative_evidence": ["The cited current facts prove a distinct object identity."],
    }


def test_positive_claim_replay_accepts_current_cited_fact_slice() -> None:
    replay = replay_positive_claim(_issue(), _verified())

    assert replay.accepted is True
    assert replay.failures == ()
    assert replay.replayed_roles == ("path", "sink", "source")


@pytest.mark.parametrize(
    ("outcome", "exhaustive", "engine", "expected"),
    [
        ("not_found", False, "local_deterministic_fact_provider", set()),
        ("proven_absent", False, "scoped_provider", set()),
        ("proven_absent", True, "local_deterministic_fact_provider", set()),
        ("proven_absent", True, "full_coverage_provider", {"absent:cleanup_coverage"}),
        ("resolved", False, "scoped_provider", {"cleanup_coverage"}),
    ],
)
def test_only_exhaustive_absence_can_supply_a_negative_role(outcome, exhaustive, engine, expected):
    fact = {
        "provider_outcome": outcome,
        "exhaustive": exhaustive,
        "producer_engine": engine,
        "requested_fact_kind": "cleanup_coverage",
        "fact_kind": "cleanup_coverage",
        "satisfies_fact_kinds": ["cleanup_coverage"],
    }
    assert _fact_kinds({"decision_fact_slice": {"facts": [fact]}}) == expected


@pytest.mark.parametrize(("kind", "condition", "roles"), [
    ("lockset", "same_lock_covers_all_accesses", {"synchronization", "lock"}),
    ("cleanup_coverage", "all_paths_release", {"release", "exit"}),
    ("guard_dominance", "dominating_guard", {"guard"}),
])
@pytest.mark.parametrize("mixed", [False, True])
def test_cited_refuted_condition_closes_only_a_safety_question(kind, condition, roles, mixed):
    from zscope.core.validation.claims import _role_presence
    from zscope.core.validation.runner import ValidationRunner

    issue = _issue()
    issue.update(missing_fact_kinds=[kind], obligation_counterfact_kinds=[condition],
                 obligation_positive_conditions=["feasible_path"])
    fact = {"fact_uid": "FACT_V3_BRANCH", "fact_kind": kind,
            "producer_engine": "validator_readonly_tool_session", "dependency_code_hash": "digest",
            "locations": [{"file": "unit.c", "line": 8}], "evidence_refs": ["TOOLFACT_SITE"],
            "condition_ids": [condition, "feasible_path"] if mixed else [condition],
            "condition_outcome": "refuted", "build_context_id": issue["build_context_id"]}
    result = {**_verified(), "pass": "investigation_synthesis", "evidence_refs": [fact["fact_uid"]]}
    ValidationRunner._apply_v3_investigation_facts(issue, result, {
        "validator_investigation_facts": [fact],
        "validator_tool_fact_catalog": {"TOOLFACT_SITE": {"tool_name": "read_code",
            "dependency_code_hash": "digest", "build_context_ids": [issue["build_context_id"]]}},
    })
    assert replay_positive_claim(issue, result).accepted is (not mixed)
    assert (kind in _fact_kinds(issue)) is (not mixed)
    if mixed:
        assert issue["v3_evidence_closure"]["reason"] == "required_condition_refuted"
    else:
        assert roles <= _role_presence(issue)


@pytest.mark.parametrize(("change", "expected"), [
    ("local", True), ("dependency", True), ("critical_omission", False),
    ("remote_read", False), ("lookup_only", False), ("wrong_object", False),
    ("wrong_build", False), ("uncited", False), ("all_paths", False), ("all_accessors", False),
    ("missing_admission", False), ("wrong_direction", False), ("scope_conflict", False),
    ("whole_file", False), ("object_scope", False), ("protocol_effect", False),
    ("assumed_protocol_contract", False), ("bound_endpoint", True), ("foreign_endpoint", False),
])
def test_partial_counterclaim_needs_a_current_site_local_contradiction(change, expected):
    from zscope.core.validation.runner import ValidationRunner

    issue = _issue()
    issue.update(validation_mode="balanced", file="unit.c", function="run", line=8,
                 evidence_pack={"ast_cfg": {"clang_tooling": {"function": "run",
                                "range": {"start_line": 5, "end_line": 10}}}},
                 security_obligation={"subject_uid": "pointer"},
                 obligation_positive_conditions=["feasible_path"], missing_fact_kinds=["caller_contract"])
    build = issue["build_context_id"]
    site = {"tool_name": "read_code", "dependency_code_hash": "source", "build_context_ids": [build],
            "location": {"file": "unit.c", "start_line": 6, "end_line": 9}}
    catalog = {"TOOLFACT_SITE": site}
    fact = {"fact_uid": "FACT_V3_COUNTER", "fact_kind": "counterexample", "subject_uid": "pointer",
            "claim_scope": "candidate_premise", "condition_ids": ["feasible_path"],
            "condition_outcome": "refuted", "producer_engine": "validator_readonly_tool_session",
            "dependency_code_hash": "digest", "locations": [site["location"]],
            "evidence_refs": ["TOOLFACT_SITE"], "build_context_id": build}
    result = {**_rejected(), "pass": "investigation_synthesis", "evidence_refs": [fact["fact_uid"]]}
    if change in {"remote_read", "dependency"}:
        catalog["TOOLFACT_OTHER"] = {**site, "location": {"file": "other.c", "start_line": 1, "end_line": 5}}
        fact["evidence_refs"].append("TOOLFACT_OTHER")
        if change == "dependency":
            catalog["TOOLFACT_OTHER"].update(local_dependency_of=issue["candidate_uid"], read_receipt="read")
    elif change == "critical_omission":
        issue["validator_decision_critical_omissions"] = ["code.function_context"]
    elif change == "scope_conflict":
        issue["evidence_conflict"] = True
    elif change == "lookup_only":
        site["tool_name"] = "search_code"
    elif change in {"bound_endpoint", "foreign_endpoint"}:
        issue["decision_fact_slice"]["facts"][0].update(
            subject_uid="pointer" if change == "bound_endpoint" else "another-pointer",
            build_context_id=build, code_hash="SNAP_CURRENT", function_uid="run",
        )
        fact["evidence_refs"].append("FACT_SOURCE")
    elif change == "whole_file":
        site["location"].update(start_line=1, end_line=1000)
    elif change in {"object_scope", "protocol_effect", "assumed_protocol_contract"}:
        rule, condition = {
            "object_scope": ("clang_cfg_registry_unlink_free_after_unlock", "conflicting_shared_accesses"),
            "protocol_effect": ("queued_local_event_without_scheduler_wakeup", "consumer_requires_wakeup"),
            "assumed_protocol_contract": ("partial_state_machine_publication", "invalid_transition_or_unit"),
        }[change]
        issue.update(rule_id=rule, rule=rule)
        attach_obligation_binding(issue)
        fact["condition_ids"] = [condition]
    elif change == "wrong_object":
        fact["subject_uid"] = "other"
    elif change == "wrong_build":
        site["build_context_ids"] = ["other"]
    elif change == "wrong_direction":
        fact["condition_outcome"] = "supported"
    elif change.startswith("all_"):
        fact["claim_scope"] = change
    elif change == "uncited":
        result["evidence_refs"] = ["TOOLFACT_SITE"]
    ValidationRunner._apply_v3_investigation_facts(issue, result, {
        "validator_investigation_facts": [fact], "validator_tool_fact_catalog": catalog,
    })
    if change == "missing_admission":
        issue["v3_evidence_closure"]["fact_uids"] = []
    assert issue["v3_evidence_closure"]["complete"] is False
    outcome = ValidationPipeline(_Config()).apply_validator_result(issue, result, verdict="rejected",
                                                                    score_data={"final_score": 0.8})
    assert (outcome.memory_status == "rejected") is expected
    assert issue["candidate_disposition"] == ("rejected_with_evidence" if expected else "needs_review")


@pytest.mark.parametrize(
    ("start", "end", "line", "expected"),
    [
        (1, 1, 1, True),
        (None, 1, 1, False),
        (1, None, 1, False),
        (True, 1, 1, False),
        (1, 1.0, 1, False),
        (1, 1, True, False),
        (0, 0, 0, False),
        (-1, -1, -1, False),
    ],
)
def test_site_line_numbers_require_positive_integers(start, end, line, expected):
    from zscope.core.validation.claims import _site_local_refutation

    location = {"file": "example.c", "start_line": start, "end_line": end}
    issue = {
        "file": location["file"],
        "line": line,
        "obligation_positive_conditions": ["example"],
        "v3_tool_fact_catalog": {
            "row": {
                "tool_name": "read_code",
                "dependency_code_hash": "digest",
                "location": location,
            }
        },
    }
    fact = {"condition_ids": ["example"], "condition_outcome": "refuted", "evidence_refs": ["row"]}
    assert _site_local_refutation(issue, fact) is expected


def test_legacy_local_absence_is_not_projected_or_citable() -> None:
    from zscope.core.validation.evidence import build_validator_evidence_slice_v3

    issue = _issue()
    old = {
        "fact_uid": "OLD_MISS",
        "fact_kind": "provider_absence",
        "provider_outcome": "proven_absent",
        "exhaustive": True,
        "producer_engine": "local_deterministic_fact_provider",
        "build_context_id": issue["build_context_id"],
        "requested_fact_kind": "guard_dominance",
    }
    issue["decision_fact_slice"]["facts"].append(old)
    issue["decision_fact_slice"]["fact_uids"].append(old["fact_uid"])
    evidence = build_validator_evidence_slice_v3(issue, {}, "", evidence_delta={"facts": [old]})
    assert "OLD_MISS" not in evidence["evidence_ref_catalog"]
    assert "FACT_SOURCE" in evidence["evidence_ref_catalog"]
    assert old not in evidence["decision_facts"]["facts"]
    assert not evidence["evidence_delta"]["facts"]


def test_verified_claim_promotes_even_when_ranking_score_is_low() -> None:
    issue = _issue()
    pipeline = ValidationPipeline(_Config())

    outcome = pipeline.apply_validator_result(
        issue,
        _verified(),
        verdict="verified",
        score_data={
            "final_score": 0.1,
            "path_completeness": 0.1,
            "contract_consistency": 0.1,
            "validation_confidence": 0.1,
        },
    )

    assert outcome.report_bucket == "issues"
    assert issue["candidate_disposition"] == "confirmed"
    assert issue["promotion_reason"] == "validator_positive_claim_replayed"
    assert issue["score_role"] == "ranking_only"


def test_unknown_citation_fails_closed_to_needs_review() -> None:
    issue = _issue()
    result = _verified()
    result["evidence_refs"] = ["FACT_NOT_IN_CURRENT_SLICE"]

    outcome = ValidationPipeline(_Config()).apply_validator_result(
        issue,
        result,
        verdict="verified",
        score_data={"final_score": 1.0},
    )

    assert outcome.report_bucket == "observations"
    assert issue["candidate_disposition"] == "needs_review"
    assert "unknown_evidence_ref" in ":".join(issue["validator_claim_replay"]["failures"])


def test_claim_replay_rejects_wrong_candidate_identity() -> None:
    issue = _issue()
    result = _verified()
    result["candidate_uid"] = "CAND_FROM_ANOTHER_BUILD"

    replay = replay_positive_claim(issue, result)

    assert replay.accepted is False
    assert "candidate_uid_mismatch" in replay.failures


def test_only_instance_scoped_claims_require_a_matching_build() -> None:
    issue = _issue()
    issue.pop("build_context_id")
    assert replay_positive_claim(issue, _verified()).accepted
    issue["scoped_build_context_id"] = "scoped"

    replay = replay_positive_claim(issue, _verified())

    assert replay.accepted is False
    assert "build_context_missing" in replay.failures


def test_local_detector_replays_its_advertised_profile() -> None:
    issue = _issue()
    issue["rule"] = "clang_cfg_pointer_may_be_uninitialized_before_use"
    issue["rule_id"] = "clang_cfg_pointer_may_be_uninitialized_before_use"
    issue["defect_class"] = "uninitialized_pointer"
    attach_obligation_binding(issue)

    assert replay_positive_claim(issue, _verified()).accepted
    replay = replay_positive_claim(issue, {**_verified(), "evidence_refs": ["absent"]})
    assert "unknown_evidence_ref:absent" in replay.failures


def test_counter_claim_without_deterministic_counterfact_fails_replay() -> None:
    replay = replay_counter_claim(_issue(), _rejected())

    assert replay.accepted is False
    assert "deterministic_counterfact_not_replayed" in replay.failures


def test_counter_claim_accepts_current_deterministic_counterfact() -> None:
    issue = _issue()
    issue["deterministic_proofs"] = [
        {
            "outcome": "reject",
            "proof_kind": "distinct_object_identity",
            "producer_engine": "decision_fact_graph_v1",
            "fact_ids": ["FACT_SOURCE", "FACT_SINK"],
            "code_hash": "SNAP_CURRENT",
            "facts": ["distinct_object_identity"],
            "completeness": "complete",
            "summary": "The released object is not the reported owner.",
        }
    ]

    replay = replay_counter_claim(issue, _rejected())

    assert replay.accepted is True
    assert replay.replayed_roles == ("distinct_object_identity",)


def test_native_detector_facts_reach_claim_replay(tmp_path):
    import json
    from cpp_memory_tools import compiler
    from test_single_slot_pool import native_index
    from zscope.core.candidates.clang_ast_cfg import ClangAstCfgCandidateGenerator
    from zscope.core.candidates.decision_facts import DecisionFactGraph, attach_decision_facts
    from zscope.core.validation.evidence import build_validator_evidence_slice_v3
    from zscope.core.validation.evidence_completion import EvidenceCompletionQueue

    path = tmp_path / "ownership.c"
    path.write_text(
        "#include <stdio.h>\n#include <stdlib.h>\n#include <unistd.h>\n"
        "static char *slot;\n"
        "void overwrite(void) { slot=malloc(8); slot=malloc(12); }\n"
        "char *resize(char *p, size_t n) { p=realloc(p,n); return p; }\n"
        "int read_slot(void) { return *slot; }\n"
        "int stale_slot(void) { free(slot); return read_slot(); }\n"
        "void once(char *p) { free(p); }\n"
        "void twice(char *p) { free(p); free(p); }\n"
        "void stream(void) { FILE *p = tmpfile(); }\n"
        "void mismatch(void) { FILE *p = tmpfile(); free(p); }\n"
        "int unchecked(int fd) { int x; read(fd, &x, sizeof(x)); return x; }\n"
    )
    db = tmp_path / "compile_commands.json"
    db.write_text(
        json.dumps(
            [
                {
                    "directory": str(tmp_path),
                    "file": str(path),
                    "arguments": [compiler(), "-c", str(path)],
                }
            ]
        )
    )
    backend, index = native_index(tmp_path, path, db)
    try:
        detector = ClangAstCfgCandidateGenerator(
            program_facts_provider=index.get_function_program_facts
        )
        for name, rule in (
            ("twice", "clang_cfg_same_object_released_twice"),
            ("stream", "zscope.c_cpp.cpp_clang_cfg.typed_resource_leak"),
            ("mismatch", "zscope.c_cpp.cpp_clang_cfg.resource_family_release_mismatch"),
            ("unchecked", "clang_cfg_out_param_used_before_success_check"),
            ("once", "clang_cfg_same_object_released_twice"),
            ("overwrite", "clang_cfg_slot_overwrite_without_existing_owner_cleanup"),
            ("resize", "clang_cfg_realloc_lost_original"),
            ("stale_slot", "clang_cfg_use_after_release"),
        ):
            code = index.get_function_impl(name, file_path=str(path), include_context=False)["code"]
            candidates = [
                item
                for item in detector.generate_issues(name, code, str(path))
                if item["rule_id"] == rule and (
                    name in {"overwrite", "resize", "stale_slot"}
                    or item["evidence_pack"].get("native_memory_witness")
                )
            ]
            if name == "once":
                assert not candidates
                continue
            assert candidates, name
            issue = candidates[0]
            issue["validation_cluster_uid"] = issue["id"]
            attach_decision_facts(issue, graph=DecisionFactGraph.from_issue(issue))
            queue = EvidenceCompletionQueue()
            batch = queue.resolve_required_facts(issue, validator_data={"verdict": "uncertain"})
            evidence = build_validator_evidence_slice_v3(
                issue, issue["evidence_pack"], code, evidence_delta=batch.evidence_delta
            )
            catalog = evidence["evidence_ref_catalog"]
            issue["validator_evidence_ref_catalog"] = catalog
            refs = [ref for ref in issue["decision_fact_slice"]["fact_uids"] if ref in catalog]
            decision = {
                **_verified(),
                "candidate_uid": issue["id"],
                "validation_cluster_uid": issue["id"],
                "evidence_refs": refs,
                "positive_evidence": [issue["description"]],
            }
            replay = replay_positive_claim(issue, decision)
            if name in {"overwrite", "resize", "stale_slot"}:
                # These records carry local events only. A provider miss used
                # to supply several synthetic absence records for them.
                assert not replay.accepted, name
                assert any(f.startswith("missing_required_facts:") for f in replay.failures)
                assert any(r.status == "not_found" for r in batch.resolutions)
            else:
                assert replay.accepted, (name, replay.failures, issue["missing_fact_kinds"])
            assert not replay_positive_claim(issue, {**decision, "evidence_refs": []}).accepted
    finally:
        backend.close()


def test_completed_investigation_can_replace_truncated_function_context():
    issue = _issue()
    issue["validator_decision_critical_omissions"] = ["code.function_context"]
    assert not replay_positive_claim(issue, _verified()).accepted
    issue["v3_evidence_closure"] = {"complete": True, "fact_uids": ["FACT_SOURCE"]}
    assert replay_positive_claim(issue, {**_verified(), "pass": "investigation_synthesis"}).accepted


def test_corrected_category_rechecks_new_obligation_and_cwe(tmp_path):
    import json

    from test_validation_runner import _runner, _validator_v3_result
    from zscope.agents.validator_agent.agent import ValidatorAgent
    from zscope.core.candidates.regex import RegexCandidateGenerator
    from zscope.core.validation.runner import _PreparedValidation
    from zscope.orchestration.candidate_envelope import annotate_issue_identity
    from zscope.tools.read_code import ReadCodeTool
    from zscope.tools.source_access import ProjectSourceAccess

    path = tmp_path / "unit.c"
    code = "void f(void) {\nchar *p = malloc(8);\nif (0) free(p + 1);\n}\n"
    path.write_text(code)
    issue = next(i for i in RegexCandidateGenerator().generate_issues("f", code, str(path))
                 if i["rule"] == "free_non_owner_pointer")
    issue.update(cwe="CWE-590", decision_fact_graph_v1=True, decision_context_v31=True, code_snippet=code)
    annotate_issue_identity(issue, project_id="unit", project_root=str(tmp_path), entry_function="f")
    original = issue["decision_fact_slice"]
    # The corrected profile also requires caller and ownership facts. Leave
    # cleanup open for the reviewer's cited read in the second pass.
    issue["fact_completion_by_kind"] = {
        "caller_contract": [{"value": "f has no parameters and no return value"}],
        "ownership_transfer": [{"value": "p stays local to f"}],
    }
    rejected = {**_rejected(), "corrected_category": "memory_leak"}

    class ReviewerModel:
        cite = False

        def run_conversation_with_tools(self, **kwargs):
            executor = kwargs["tool_executor"]
            assert "cleanup_coverage" in executor.allowed_fact_kinds
            catalog = executor.evidence_slice["evidence_ref_catalog"]
            assert {ref for ref, row in catalog.items() if row["kind"] == "decision_fact"} - set(original["fact_uids"])
            read = executor("read_code", {"file_path": path.name, "start_line": 1, "end_line": 4})
            assert "if (0) free" in str(read)
            recorded = executor(executor.fact_tool_name, {
                "fact_kind": "cleanup_coverage",
                "summary": "The only free is unreachable. A successful allocation is lost at exit.",
                "evidence_refs": [read["evidence_ref"]],
            })
            assert recorded["success"]
            payload = {
                **_validator_v3_result(verdict="verified", validation_pass="investigation_synthesis"),
                "candidate_uid": issue["candidate_uid"], "validation_cluster_uid": issue["validation_cluster_uid"],
                "evidence_refs": [recorded["fact"]["fact_uid"]] if self.cite else [],
                "positive_evidence": [code],
            }
            result = kwargs["terminal_tool_handler"](payload)
            return {"content": json.dumps(payload), "iterations": 1, "terminal_tool_valid": result["valid"]}

    model = ReviewerModel()
    tool = ReadCodeTool(None, None, source_access=ProjectSourceAccess(tmp_path))
    reviewer = ValidatorAgent(model, [tool])
    runner = _runner(reviewer)
    item = _PreparedValidation(0, issue, "f", code, issue["evidence_pack"], True)
    assert runner._recheck_corrected_category(item, reviewer, rejected, {}) == rejected
    assert issue["decision_fact_slice"] == original and issue["category"] == "invalid_free"
    model.cite = True
    assert runner._recheck_corrected_category(item, reviewer, rejected, {})["verdict"] == "verified"
    assert issue["cwe"] == "CWE-772" and issue["category"] == "memory_leak"
    assert issue["obligation_origin"] == "validator_category_recheck"
    assert issue["obligation_profile_id"] == "resource_lifecycle"
    assert not issue["missing_fact_kinds"]


def test_site_local_refutation_admits_authoritative_decision_slice_facts():
    from zscope.core.validation.claims import replay_semantic_counter_claim
    from zscope.core.validation.runner import ValidationRunner

    def _run(*, include_site: bool, layout_subject: str = "") -> bool:
        issue = _issue()
        build = issue["build_context_id"]
        issue.update(
            validation_mode="balanced",
            file="unit.c",
            function="run",
            line=8,
            evidence_pack={
                "ast_cfg": {
                    "clang_tooling": {
                        "function": "run",
                        "range": {"start_line": 5, "end_line": 10},
                    }
                }
            },
            security_obligation={"subject_uid": "pointer"},
            obligation_positive_conditions=["feasible_path"],
            missing_fact_kinds=["caller_contract"],
        )
        layout_fact = {
            "fact_uid": "FACT_LAYOUT",
            "fact_kind": "indexed_type_layout",
            "subject_uid": layout_subject,
            "build_context_id": build,
            "code_hash": "SNAP_CURRENT",
            "function_uid": "run",
            "location": {"file": "unit.c", "start_line": 2, "end_line": 2},
        }
        expr_fact = {
            "fact_uid": "FACT_EXPR",
            "fact_kind": "event:expression",
            "subject_uid": "",
            "build_context_id": build,
            "code_hash": "SNAP_CURRENT",
            "function_uid": "run",
            "location": {"file": "unit.c", "start_line": 8, "end_line": 8},
        }
        issue["decision_fact_slice"]["facts"].extend([layout_fact, expr_fact])
        issue["decision_fact_slice"]["fact_uids"].extend(["FACT_LAYOUT", "FACT_EXPR"])
        issue["validator_evidence_ref_catalog"]["FACT_LAYOUT"] = {"kind": "decision_fact"}
        issue["validator_evidence_ref_catalog"]["FACT_EXPR"] = {"kind": "decision_fact"}

        site = {
            "tool_name": "read_code",
            "dependency_code_hash": "source",
            "build_context_ids": [build],
            "location": {"file": "unit.c", "start_line": 6, "end_line": 9},
        }
        catalog = {"TOOLFACT_SITE": site} if include_site else {}
        refs = (["TOOLFACT_SITE"] if include_site else []) + ["FACT_LAYOUT", "FACT_EXPR"]
        fact = {
            "fact_uid": "FACT_V3_COUNTER",
            "fact_kind": "counterexample",
            "subject_uid": "pointer",
            "claim_scope": "candidate_premise",
            "condition_ids": ["feasible_path"],
            "condition_outcome": "refuted",
            "producer_engine": "validator_readonly_tool_session",
            "dependency_code_hash": "digest",
            "locations": [site["location"]],
            "evidence_refs": refs,
            "build_context_id": build,
        }
        result = {**_rejected(), "pass": "investigation_synthesis", "evidence_refs": [fact["fact_uid"]]}
        ValidationRunner._apply_v3_investigation_facts(
            issue,
            result,
            {"validator_investigation_facts": [fact], "validator_tool_fact_catalog": catalog},
        )
        return replay_semantic_counter_claim(issue, result).accepted

    assert _run(include_site=True, layout_subject="") is True
    assert _run(include_site=True, layout_subject="pointer") is True
    # Input facts alone cannot replace an actual at-site read_code observation.
    assert _run(include_site=False, layout_subject="") is False
    # A foreign subject_uid must still be rejected.
    assert _run(include_site=True, layout_subject="unrelated-object") is False


@pytest.mark.parametrize(
    ("mode", "expected"),
    [
        ("decl_and_verified_site", True),
        ("decl_only_no_site", False),
        ("wrong_candidate_uid", False),
        ("missing_receipt", False),
        ("foreign_tu", False),
    ],
)
def test_site_local_refutation_same_tu_decl_and_verified_site_read(mode: str, expected: bool):
    from zscope.core.validation.claims import _site_local_refutation

    cand_uid = "CAND-1"
    build = "build-1"
    site_obs = {
        "tool_name": "read_code",
        "dependency_code_hash": "h1",
        "build_context_ids": [build],
        "same_tu_dependency": mode != "foreign_tu",
        "read_receipt": "" if mode == "missing_receipt" else "rcpt-site",
        "site_local_read_of": "OTHER-CAND" if mode == "wrong_candidate_uid" else cand_uid,
        "location": {"file": "unit.c", "start_line": 3, "end_line": 10},
    }
    decl_obs = {
        "tool_name": "read_code",
        "dependency_code_hash": "h2",
        "build_context_ids": [build],
        "same_tu_dependency": mode != "foreign_tu",
        "read_receipt": "" if mode == "missing_receipt" else "rcpt-decl",
        "same_tu_non_callable_decl_of": "OTHER-CAND" if mode == "wrong_candidate_uid" else cand_uid,
        "location": {"file": "unit.c", "start_line": 1, "end_line": 2},
    }
    issue = {
        "candidate_uid": cand_uid,
        "build_context_id": build,
        "file": "unit.c",
        "function": "run",
        "line": 8,
        "evidence_pack": {
            "ast_cfg": {
                "clang_tooling": {
                    "function": "run",
                    "range": {"start_line": 5, "end_line": 10},
                }
            }
        },
        "obligation_positive_conditions": ["feasible_path"],
        "v3_tool_fact_catalog": {"SITE": site_obs, "DECL": decl_obs},
    }
    refs = ["DECL"] if mode == "decl_only_no_site" else ["SITE", "DECL"]
    fact = {
        "condition_ids": ["feasible_path"],
        "condition_outcome": "refuted",
        "evidence_refs": refs,
    }
    assert _site_local_refutation(issue, fact) is expected
