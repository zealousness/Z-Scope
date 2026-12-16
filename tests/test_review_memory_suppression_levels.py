import json
from types import SimpleNamespace

import pytest

from test_validation_runner import FakeValidatorAgent, _issue, _runner, _state, _validator_v3_result
from test_validator_v3_protocol import _DirectLLM, _validator
from zscope.common.validator_protocol import parse_validator_result_v3, validator_decision_schema_v3
from zscope.config.user_config_store import UserConfigStore
from zscope.core.validation.pipeline import ValidationPipeline
from zscope.core.validation.runner import _ValidationWorkerResult
from zscope.review_memory.extractor import proposal_from_record
from zscope.review_memory.matcher import match_patterns
from zscope.review_memory.store import ReviewMemoryStore


def _site(**changes):
    return _issue(
        **{
            "dedup_key": "same-site",
            "build_context_id": "build-a",
            "source_context_fingerprint": "before",
            "dependency_code_hash": "code-before",
            "user_rebuttal": "入口先验证长度上限，检查通过后才拷贝。",
            **changes,
        }
    )


def test_level_one_stops_before_validator_and_is_build_bound(tmp_path):
    baseline = UserConfigStore(tmp_path / "user_config.xlsx")
    baseline.upsert_finding_baseline("same-site", "false_positive", _site())
    agent = FakeValidatorAgent([])
    runner = _runner(agent)
    runner.validation_pipeline = ValidationPipeline(baseline)
    current = _site()
    state = _state(current)
    assert runner._prepare_issue_for_validation(state, current, 0) is None
    assert state["suppressed"] == [current] and not state["issues"] and not state["observations"]
    assert current["candidate_disposition"] == "suppressed_by_human_baseline"
    assert current["suppression_metadata"]["build_context_id"] == "build-a"
    assert agent.inputs == []
    for other in ("build-b", ""):
        assert (
            runner.validation_pipeline.apply_pre_validation_feedback(
                _site(build_context_id=other), "sink_func"
            )
            is None
        )


def _active_runner(tmp_path, baseline=None, *, auto=True):
    runner = _runner(None)
    if baseline:
        runner.validation_pipeline = ValidationPipeline(baseline)
    runner.config.project.project_root = tmp_path
    runner.config.project.project_id = "phase2"
    runner.config.project.review_memory = SimpleNamespace(
        mode="active",
        state_dir=".zscope/review-memory",
        auto_fold_verified_matches=auto,
    )
    return runner


def _request(runner, current, *, fact_build="build-a"):
    current["validator_pre_llm_fact_resolution_done"] = True
    current["decision_fact_slice"] = {
        "fact_uids": ["fact_length"],
        "dependency_code_hashes": ["code-hash"],
        "facts": [
            {
                "fact_uid": "fact_length",
                "fact_kind": "value_range",
                "dependency_code_hash": "code-hash",
                "build_context_id": fact_build,
                "location": {"file": "src/demo.c", "line": 9},
                "value": {"maximum": 7},
            }
        ],
    }
    return runner._validator_input(current, "if (len > 7) return;", current["evidence_pack"])


def _answer(pattern_id, *, ref="fact_length", counter=False, checked=True):
    data = _validator_v3_result(verdict="rejected")
    data["review_memory_check"] = {
        "matched_pattern_id": pattern_id,
        "checks_verified": checked,
        "counter_conditions_triggered": counter,
        "verification_summary": "检查到边界保护",
        "supporting_refs": [ref],
    }
    return data


def test_validator_agent_advertises_and_round_trips_injected_review_check(tmp_path):
    pattern = _pattern()
    ReviewMemoryStore(tmp_path).save_proposal(pattern)
    runner = _active_runner(tmp_path)
    issue = _site(function="new_reader", source_identity="shared_buffer", rule_id="rule-a")
    request = _request(runner, issue)
    answer = _answer(pattern["pattern_id"])
    for field in (
        "schema_version",
        "candidate_uid",
        "validation_cluster_uid",
        "pass",
        "stop_reason",
    ):
        answer.pop(field)
    llm = _DirectLLM([{"content": json.dumps(answer)}])
    response = _validator(llm, []).run(request)
    assert response.success
    assert response.data["review_memory_check"] == answer["review_memory_check"]
    schema = llm.calls[0][1]["response_format"]["json_schema"]["schema"]
    prop = schema["properties"]["review_memory_check"]
    assert prop["properties"]["matched_pattern_id"]["enum"] == [pattern["pattern_id"]]


@pytest.mark.parametrize(
    "change", [{"source_context_fingerprint": "after"}, {"dependency_code_hash": "code-after"}]
)
def test_level_two_drift_is_sent_to_validator_and_reopened(tmp_path, change):
    baseline = UserConfigStore(tmp_path / "user_config.xlsx")
    baseline.upsert_finding_baseline("same-site", "false_positive", _site())
    current = _site(**change)
    assert baseline.get_finding_baseline_for_issue(current)["drift_detected"] is True
    runner = _active_runner(tmp_path, baseline)
    pipeline = runner.validation_pipeline
    assert pipeline.apply_pre_validation_feedback(current, "sink_func") is None
    request = _request(runner, current)
    prior = request["evidence_slice"]["review_memory"]["prior_human_rejection"]
    assert prior["code_drifted"] and prior["user_rebuttal"] == current["user_rebuttal"]
    result = pipeline.apply_validator_result(
        current, {"reasoning": "保护条件不再成立"}, verdict="uncertain", score_data={}
    )
    assert result.report_bucket == "observations"
    assert current["reopened_after_code_drift"] is True
    assert current["prior_human_rejection_summary"] == prior["user_rebuttal"]


def test_level_two_current_code_can_revalidate_old_premise(tmp_path):
    baseline = UserConfigStore(tmp_path / "user_config.xlsx")
    baseline.upsert_finding_baseline("same-site", "false_positive", _site())
    current = _site(source_context_fingerprint="after")
    runner = _active_runner(tmp_path, baseline)
    assert not runner.validation_pipeline.apply_pre_validation_feedback(current, "sink_func")
    prior = _request(runner, current)["evidence_slice"]["review_memory"]["prior_human_rejection"]
    state = _state(current)
    runner._apply_validation_worker_result(
        state,
        _ValidationWorkerResult(
            index=0,
            raw_issue=current,
            issue_func="sink_func",
            success=True,
            val_data=_answer(prior["match_id"]),
            evidence_pack=current["evidence_pack"],
        ),
    )
    assert state["suppressed"] == [current]
    assert current["baseline_refresh_suggested"] is True
    assert current["suppression_metadata"]["level"] == "same_site_code_drift"
    store = ReviewMemoryStore(tmp_path, baseline_store=baseline)
    assert store.list_matches()[0]["pattern_id"] == prior["match_id"]
    assert (
        store.record_overturn(
            current, pattern_id=None, new_status="needs_review", reason="复核前提"
        )["matches_overturned"]
        == 1
    )
    assert store.list_matches()[0]["overturned"]


def _pattern(*, function="old_reader", source="shared_buffer"):
    finding = _site(
        function=function,
        source_identity=source,
        rule_id="rule-a",
        rule_revision="1",
        rule_catalog_sha256="old-catalog",
        candidate_schema_version="old-schema",
    )
    pattern = proposal_from_record(
        {"finding": finding, "project_id": "phase2", "review_id": "review_1"}
    )
    return dict(
        pattern,
        status="advisory",
        false_positive_reason="shared_buffer is limited by the caller",
        required_checks=["Inspect the bound"],
        counter_conditions=["The caller bypasses the guard"],
    )


def test_contract_and_semantic_recall_with_and_without_fts(tmp_path, monkeypatch):
    pattern = _pattern()
    recall = _pattern(function="unrelated_function", source="other_buffer")
    store = ReviewMemoryStore(tmp_path)
    store.save_proposal(pattern)
    store.save_proposal(recall)
    current = _site(
        function="new_reader",
        source_identity="shared_buffer",
        rule_id="rule-a",
        rule_revision="2",
        rule_catalog_sha256="new",
        candidate_schema_version="new",
    )
    monkeypatch.setattr(store, "fts_available", False)
    fallback = store.recall_scores(current, "phase2")
    assert fallback == {}
    fts = ReviewMemoryStore(tmp_path)
    ranked = fts.recall_scores(current, "phase2")
    if fts.fts_available:
        assert pattern["pattern_id"] in ranked and recall["pattern_id"] in ranked
    for scores in (fallback, ranked):
        matches = match_patterns(
            current, store.list_proposals(), project_id="phase2", recall_scores=scores
        )
        assert [m["match_tier"] for m in matches] == ["contract", "semantic_recall"]
        assert matches[0]["pattern_id"] == pattern["pattern_id"]
    assert not match_patterns(
        dict(current, build_context_id="build-b"), [pattern], project_id="phase2"
    )
    assert "rule_catalog_sha256" not in pattern["scope"]
    assert (
        pattern["candidate_projection"]["audit_provenance"]["rule_catalog_sha256"] == "old-catalog"
    )


@pytest.mark.parametrize(
    "case",
    [
        "valid",
        "no_injected_match",
        "unresolved",
        "document",
        "wrong_build",
        "no_build",
        "counter_condition",
        "checks_unverified",
        "auto_disabled",
    ],
)
def test_level_three_folds_only_verified_current_code_references(tmp_path, case):
    pattern = _pattern()
    store = ReviewMemoryStore(tmp_path)
    store.save_proposal(pattern)
    runner = _active_runner(tmp_path, auto=case != "auto_disabled")
    current = _site(
        function="new_reader",
        source_identity="shared_buffer",
        rule_id="rule-a",
        rule_catalog_sha256="different-catalog",
        build_context_id="" if case == "no_build" else "build-a",
    )
    request = _request(
        runner, current, fact_build="build-b" if case == "wrong_build" else "build-a"
    )
    slice_ = request["evidence_slice"]
    hints = slice_.get("review_memory", {}).get("hints", [])
    if case == "no_build":
        assert not hints
    else:
        assert hints[0]["pattern_id"] == pattern["pattern_id"]
        assert hints[0]["match_tier"] == "contract"
    pattern_id = "not_injected" if case == "no_injected_match" else pattern["pattern_id"]
    ref = (
        "unknown"
        if case == "unresolved"
        else "docref_fake" if case == "document" else "fact_length"
    )
    if case == "document":
        current["validator_evidence_ref_catalog"][ref] = {
            "kind": "project_document_ref",
            "build_context_id": "build-a",
            "summary": "wiki note",
        }
    data = _answer(
        pattern_id,
        ref=ref,
        counter=case == "counter_condition",
        checked=case != "checks_unverified",
    )
    assert parse_validator_result_v3(data).to_dict() == data
    if case != "no_build":
        schema = validator_decision_schema_v3(review_memory_pattern_ids={pattern["pattern_id"]})
        assert "review_memory_check" in schema["properties"]
    state = _state(current)
    runner._apply_validation_worker_result(
        state,
        _ValidationWorkerResult(
            index=0,
            raw_issue=current,
            issue_func="new_reader",
            success=True,
            val_data=data,
            evidence_pack=current["evidence_pack"],
        ),
    )
    if case == "valid":
        assert state["suppressed"] == [current]
        assert current["suppression_metadata"]["supporting_refs"] == ["fact_length"]
        assert not current["deterministic_rejection"]
        assert store.list_matches()[0]["injected"]
    else:
        assert state.get("suppressed", []) == [] and state["observations"] == [current]
        assert current["candidate_disposition"] == "needs_review"


def test_overturn_clears_local_baseline_and_disables_pattern_at_threshold(tmp_path):
    baseline = UserConfigStore(tmp_path / "user_config.xlsx")
    current = _site()
    baseline.upsert_finding_baseline("same-site", "false_positive", current)
    baseline.upsert_finding_baseline("old-line-key", "false_positive", current)
    other_build = _site(build_context_id="build-b", dedup_key="other-build-site")
    baseline.upsert_finding_baseline("other-build-site", "false_positive", other_build)
    store = ReviewMemoryStore(tmp_path, baseline_store=baseline)
    proposal = store.save_proposal(_pattern())
    for scan in ("scan_1", "scan_2"):
        store.save_match(
            {
                "schema_version": "zscope.review-pattern-match.v1",
                "pattern_id": proposal["pattern_id"],
                "scan_id": scan,
                "injected": True,
                "overturned": False,
                "issue_identity": {"dedup_key": "same-site", "build_context_id": "build-a"},
            }
        )
        result = store.record_overturn(
            current,
            pattern_id=proposal["pattern_id"],
            new_status="validated",
            reason="重新核对源码",
        )
        assert result["matches_overturned"] == 1
        if scan == "scan_1":
            assert result["baseline_cleared"]
            assert store.get_proposal(proposal["pattern_id"])["status"] == "advisory"
    assert baseline.get_finding_baseline_for_issue(current) is None
    assert baseline.get_finding_baseline_for_issue(other_build)["status"] == "false_positive"
    assert all(match["overturned"] for match in store.list_matches())
    assert store.get_proposal(proposal["pattern_id"])["status"] == "disabled"
    assert store.verify_audit_integrity()["valid"]


def test_report_feedback_resolves_suppressed_row_by_authoritative_identity(tmp_path):
    from zscope.reporting.views import build_report_views
    from zscope.web.review_memory_service import ReviewMemoryService
    from zscope.web.review_reports import report_identity
    from zscope.web.services import ReportFeedbackService, issue_identity

    baseline = UserConfigStore(tmp_path / "user_config.xlsx")
    project = SimpleNamespace(
        project_root=tmp_path,
        project_id="phase2",
        review_memory=SimpleNamespace(
            mode="active",
            state_dir=".zscope/review-memory",
        ),
    )
    issue = _site(
        validation_status="rejected",
        candidate_disposition="suppressed_by_human_baseline",
        suppression_metadata={"level": "same_site_baseline"},
    )
    baseline.upsert_finding_baseline("same-site", "false_positive", issue)
    path = tmp_path / "report.json"
    path.write_text(
        json.dumps({"issues": [], "report_views": build_report_views([], [], suppressed=[issue])})
    )
    service = ReportFeedbackService(baseline, project_config=project, report_filename=str(path))
    # Folded rows cannot be edited as regular findings. Restore the bound
    # occurrence first, then submit feedback against the refreshed report.
    with pytest.raises(ValueError, match="issue 不存在或构建不匹配"):
        service.save_validation_feedback(
            [{"issue_id": issue_identity(issue), "validation_status": "validated"}],
            persist_snapshots=False,
        )
    restored = ReviewMemoryService(service, None, None, None).overturn(
        {
            "report_id": report_identity(service.load_report(), str(path)),
            "issue_id": issue_identity(issue),
            "build_context_id": issue["build_context_id"],
            "reason": "复核发现边界漏检",
        }
    )
    assert restored["baseline_cleared"]
    result = service.save_validation_feedback(
        [
            {
                "report_id": report_identity(service.load_report(), str(path)),
                "issue_id": restored["issue_id"],
                "build_context_id": issue["build_context_id"],
                "validation_status": "validated",
                "user_rebuttal": "复核发现边界漏检",
            }
        ],
        persist_snapshots=False,
    )
    assert result["success"] and not result["review_memory"]["errors"]
    assert baseline.get_finding_baseline_for_issue(issue)["status"] == "true_positive"
    audit = service.review_memory_store.audit_dir / "events.jsonl"
    assert "review_memory_overturned" in audit.read_text()


def test_pattern_overturn_threshold_accumulates_across_distinct_sites(tmp_path):
    store = ReviewMemoryStore(tmp_path)
    pattern_id = store.save_proposal(_pattern())["pattern_id"]
    for index, site in enumerate(("site_A", "site_B"), 1):
        issue = _site(id=site, dedup_key=site, location=f"sample.c:{index}")
        store.save_match(
            {
                "schema_version": "zscope.review-pattern-match.v1",
                "pattern_id": pattern_id,
                "scan_id": f"scan_{index}",
                "injected": True,
                "overturned": False,
                "issue_identity": {"dedup_key": site, "build_context_id": "build-a"},
            }
        )
        for expected_changes in (1, 0):
            result = store.record_overturn(
                issue, pattern_id=pattern_id, new_status="validated", reason=site
            )
            assert result["matches_overturned"] == expected_changes
        pattern = store.get_proposal(pattern_id)
        assert pattern["overturn_count"] == index
        assert pattern["status"] == ("advisory" if index == 1 else "disabled")
    assert pattern_id not in store.active_pointer()["pattern_ids"]
    events = (store.audit_dir / "events.jsonl").read_text(encoding="utf-8").splitlines()
    assert (
        sum(json.loads(line)["event"] == "review_pattern_disabled_by_overturn" for line in events)
        == 1
    )


def test_unclaimed_advisory_hint_preserves_independent_code_rejection():
    from test_validation_claims import _issue as claim_issue, _rejected
    from zscope.core.validation.claims import replay_local_semantic_counter_claim

    for folding_enabled, has_claim, has_drift, expected in (
        (True, False, False, "rejected_with_evidence"),
        (False, False, False, "rejected_with_evidence"),
        (False, True, False, "needs_review"),
        (True, False, True, "needs_review"),
    ):
        issue = claim_issue()
        issue.update(
            validation_mode="fast",
            _auto_fold_review_memory=folding_enabled,
            _review_memory_injected={
                "hints": [{"pattern_id": "fp_related", "match_tier": "semantic_recall"}]
            },
        )
        if has_drift:
            issue["prior_human_rejection"] = {"baseline_id": "baseline_1", "code_drifted": True}
        decision = {
            **_rejected(),
            "evidence_refs": ["FACT_SOURCE", "FACT_SINK"],
            "blocking_negative_evidence": True,
            "review_memory_check": (
                _answer("fp_related")["review_memory_check"] if has_claim else None
            ),
        }
        replay = replay_local_semantic_counter_claim(issue, decision)
        assert replay.accepted, replay.failures
        outcome = _runner(None).validation_pipeline.apply_validator_result(
            issue, decision, verdict="rejected", score_data={}
        )
        assert outcome.report_bucket == (
            None if expected == "rejected_with_evidence" else "observations"
        )
        assert issue["candidate_disposition"] == expected
