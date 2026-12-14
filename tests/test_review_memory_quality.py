import json
import threading
import time
from types import SimpleNamespace

import pytest

from zscope.config.user_config_store import UserConfigStore
from zscope.review_memory.quality import evaluate_rebuttal_quality, refine_rebuttal_with_llm
from zscope.review_memory.store import ReviewMemoryStore
from zscope.review_memory.worker import ReviewMemoryWorker
from zscope.web.services import ReportFeedbackService


def service_for(tmp_path):
    settings = SimpleNamespace(
        mode="active", extraction="auto_extract", state_dir=".zscope/review-memory"
    )
    project = SimpleNamespace(project_root=tmp_path, project_id="proj", review_memory=settings)
    return ReportFeedbackService(
        UserConfigStore(tmp_path / "user_config.xlsx"), project_config=project
    )


def feedback(rebuttal):
    return {
        "id": "issue-1",
        "build_context_id": "build-a",
        "dedup_key": "site",
        "function": "copy_checked",
        "category": "buffer_overflow",
        "defect_class": "bounds",
        "location": "copy.c:20",
        "validation_status": "rejected",
        "user_rebuttal": rebuttal,
        "evidence_refs": ["fact_1"],
        "code_snippet": "void copy_checked(int len) { if (len < 16) copy(); }",
    }


def test_updating_an_older_review_keeps_same_second_event_order(tmp_path):
    store = ReviewMemoryStore(tmp_path)
    first = store.save_record(
        {
            "schema_version": "zscope.review-record.v1",
            "review_id": "review_first",
            "project_id": "proj",
            "finding": {"id": "issue-1", "build_context_id": "build-a"},
            "user_rebuttal": "First review",
            "status": "pending_extraction",
            "created_at": "2026-12-01T00:00:00Z",
        }
    )
    second = store.save_record(
        dict(first, review_id="review_second", user_rebuttal="Second review")
    )
    updated = dict(first, status="superseded")
    store.update_record(updated)

    assert store.list_records() == [second, updated]
    assert store.list_records(status="superseded") == [updated]


def test_rejecting_again_after_validation_creates_one_fresh_event(tmp_path, monkeypatch):
    service = service_for(tmp_path)
    store = service.review_memory_store
    report = tmp_path / "report.json"
    service.report_filename = str(report)
    finding = feedback("copy_checked() 在拷贝前验证 len 小于缓冲区上限。")
    report.write_text(json.dumps({"issues": [dict(finding, validation_status="pending")]}))
    now = "2026-12-01T00:00:00Z"
    monkeypatch.setattr("zscope.web.services.utc_now", lambda: now)

    def reject():
        memory = service.save_validation_feedback([finding])["review_memory"]
        assert memory["recorded"] and memory["errors"] == []
        assert memory["extraction_status"] == "queued"
        return memory["review_id"], memory["job_id"]

    first = reject()
    now = "2026-12-01T00:00:01Z"
    assert reject() == first
    assert len(store.list_extraction_jobs()) == 1
    assert store.get_record(first[0])["created_at"] == "2026-12-01T00:00:00Z"
    service.save_validation_feedback([dict(finding, validation_status="validated")])
    second = reject()
    assert first[0] != second[0] and first[1] != second[1]
    assert reject() == second
    assert len(store.list_extraction_jobs()) == 2
    newer, older = store.list_records()
    assert older["review_id"] == first[0] and older["status"] == "superseded"
    assert newer["review_id"] == second[0] and newer["status"] == "pending_extraction"
    assert newer["review_subject_id"] == older["review_subject_id"]


@pytest.mark.parametrize("timeout", [True, False])
def test_late_extraction_cannot_restore_a_reversed_review(tmp_path, timeout):
    from zscope.cli.review_memory import _filter_extraction_records

    service = service_for(tmp_path)
    store = service.review_memory_store
    finding = feedback("copy_checked() 在拷贝前验证 len 小于缓冲区上限。")
    service.persist_validation_feedback([finding])
    started, release = threading.Event(), threading.Event()

    class DelayedModel(AuditModel):
        def chat_completion(self, *args, **kwargs):
            started.set()
            assert release.wait(10)
            if timeout:
                raise TimeoutError("late response")
            return super().chat_completion(*args, **kwargs)

    worker = ReviewMemoryWorker(
        ReviewMemoryStore(tmp_path), llm_client_factory=lambda: DelayedModel("actionable")
    )
    worker.start()
    try:
        assert started.wait(5)
        service.persist_validation_feedback([dict(finding, validation_status="validated")])
        revoked = store.list_records()[0]
        assert revoked["status"] == "superseded"
    finally:
        release.set()
        worker.stop(timeout=5)
    assert store.list_extraction_jobs()[0]["status"] == "completed"
    assert store.list_records() == [revoked]
    assert json.loads((store.records_dir / f"{revoked['review_id']}.json").read_text()) == revoked
    assert store.list_proposals() == []
    assert _filter_extraction_records(store.list_records(), retry_failed=True, retry_all=False) == []


@pytest.mark.parametrize("timeout", [True, False])
def test_cli_discards_extraction_after_reversal(tmp_path, timeout, monkeypatch):
    from click.testing import CliRunner
    from zscope.cli import review_memory as cli

    service = service_for(tmp_path)
    store = service.review_memory_store
    finding = feedback("copy_checked() 在拷贝前验证 len 小于缓冲区上限。")
    service.persist_validation_feedback([finding])

    class ReversingModel(AuditModel):
        def chat_completion(self, *args, **kwargs):
            service.persist_validation_feedback([dict(finding, validation_status="validated")])
            if timeout:
                raise TimeoutError("late response")
            return super().chat_completion(*args, **kwargs)

        def close(self):
            pass

    monkeypatch.setattr(cli, "_llm_client", lambda _config: ReversingModel("actionable"))
    context = {"store": store, "config": SimpleNamespace(project=service.project_config)}
    result = CliRunner().invoke(cli.extract, [], obj=context)
    assert result.exit_code == 0, result.output
    assert json.loads(result.output) == {"extracted": 0, "proposals": [], "errors": []}
    assert store.list_records()[0]["status"] == "superseded"
    assert store.list_proposals() == []


@pytest.mark.parametrize("rebuttal", ["", "误报", "safe", "111", "这些地方按我的理解都是正确的"])
def test_low_quality_feedback_saves_a_baseline_without_queueing(tmp_path, rebuttal):
    service = service_for(tmp_path)
    finding = feedback(rebuttal)
    quality = evaluate_rebuttal_quality(rebuttal, finding)
    assert quality["tier"] == "low_quality" and quality["allow_local_only"]
    assert len(quality["suggested_templates"]) == 2 and all(
        template["id"].startswith("bounds_") for template in quality["suggested_templates"]
    )
    result = service.persist_validation_feedback([finding])
    assert result["baseline_upserts"] == result["review_memory_records"] == 1
    stored = service.user_config_store.get_finding_baseline_for_issue(finding)
    assert json.loads(stored["issue_json"])["rebuttal_quality"] == "local_only"
    assert stored["status"] == "false_positive" and not stored["drift_detected"]
    record = service.review_memory_store.list_records()[0]
    assert record["status"] == record["rebuttal_quality"] == "local_only"
    assert record["quality_warnings"] == quality["reasons"]
    assert service.review_memory_store.list_extraction_jobs() == []


class AuditModel:
    models = ["fixture"]

    def __init__(self, quality, ref="fact_1"):
        self.quality = quality
        self.ref = ref

    def chat_completion(self, messages, **kwargs):
        data = {
            "false_positive_reason": "拷贝长度受入口检查约束",
            "required_checks": ["核对 len"],
            "counter_conditions": ["长度在检查后被改写"],
            "trigger_features": [],
            "rebuttal_quality": self.quality,
            "clarification_questions": (
                ["哪处检查覆盖所有入口？"] if self.quality == "needs_clarification" else []
            ),
            "code_contradiction": (
                {"summary": "另一路径绕过检查", "evidence_refs": [self.ref]}
                if self.quality == "contradicts_code"
                else None
            ),
            "promotion_suggestion": {"target": "none", "reason": "等待确认", "draft_payload": {}},
        }
        return {"choices": [{"message": {"content": json.dumps(data)}}]}


@pytest.mark.parametrize(
    "quality,record_status,proposal_status,ref",
    [
        ("actionable", "extracted", "advisory", "fact_1"),
        ("needs_clarification", "needs_clarification", "needs_clarification", "fact_1"),
        ("contradicts_code", "conflict_warning", "conflict_warning", "fact_1"),
        ("contradicts_code", "proposal_failed", None, "invented"),
    ],
)
def test_background_quality_audit_routes_records(
    tmp_path, quality, record_status, proposal_status, ref
):
    service = service_for(tmp_path)
    finding = feedback("copy_checked() 在拷贝前验证 len 小于缓冲区上限。")
    result = service.persist_validation_feedback([finding])
    assert result["review_memory_items"][0]["extraction_status"] == "queued"
    store = service.review_memory_store
    worker = ReviewMemoryWorker(store, llm_client_factory=lambda: AuditModel(quality, ref))
    worker.start()
    try:
        deadline = time.monotonic() + 5
        while (
            store.list_extraction_jobs()[0]["status"] in {"pending", "running"}
            and time.monotonic() < deadline
        ):
            time.sleep(0.02)
    finally:
        worker.stop()
    record = store.list_records()[0]
    assert record["status"] == record_status
    if proposal_status:
        proposal = store.list_proposals()[0]
        assert proposal["status"] == proposal_status
        assert record["rebuttal_quality"] == proposal["rebuttal_quality"] == quality
        for key in ("clarification_questions", "code_contradiction", "promotion_suggestion"):
            assert record[key] == proposal[key]
    else:
        assert store.list_proposals() == []


def test_refinement_only_uses_original_clauses_and_observed_symbol():
    finding = feedback("")
    response = {"order": [1, 0], "gaps": ["condition"], "invented_fact": "invented_guard() passes"}
    client = SimpleNamespace(
        chat_completion=lambda **kwargs: {
            "choices": [{"message": {"content": json.dumps(response)}}]
        }
    )
    result = refine_rebuttal_with_llm(finding, "这里先检查长度。拷贝在后面。", client)
    assert result["source_anchors"] == ["copy_checked"]
    assert "拷贝在后面。这里先检查长度" in result["draft"]
    assert "invented_guard" not in result["draft"] and result["placeholders"]


def test_disabled_pattern_stays_disabled_during_extraction_but_cli_can_enable(
    tmp_path, monkeypatch
):
    from click.testing import CliRunner
    from zscope.cli import review_memory as cli
    from zscope.review_memory.extractor import proposal_from_record

    service = service_for(tmp_path)
    service.persist_validation_feedback(
        [feedback("copy_checked() 在拷贝前验证 len 小于缓冲区上限。")]
    )
    store = service.review_memory_store
    record = store.list_records()[0]
    proposal = store.save_proposal(
        dict(
            proposal_from_record(record),
            status="disabled",
            overturn_count=2,
            required_checks=["核对 len"],
        )
    )
    pattern_id = proposal["pattern_id"]
    model = AuditModel("actionable")
    model.close = lambda: None
    worker = ReviewMemoryWorker(store, llm_client_factory=lambda: model)
    worker.start()
    try:
        deadline = time.monotonic() + 5
        while (
            store.list_extraction_jobs()[0]["status"] in {"pending", "running"}
            and time.monotonic() < deadline
        ):
            time.sleep(0.02)
    finally:
        worker.stop()
    assert store.list_extraction_jobs()[0]["status"] == "completed"
    assert store.get_proposal(pattern_id)["status"] == "disabled"

    monkeypatch.setattr(cli, "_llm_client", lambda _config: model)
    context = {"store": store, "config": SimpleNamespace(project=service.project_config)}
    extracted = CliRunner().invoke(cli.extract, ["--retry-all"], obj=context)
    assert extracted.exit_code == 0, extracted.output
    report = json.loads(extracted.output)
    assert report["errors"] == []
    assert report["proposals"][0]["status"] == "disabled"
    assert pattern_id not in store.active_pointer()["pattern_ids"]

    enabled = CliRunner().invoke(cli.enable, [pattern_id], obj=context)
    assert enabled.exit_code == 0, enabled.output
    assert store.get_proposal(pattern_id)["status"] == "advisory"
    assert store.get_proposal(pattern_id)["overturn_count"] == 2
    assert pattern_id in store.active_pointer()["pattern_ids"]
    events = (store.audit_dir / "events.jsonl").read_text(encoding="utf-8")
    assert "review_pattern_reenabled" in events


def test_refinement_reads_fenced_json():
    content = "```json\n" + json.dumps({"order": [1, 0], "gaps": ["coverage"]}) + "\n```"
    client = SimpleNamespace(
        chat_completion=lambda **kwargs: {"choices": [{"message": {"content": content}}]}
    )
    result = refine_rebuttal_with_llm(feedback(""), "先检查长度。再执行拷贝。", client)
    assert "再执行拷贝。先检查长度" in result["draft"]
    assert result["placeholders"] == ["【待补充：该条件覆盖的路径】"]
