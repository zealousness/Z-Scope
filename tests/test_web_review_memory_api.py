"""Feedback and restore are resolved from the selected report and compilation variant."""

import json
import os
import sqlite3
import subprocess
import time
from types import SimpleNamespace

import pytest
import yaml

from test_review_memory_quality import AuditModel, feedback
from test_review_memory_suppression_levels import _pattern
from test_web_projects import create, http, library
from zscope.core.validation.pipeline import ValidationPipeline
from zscope.reporting.views import build_report_views


def test_sidebar_counts_do_not_open_project_report(http, library, tmp_path, monkeypatch):
    project = create(library, tmp_path / "badges")["project_id"]
    context = library.context(project)

    def unexpected_read():
        pytest.fail("sidebar badge loaded the report")

    monkeypatch.setattr(context._report_feedback_service, "load_report", unexpected_read)
    monkeypatch.setattr(context.review_memory.store, "list_records", unexpected_read)
    monkeypatch.setattr(context.review_memory.store, "list_proposals", unexpected_read)
    status, counts = http("/api/review_memory/badges", project=project)
    assert status == 200
    assert counts == {"pending_count": 0, "conflict_count": 0}
    assert http("/api/review_memory/summary", project=project)[1]["pending_count"] == 0
    assert http("/api/review_memory/dashboard/pending/0", project=project)[1] == {
        "rows": [],
        "more": False,
    }
    assert http("/api/review_memory/dashboard/patterns/0", project=project)[1] == {
        "rows": [],
        "more": False,
        "total": 0,
    }


def test_dashboard_paginates_suggestions_before_loading_receipts(http, library, tmp_path, monkeypatch):
    project = create(library, tmp_path / "pages")["project_id"]
    store = library.context(project).review_memory.store
    with sqlite3.connect(store.db_path) as conn:
        for index in range(64):
            key = f"pattern-{index:02}"
            pattern = dict(pattern_id=key, status="proposed", candidate_snapshot={"file": "file.c"})
            if index % 2:
                target = "project_semantics" if index % 4 == 1 else "wiki_constraint"
                pattern["promotion_suggestion"] = {"target": target}
            conn.execute(
                "INSERT INTO pattern_proposals VALUES (?, ?, ?, ?, ?)",
                (key, project, "proposed", json.dumps(pattern), "2026-01-01"),
            )
    store.record_promotion("pattern-61", "project_semantics", {"interface_id": "item"})
    monkeypatch.setattr(store, "list_proposals", lambda: pytest.fail("read every candidate"))
    overview = http("/api/review_memory/overview", project=project)[1]
    assert overview["pattern_count"] == 64 and overview["promotion_count"] == 32
    url = "/api/review_memory/dashboard/"
    patterns = http(url + "patterns/0", project=project)[1]
    assert patterns["total"] == 64 and patterns["more"] and len(patterns["rows"]) == 30
    assert "candidate_snapshot" not in patterns["rows"][0]
    first = http(url + "suggestions/0", project=project)[1]
    last = http(url + "suggestions/30", project=project)[1]
    assert first["total"] == 32 and first["more"] and not last["more"]
    assert [p["pattern_id"] for p in first["rows"] + last["rows"]] == [
        f"pattern-{index:02}" for index in range(1, 64, 2)
    ]
    row = last["rows"][0]
    assert row["suggestion_version"] and "candidate_snapshot" not in row
    assert row["promotions"] == {"project_semantics": {"interface_id": "item"}}
    assert http(url + "suggestions/-1", project=project)[0] == 400


def test_soft_save_clarification_worker_and_overturn(http, library, tmp_path, monkeypatch):
    a, b = [create(library, tmp_path / name)["project_id"] for name in ("alpha", "beta")]
    path = tmp_path / "alpha/zscope.yaml"
    doc = yaml.safe_load(path.read_text())
    del doc["project"]["review_memory"]
    path.write_text(yaml.safe_dump(doc))
    monkeypatch.setattr(
        "zscope.cli.review_memory._llm_client", lambda config: AuditModel("actionable")
    )
    assert http("/api/review_memory/overview", project=a)[1]["mode"] == "off"
    assert http("/api/review_memory/enable", method="POST", payload={})[0] == 409
    assert http("/api/review_memory/enable", method="POST", project=a, payload={})[1][
        "worker_running"
    ]
    ctx = library.context(a)
    finding = feedback("")
    report = {
        "issues": [finding],
        "report_views": build_report_views([finding], [], canonical_projection=True),
    }
    ctx._report_feedback_service.save_report(report)
    projection = http("/api/findings?view=default", project=a)[1]
    item = projection["findings"][0]
    bound = dict(report_id=item["report_id"], issue_id=item["issue_id"], build_context_id="build-a")
    quality = http(
        "/api/review_memory/evaluate_rebuttal",
        project=a,
        method="POST",
        payload=dict(bound, rebuttal="误报"),
    )[1]
    assert quality["tier"] == "low_quality" and quality["suggested_templates"]
    saved = http(
        "/api/save_findings",
        project=a,
        method="POST",
        payload={"issues": [dict(bound, validation_status="rejected", user_rebuttal="误报")]},
    )[1]
    assert saved["review_memory"]["extraction_status"] == "local_only"
    assert not ctx.review_memory.store.list_extraction_jobs()
    records = http("/api/review_memory/records", project=a)[1]["records"]
    rid = records[0]["review_id"]
    assert records[0]["status"] == "local_only"
    assert http("/api/review_memory/overview", project=a)[1]["pending_count"] == 1
    assert http("/api/review_memory/badges", project=a)[1]["pending_count"] == 1
    page = http("/api/review_memory/dashboard/pending/0", project=a)[1]
    assert not page["more"] and page["rows"][0]["review_id"] == rid
    assert "evidence_pack" not in page["rows"][0]["finding"]
    assert ctx.review_memory.store.rebuttals([rid, rid, "absent"]) == {rid: "误报"}
    assert http("/api/review_memory/records", project=b)[1]["records"] == []
    url = "/api/review_memory/records/" + rid + "/clarify"
    body = {"rebuttal": "copy_checked() 在拷贝前验证 len 小于缓冲区上限。"}
    assert http(url, project=b, method="POST", payload=body)[0] == 404
    assert not http(url, project=a, method="POST", payload={"rebuttal": "安全"})[1]["saved"]
    code, receipt = http(url, project=a, method="POST", payload=body)
    assert code == 200 and receipt["saved"], receipt
    deadline = time.monotonic() + 8
    while (
        ctx.review_memory.store.get_record(receipt["review_id"])["status"] == "pending_extraction"
        and time.monotonic() < deadline
    ):
        time.sleep(0.05)
    pattern = http("/api/review_memory/patterns", project=a)[1]["patterns"][0]
    assert pattern["status"] == "advisory"
    pattern_url = "/api/review_memory/patterns/" + pattern["pattern_id"] + "/state"
    for state, expect in [
        ("disable", "disabled"),
        ("enable", "advisory"),
        ("stale", "stale"),
        ("enable", "advisory"),
    ]:
        code, result = http(pattern_url, project=a, method="POST", payload={"state": state})
        assert code == 200, result
        assert result["status"] == expect
    assert ctx.review_memory.store.get_proposal(pattern["pattern_id"])["status"] == "advisory"
    assert http(pattern_url, project=b, method="POST", payload={"state": "disable"})[0] == 404
    baseline = http("/api/review_memory/baselines", project=a)[1]["baselines"][0]
    assert http("/api/review_memory/dashboard/baselines/0", project=a)[1]["rows"] == [baseline]
    assert baseline["user_rebuttal"] == body["rebuttal"]
    assert http("/api/findings", project=a)[1]["findings"][0]["user_rebuttal"] == body["rebuttal"]
    assert http("/api/review_memory/baselines", project=b)[1]["baselines"] == []
    base = ctx._report_feedback_service.user_config_store
    folded = dict(finding)
    assert (
        ValidationPipeline(base).apply_pre_validation_feedback(folded, folded["function"]).action
        == "suppress"
    )
    ctx._report_feedback_service.save_report(
        {"issues": [], "report_views": build_report_views([], [], suppressed=[folded])}
    )
    url = "/api/review_memory/overturn"
    assert http(url, project=b, method="POST", payload=bound)[0] >= 400
    assert (
        http(url, project=a, method="POST", payload=dict(bound, build_context_id="build-b"))[0]
        == 404
    )
    code, result = http(url, project=a, method="POST", payload=bound)
    assert code == 200 and result["baseline_cleared"] and result["overturned"], result
    assert http(url, project=a, method="POST", payload=bound)[0] == 404
    assert http("/api/review_memory/baselines", project=a)[1]["baselines"] == []
    assert http("/api/findings?view=suppressed", project=a)[1]["findings"] == []
    restored = http("/api/findings?view=with_needs_review", project=a)[1]
    assert restored["views"]["default"]["issue_count"] == 0
    assert restored["findings"][0]["validation_status"] == "needs_review"
    assert http("/api/review_memory/overview", project=a)[1]["overturn_count"] == 1
    library.close()


def test_baseline_delete_and_refinement_validate_binding(http, library, tmp_path, monkeypatch):
    a = create(library, tmp_path / "demo")["project_id"]
    ctx = library.context(a)
    item = feedback("误报")
    item["dedup_key"] = "io/path#1"
    ctx._report_feedback_service.persist_validation_feedback([item])
    ctx._report_feedback_service.save_report({"issues": [item]})
    bound = http("/api/findings", project=a)[1]["findings"][0]
    client = SimpleNamespace(
        chat_completion=lambda **kwargs: {
            "choices": [{"message": {"content": '{"order":[1,0],"gaps":[]}'}}]
        },
        close=lambda: None,
    )
    monkeypatch.setattr(
        "zscope.web.review_memory_service.LLMClient.from_profile", lambda *args: client
    )
    payload = {k: bound[k] for k in ("report_id", "issue_id", "build_context_id")}
    url = "/api/review_memory/refine_rebuttal"
    assert (
        http(url, project=a, method="POST", payload=dict(payload, report_id="other", draft="前提"))[
            0
        ]
        == 400
    )
    assert (
        "先检查。再拷贝"
        in http(url, project=a, method="POST", payload=dict(payload, draft="再拷贝。先检查"))[1][
            "draft"
        ]
    )
    url = "/api/review_memory/baselines/io%2Fpath%231"
    assert http(url, project=a, method="DELETE", payload={"build_context_id": "other"})[0] == 400
    assert http(url, project=a, method="DELETE", payload={"build_context_id": "build-a"})[1][
        "baseline_cleared"
    ]
    library.close()


@pytest.mark.parametrize("quality,refs", [("needs_clarification", ["fact_1"]), ("actionable", [])])
def test_stale_pattern_must_still_qualify(http, library, tmp_path, quality, refs):
    project = create(library, tmp_path / "stale")["project_id"]
    store = library.context(project).review_memory.store
    pattern = store.save_proposal(
        dict(_pattern(), status="stale", evidence_refs=refs, rebuttal_quality=quality)
    )
    endpoint = "/api/review_memory/patterns/" + pattern["pattern_id"] + "/state"
    code, _ = http(endpoint, project=project, method="POST", payload={"state": "enable"})
    assert code == 400
    assert store.get_proposal(pattern["pattern_id"])["status"] == "stale"
    library.close()


@pytest.mark.skipif(
    not os.environ.get("ZSCOPE_UI_PLAYWRIGHT_MODULE"), reason="Requires local Playwright"
)
def test_knowledge_and_suppressed_workbench_browser(http, library, tmp_path):
    a = create(library, tmp_path / "browser")["project_id"]
    path = tmp_path / "browser/zscope.yaml"
    document = yaml.safe_load(path.read_text())
    document["project"]["wiki"]["compiler_enabled"] = False
    path.write_text(yaml.safe_dump(document))
    ctx = library.context(a)
    ctx.review_memory.store.save_proposal(dict(_pattern(), status="stale", evidence_refs=["fact_1"],
        rebuttal_quality="actionable", promotion_suggestion={"target":"wiki_constraint","reason":"Use a bounded queue.",
                                                           "draft_payload":{"subject_id":"topic:queue"}}))
    ctx.review_memory.store.save_proposal(dict(_pattern(function="f"), false_positive_reason="Inspect the queue helper.", rebuttal_quality="actionable",
        promotion_suggestion={"target":"project_semantics","reason":"Review the queue helper.",
                              "draft_payload":{"function":"f"}}))
    item = dict(
        feedback("人工检查了调用条件"),
        candidate_disposition="suppressed_by_human_baseline",
        finding_kind="suppressed_baseline",
        suppression_metadata={"level": "same_site_baseline"},
    )
    from zscope.reporting.report import Issue

    item.update(
        wiki_excerpts=[
            {
                "source_name": "clock.pdf",
                "page_range": [3, 3],
                "heading_path": ["Timing"],
                "text": "Scheduling interval.",
            }
        ],
        reopened_after_code_drift=True,
        prior_human_rejection_summary="原检查条件",
    )
    published = Issue.from_dict(item)
    assert published.wiki_excerpts == item["wiki_excerpts"] and published.reopened_after_code_drift
    ctx._report_feedback_service.save_report(
        {"issues": [], "report_views": build_report_views([], [], suppressed=[item])}
    )
    try:
        result = subprocess.run(
            [
                "node",
                "tests/fixtures/dashboard_knowledge.cjs",
                f"http://127.0.0.1:{http.port}/?project={a}",
            ],
            text=True,
            capture_output=True,
            timeout=120,
        )
        assert result.returncode == 0, result.stderr
    finally:
        library.close()


def test_verified_pattern_restore_uses_report_pattern_and_exact_build(http, library, tmp_path):
    a = create(library, tmp_path / "pattern")["project_id"]
    ctx = library.context(a)
    store = ctx.review_memory.store
    p = store.save_proposal(_pattern())
    rows = []
    for build in ("linux-a", "linux-b"):
        item = dict(
            feedback("误报"),
            build_context_id=build,
            candidate_disposition="suppressed_by_review_memory",
            suppression_metadata={
                "level": "verified_pattern",
                "pattern_id": p["pattern_id"],
                "scan_id": "scan_1",
            },
        )
        rows.append(item)
        store.save_match(
            {
                "schema_version": "zscope.review-pattern-match.v1",
                "pattern_id": p["pattern_id"],
                "scan_id": "scan_1",
                "injected": True,
                "overturned": False,
                "issue_identity": {"dedup_key": item["dedup_key"], "build_context_id": build},
            }
        )
    ctx._report_feedback_service.save_report(
        {"issues": [], "report_views": build_report_views([], [], suppressed=rows)}
    )
    visible = http("/api/findings?view=suppressed", project=a)[1]["findings"]
    assert len(visible) == 2
    for item in visible:
        bound = {k: item[k] for k in ("issue_id", "report_id", "build_context_id")}
        code, result = http("/api/review_memory/overturn", method="POST", project=a, payload=bound)
        assert code == 200 and result["matches_overturned"] == 1
        if item == visible[0]:
            remaining = http("/api/findings?view=suppressed", project=a)[1]["findings"]
            assert [r["build_context_id"] for r in remaining] == [visible[1]["build_context_id"]]
    assert store.get_proposal(p["pattern_id"])["status"] == "disabled"
    assert http("/api/review_memory/overview", project=a)[1]["overturn_count"] == 2
    assert store.verify_audit_integrity()["valid"]
    library.close()


def test_retargeted_memory_database_is_not_read_across_projects(http, library, tmp_path):
    a, b = [create(library, tmp_path / name)["project_id"] for name in ("alpha", "beta")]
    first, second = library.context(a), library.context(b)
    first._report_feedback_service.persist_validation_feedback([feedback("甲工程专有理由")])
    # Stop the fixture workers before replacing this temporary project's empty database.
    second._worker.stop()
    db = second.review_memory.store.db_path
    db.unlink()
    db.symlink_to(first.review_memory.store.db_path)
    code, result = http("/api/review_memory/records", project=b)
    assert code >= 400 and "甲工程专有理由" not in json.dumps(result, ensure_ascii=False)
    baseline = second._report_feedback_service.user_config_store.db_path
    baseline.unlink()
    baseline.symlink_to(first._report_feedback_service.user_config_store.db_path)
    code, result = http("/api/review_memory/baselines", project=b)
    assert code >= 400 and "甲工程专有理由" not in json.dumps(result, ensure_ascii=False)
    library.close()
