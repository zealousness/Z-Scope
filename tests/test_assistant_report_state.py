from pathlib import Path

import pytest

from test_scan_schedules import real_service
from zscope.mcp.assistant import AssistantProvider
from zscope.reporting import job_result_projection
from zscope.web.projects import ProjectLibrary


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    root = tmp_path / "project"
    root.mkdir()
    schedules, _, _ = real_service(root)
    library = ProjectLibrary(tmp_path / "registry.json")
    provider = AssistantProvider(library)
    pid = library.open(str(schedules.config_path))["project"]["project_id"]

    def call(name="findings.list", **kwargs):
        return provider.call_tool(name, {"project_id": pid, **kwargs})

    try:
        yield call, library.context(pid)
    finally:
        provider.close()


def test_current_report_distinguishes_absent_invalid_and_empty_through_cache(project):
    call, ctx = project
    feedback = ctx._report_feedback_service
    path = Path(feedback.report_filename)
    for content, state in (
        (None, "missing"),
        (b"{", "invalid"),
        (b"[]", "invalid"),
        (b"{}", "invalid"),
        (b'{"issues":42}', "invalid"),
        (b"\xff", "invalid"),
        (b'{"issues":[]}', "available"),
        (None, "missing"),
    ):
        if content is None:
            path.unlink(missing_ok=True)
        else:
            path.write_bytes(content)
        if content is None:
            assert feedback.load_report()["issues"] == []
        elif state == "invalid":
            with pytest.raises(ValueError):
                feedback.load_report()
        page = call()
        assert page["report_status"] == state
        assert page["report_available"] is (state == "available")
        assert bool(page["report_id"]) is page["report_available"]
        assert page["partial"] is False
        assert page["coverage_status"] == "unknown"
        assert page["coverage"]["completeness"] is None
        assert page["findings"] == [] and page["total"] == page["filtered_total"] == 0
    path.mkdir()
    assert call()["report_status"] == "unreadable"


def test_invalid_streaming_report(project):
    pytest.importorskip("ijson")
    call, ctx = project
    with Path(ctx._report_feedback_service.report_filename).open("wb") as stream:
        stream.truncate(16 * 1024 * 1024)
    page = call()
    assert not page["report_available"] and page["report_status"] == "invalid"


def test_feedback_snapshot_conflict_is_pending_and_retryable(project, tmp_path, monkeypatch):
    from test_snapshot_store import _snapshot
    from zscope.snapshots.store import SnapshotStore

    call, ctx = project
    feedback = ctx._report_feedback_service
    writer = SnapshotStore(tmp_path / "feedback-snapshots")
    feedback.snapshot_store = writer
    other = SnapshotStore(writer.snapshot_dir)
    snapshot = _snapshot()
    entry = snapshot["index_name"]
    generation = writer.save_snapshot(entry, snapshot, "int handle_request(void) { return 0; }")
    issue = {"id": "i", "dedup_key": "d", "validation_status": "needs_review"}
    feedback.save_report({"issues": [issue]})
    assert writer.save_final_report(entry, {"issues": [issue]}, expected_generation=generation)
    save = writer.save_final_report

    def concurrent_write(*args, **kwargs):
        assert other.save_final_report(
            entry, {"issues": [dict(issue, user_rebuttal="other")]}, expected_generation=generation
        )
        return save(*args, **kwargs)

    monkeypatch.setattr(writer, "save_final_report", concurrent_write)
    broken = writer.snapshot_dir / "broken_final.json"
    broken.write_bytes(b"{")
    page = call(view="default")
    update = {
        "issue_id": page["findings"][0]["issue_id"],
        "report_id": page["report_id"],
        "validation_status": "rejected",
        "user_rebuttal": "manual review",
    }
    result = call("findings.feedback", items=[update])
    assert result["saved_to_report"] and result["snapshot_sync_pending"]
    stats = result["snapshot_persistence"]
    assert stats["final_reports_updated"] == 0
    assert stats["final_reports_conflicted"] == stats["final_reports_failed"] == 1
    assert {row["status"] for row in stats["unsynced"]} == {"conflicted", "failed"}
    assert feedback.load_report()["issues"][0]["validation_status"] == "rejected"
    assert writer.load_final_report(entry)["issues"][0]["user_rebuttal"] == "other"
    monkeypatch.setattr(writer, "save_final_report", save)
    broken.write_text('{"issues":[]}', encoding="utf-8")
    retried = call("findings.feedback", items=[update])
    assert not retried["snapshot_sync_pending"]
    assert retried["snapshot_persistence"]["final_reports_updated"] == 1
    assert writer.load_final_report(entry)["issues"][0]["user_rebuttal"] == "manual review"


def test_issue_detail_and_feedback_resolve_exact_build_and_view(project):
    from zscope.reporting.issue_markdown import issue_identity

    call, ctx = project
    feedback = ctx._report_feedback_service
    base = {"id": "same", "location": "a.c:42", "function": "f"}
    regular = dict(base, build_context_id="a", description="primary", validation_status="validated")
    folded = dict(base, evidence_pack={"build_context_id": "b"}, description="folded", validation_status="rejected")
    views = {
        "default": {"issues": [regular]},
        "with_needs_review": {"issues": [regular]},
        "suppressed": {"issues": [folded]},
    }
    feedback.save_report({"issues": [regular], "report_views": views})
    legacy = issue_identity(base)
    a = call()["findings"][0]["issue_id"]
    b = call(view="suppressed")["findings"][0]["issue_id"]
    assert len({a, b, legacy}) == 3
    for key, build, view, text in (
        (a, "a", "default", "primary"), (b, "b", "suppressed", "folded")
    ):
        assert text in call("findings.detail", issue_id=key)["markdown"]
        detail = call("findings.detail", issue_id=legacy, build_context_id=build, view=view)
        assert detail["issue_id"] == key and detail["build_context_id"] == build
    with pytest.raises(KeyError):
        call("findings.detail", issue_id=legacy, build_context_id="b", view="default")
    update = {"issue_id": legacy, "validation_status": "needs_review", "user_rebuttal": "only A"}
    with pytest.raises(ValueError):
        call("findings.feedback", items=[update])
    result = call("findings.feedback", items=[dict(update, build_context_id="a")])
    assert result["items"][0]["issue_id"] == a
    assert call("findings.detail", issue_id=a)["review"]["user_rebuttal"] == "only A"
    assert call("findings.detail", issue_id=b)["review"]["user_rebuttal"] == ""
    with pytest.raises(ValueError):
        call("findings.feedback", items=[dict(update, issue_id=b)])
    views["suppressed"]["issues"].append(dict(regular, description="folded collision"))
    feedback.save_report({"issues": [regular], "report_views": views})
    with pytest.raises(ValueError, match="歧义"):
        call("findings.feedback", items=[dict(update, issue_id=a)])
    views["suppressed"]["issues"].pop()
    views["default"]["issues"].append(dict(regular, description="ambiguous"))
    feedback.save_report({"issues": [regular], "report_views": views})
    with pytest.raises(ValueError, match="歧义"):
        call("findings.feedback", items=[dict(update, issue_id=a)])


def test_legacy_findings_without_issues_and_nested_precedence(project):
    call, ctx = project
    feedback = ctx._report_feedback_service
    report = {"findings": [{"id": "one", "title": "Legacy example"}]}
    feedback.save_report(report)
    for view in ("default", "with_needs_review"):
        page = call(view=view)
        assert page["report_available"] and page["total"] == 1
        assert page["findings"][0]["title"] == "Legacy example"
        detail = call("findings.detail", issue_id=page["findings"][0]["issue_id"])
        assert detail["report_id"] == page["report_id"]
    assert not call(view="suppressed")["findings"]
    feedback.save_report({**report, "results": {"top": {"issues": [{"title": "Nested"}]}}})
    assert [item["title"] for item in call()["findings"]] == ["Nested"]


def test_report_coverage_and_live_partial_are_independent(project):
    call, ctx = project
    feedback = ctx._report_feedback_service
    feedback.save_report({"issues": [], "completeness": "partial"})
    page = call()
    assert page["report_available"] and not page["partial"]
    assert page["coverage_status"] == "reported"
    assert page["coverage"]["completeness"] == "partial"
    feedback.save_report({"issues": [], "completeness": "unknown"})
    assert call()["coverage_status"] == "unknown"
    feedback.save_report({"issues": [], "metadata": {"build_coverage": {"scan_complete": False}}})
    page = call()
    assert page["coverage_status"] == "reported"
    assert page["coverage"]["build_coverage"]["scan_complete"] is False
    feedback.save_report({"issues": [], "report_status": "partial"})
    page = call()
    assert page["report_status"] == "partial" and page["partial"]
    assert not page["report_available"] and page["coverage_status"] == "unknown"


def test_job_listing_does_not_borrow_current_report(project, monkeypatch):
    call, ctx = project
    feedback = ctx._report_feedback_service
    feedback.save_report({"issues": [], "completeness": "complete"})
    envelope = {"report_available": False, "reason": "job_status:running"}
    monkeypatch.setattr(
        job_result_projection, "project_job_result", lambda *a, **kw: (200, envelope)
    )
    page = call(job_id="example")
    assert not page["report_available"] and not page["partial"]
    assert page["report_status"] == "unavailable" and page["coverage_status"] == "unknown"
    assert page["reason"] == "job_status:running" and not page["success"]
    envelope.update(
        partial=True,
        report_status="partial",
        validation_progress={"completed": 1},
        findings=feedback.project_report({"report_status": "partial", "issues": []}, "live"),
    )
    page = call(job_id="example")
    assert not page["report_available"] and page["partial"]
    assert page["report_status"] == "partial" and page["coverage_status"] == "unknown"
    assert page["validation_progress"] == {"completed": 1}
    envelope.clear()
    envelope.update(
        partial=False,
        report_available=True,
        findings=feedback.project_report({"issues": []}, "snapshot"),
    )
    page = call(job_id="example")
    assert page["report_available"] and not page["partial"]
    assert page["report_status"] == "available" and page["coverage_status"] == "unknown"
    assert page["report_id"] != call()["report_id"]


def test_absolute_source_location_in_detail_and_resolved_root_boundary(project, tmp_path):
    call, ctx = project
    source = ctx.config_path.parent / "Main.java"
    ctx._report_feedback_service.save_report(
        {"issues": [{"id": "example", "title": "Example", "location": f"{source}:1"}]}
    )
    page = call()
    card = page["findings"][0]
    assert card["file"] == "Main.java"
    detail = call("findings.detail", report_id=page["report_id"], issue_id=card["issue_id"])
    assert "class Main {}" in detail["markdown"]

    resolve = ctx._source_snippet_service.resolve_source_file
    assert resolve("Main.java") == resolve(str(source)) == source
    assert resolve("/Main.java") is None
    outside = tmp_path / "Outside.java"
    outside.write_text("class Outside {}")
    link = source.parent / "Linked.java"
    link.symlink_to(outside)
    assert resolve(str(outside)) is None
    assert resolve(str(link)) is None
    assert resolve(link.name) is None
