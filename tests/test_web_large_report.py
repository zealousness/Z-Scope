"""Exercise the dashboard's large-report path using shared, synthetic JSON."""

from concurrent.futures import ThreadPoolExecutor
import json
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import urlencode

import pytest

from zscope.config.acceptance_feedback import AcceptanceFeedbackStore
from zscope.reporting import json_io
from zscope.reporting.acceptance import acceptance_coverage
from zscope.reporting.issue_markdown import issue_identity, review_revision
from zscope.web.acceptance_service import AcceptanceReviewService
from zscope.web.review_memory_service import ReviewMemoryService
from zscope.web.review_reports import ReportReviewService, report_identity
from zscope.web.services import ReportFeedbackService


def _get_findings(feedback):
    from zscope.web.server import ZScopeHandler

    handler = object.__new__(ZScopeHandler)
    handler.server = SimpleNamespace(project_library=None)
    handler.path = "/api/findings"
    handler._report_feedback_service = feedback
    sent = []
    handler._send_json = lambda data, status=200: sent.append((status, data))
    handler.do_GET()
    return sent[0]


@pytest.mark.parametrize("shared", [False, True])
@pytest.mark.parametrize("size", [1023, 1024])
def test_truncated_report_never_looks_clean(tmp_path, monkeypatch, shared, size):
    if size == 1024 and not shared:
        pytest.importorskip("ijson")
    monkeypatch.setattr(json_io, "LARGE_REPORT_BYTES", 1024)
    path = tmp_path / "report.json"
    feedback = ReportFeedbackService(report_filename=str(path))
    status, data = _get_findings(feedback)
    assert status == 200 and data["report_status"] == "missing" and data["report_id"] is None
    json_io.write_report_atomic(path, {"issues": []}, shared=shared)
    content = path.read_bytes().rstrip()
    path.write_bytes(content.ljust(size))
    status, data = _get_findings(feedback)
    assert status == 200 and data["report_status"] == "available" and data["findings"] == []
    path.write_bytes(content[:-1].ljust(size))
    status, data = _get_findings(feedback)
    assert status == 503 and data["code"] == "report_unavailable"
    assert not data["report_available"] and data["report_status"] == "invalid"
    assert "findings" not in data


@pytest.fixture
def large_report(tmp_path, monkeypatch):
    # Cross the same size boundary without allocating a production-sized trace in CI.
    monkeypatch.setattr(json_io, "LARGE_REPORT_BYTES", 64 * 1024)
    trace = "x" * (128 * 1024)
    first = {
        "id": "saved",
        "function": "entry",
        "location": "sample.c:4",
        "validation_status": "validated",
        "build_context_id": "build-a",
    }
    second = {
        **first,
        "id": "pending",
        "validation_status": "needs_review",
        "build_context_id": "build-b",
        "description": "复核记录 A",
        "overturned": True,
        "evidence_pack": {"additional_context": ["original detail" * 10]},
    }
    deferred = {"candidate_uid": "one", "candidate_disposition": "deferred_budget"}
    report = {
        "schema_version": 2,
        "completeness": "partial",
        "summary": {"total_issues": 1, "fast_static_scan": {"analysis_units": [trace]}},
        "run_manifest": {
            "project_id": "synthetic",
            "run_id": "run-a",
            "llm_usage": {"usage_attribution": {"details": [trace]}},
        },
        "issues": [first],
        "report_views": {
            "default": {"issues": [first]},
            "with_needs_review": {"issues": [first, second]},
        },
        "candidate_terminal_states": [deferred, {"disposition": "interrupted"}],
        "metadata": {
            "audit_observations": [deferred, {"disposition": "engine_failed"}],
            "build_coverage": {"scan_complete": False, "instances": 2},
        },
    }
    path = tmp_path / "zscope_batch_report.json"
    json_io.write_report_atomic(path, report)
    assert path.stat().st_size > json_io.LARGE_REPORT_BYTES
    project = SimpleNamespace(language="c_cpp", review_memory=SimpleNamespace(mode="off"))
    feedback = ReportFeedbackService(report_filename=str(path), project_config=project)
    return path, report, feedback


def test_concurrent_views_and_detail_share_one_indexed_read(large_report, monkeypatch):
    path, report, feedback = large_report
    read = Mock(wraps=json_io.read_report)
    project = Mock(wraps=ReportFeedbackService.project_report)
    monkeypatch.setattr(json_io, "read_report", read)
    monkeypatch.setattr(ReportFeedbackService, "project_report", project)
    monkeypatch.setattr(
        json_io, "read_json_streaming", Mock(side_effect=AssertionError("decoded full report"))
    )
    barrier = Barrier(4)

    def request():
        barrier.wait(timeout=5)
        return feedback.selected_view_payload("/api/findings?view=with_needs_review")

    with ThreadPoolExecutor(max_workers=4) as pool:
        requests = [pool.submit(request) for _ in range(4)]
        payload, *others = [future.result() for future in requests]
    project.assert_called_once()
    assert all(other == payload for other in others)
    assert len(json.dumps(payload, ensure_ascii=False)) < 16 * 1024
    assert payload["report"]["summary"]["total_issues"] == 1
    assert payload["report"]["run_manifest"]["run_id"] == "run-a"
    assert payload["coverage"] == acceptance_coverage(report)
    assert payload["coverage"]["deferred_count"] == 3
    assert [row["id"] for row in payload["findings"]] == ["saved", "pending"]
    default = feedback.selected_view_payload("/api/findings?view=default")
    assert [row["id"] for row in default["findings"]] == ["saved"]
    assert default["views"]["with_needs_review"]["issue_count"] == 2

    issue = report["report_views"]["with_needs_review"]["issues"][1]
    row = payload["findings"][1]
    assert row["issue_id"] == issue_identity(issue)
    assert row["report_id"] == report_identity(report, str(path))
    assert row["acceptance"]["build_context_id"] == "build-b"
    reviews = ReportReviewService(feedback)
    detail = reviews.issue_report(row["issue_id"])
    assert detail["base_revision"] == review_revision(issue)
    assert "复核记录 A" in detail["markdown"]
    store = AcceptanceFeedbackStore(path.parent / "dispositions.sqlite3")
    dispositions = AcceptanceReviewService(feedback, store=store)
    query = urlencode({"report_id": row["report_id"], "issue_id": row["issue_id"]})
    assert dispositions.get(query)[0] == 200
    assert ReviewMemoryService(feedback, None, None, None).overview()["overturn_count"] == 1
    read.assert_called_once()

    # Atomic replacement with equal-length content and unchanged report/issue IDs.
    issue["description"] = "复核记录 B"
    json_io.write_report_atomic(path, report)
    fresh = feedback.selected_view_payload("/api/findings?view=with_needs_review")
    assert fresh["findings"][1]["description"] == "复核记录 B"
    assert reviews.issue_report(row["issue_id"])["base_revision"] == review_revision(issue)
    assert read.call_count == 2


def test_large_report_full_request_survives_compact_view_cache(large_report):
    _, report, feedback = large_report
    feedback.selected_view_payload("/api/findings?view=default")
    payload = feedback.selected_view_payload("/api/findings?view=default&full_report=1")
    assert json.loads(json.dumps(payload["report"])) == report
