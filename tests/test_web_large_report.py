"""Exercise the dashboard's large-report path using shared, synthetic JSON."""

from concurrent.futures import ThreadPoolExecutor
import gzip
import io
import json
from threading import Barrier, Event
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import urlencode
import zipfile

import pytest

from zscope.config.acceptance_feedback import AcceptanceFeedbackStore
from zscope.reporting import json_io
from zscope.reporting.acceptance import acceptance_coverage
from zscope.reporting.issue_markdown import build_document, issue_identity, review_revision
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


@pytest.mark.parametrize(
    "encoding,compressed", [("br, gzip", True), ("gzip;q=0", False), ("", False)]
)
def test_large_json_respects_browser_compression(encoding, compressed):
    from zscope.web.server import ZScopeHandler

    handler = object.__new__(ZScopeHandler)
    handler.wfile = io.BytesIO()
    handler.headers = {"Accept-Encoding": encoding}
    handler.send_response = handler.end_headers = Mock()
    headers = {}
    handler.send_header = headers.__setitem__
    response = {"items": ["原语" * 20000]}
    handler._send_json(response)
    body = handler.wfile.getvalue()
    assert headers["Vary"] == "Accept-Encoding"
    assert int(headers["Content-Length"]) == len(body)
    assert ("Content-Encoding" in headers) is compressed
    assert json.loads(gzip.decompress(body) if compressed else body) == response


def test_progress_does_not_wait_for_reader_lock(large_report, monkeypatch):
    from zscope.reporting import indexed_report
    from zscope.web.server import ZScopeHandler

    path, _, feedback = large_report
    started, resume = Event(), Event()
    original = indexed_report._index

    def paused(stream, **kwargs):
        kwargs["progress"].current = {"processed": 128, "total": path.stat().st_size}
        started.set()
        assert resume.wait(5)
        return original(stream, **kwargs)

    monkeypatch.setattr(indexed_report, "_index", paused)
    handler = object.__new__(ZScopeHandler)
    handler.server = SimpleNamespace(project_library=None)
    handler.path = "/api/report_progress"
    handler._report_feedback_service = feedback
    handler._scan_jobs_http_service = None
    handler._semantics_service = SimpleNamespace(
        progress=SimpleNamespace(current={"stage": "inputs"})
    )
    sent = []
    handler._send_json = sent.append
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(feedback.load_report)
        try:
            assert started.wait(5)
            handler.do_GET()
            assert sent[0]["current"] == {"processed": 128, "total": path.stat().st_size}
            assert sent[0]["semantics"] == {"stage": "inputs"}
        finally:
            resume.set()
        pending.result()
    assert feedback.index_progress.current is None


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


def test_export_reuses_shared_evidence_without_pinning_it_on_dashboard(large_report, monkeypatch):
    from zscope.reporting import indexed_report
    from zscope.reporting.shared_objects import ObjectEncoder

    path, report, feedback = large_report
    evidence = [{"index": i, "text": "原始记录"} for i in range(30)]
    key = ObjectEncoder().encode(evidence)[1]
    rows = [
        {"id": str(i), "build_context_id": "a", "evidence_pack": {"i": i, "trace": evidence}}
        for i in range(100)
    ]
    report["report_views"]["default"]["issues"] = [dict(row, display="default") for row in rows]
    report["report_views"]["with_needs_review"]["issues"] = rows
    json_io.write_report_atomic(path, report)
    opened = []
    original = indexed_report._decode_object

    def count(raw, address):
        if address == key:
            opened.append(address)
        return original(raw, address)

    monkeypatch.setattr(indexed_report, "_decode_object", count)
    service = ReportReviewService(feedback)
    _, report_id, issues, _, ambiguous = service.catalog()
    assert not ambiguous and not opened
    with zipfile.ZipFile(io.BytesIO(service.offline_report())) as archive:
        assert len(archive.namelist()) == 101
        for row in (rows[0], rows[-1]):
            name = f"zscope-report/issues/{issue_identity(row)}.md"
            assert archive.read(name).decode() == build_document(row, report_id)
    assert opened == [key]
    # Inspecting the original still performs a fresh read with independent edits.
    issues[issue_identity(rows[0])]["evidence_pack"]["trace"][0]["text"] = "修改"
    assert opened == [key, key]
    with zipfile.ZipFile(io.BytesIO(service.offline_report())) as archive:
        assert "修改" in archive.read(f"zscope-report/issues/{issue_identity(rows[0])}.md").decode()
        assert (
            "修改"
            not in archive.read(f"zscope-report/issues/{issue_identity(rows[1])}.md").decode()
        )


def test_http_export_progress_is_scoped_and_cleared_even_on_error(large_report, monkeypatch):
    from zscope.web import review_reports
    from zscope.web.server import ZScopeHandler

    _, _, feedback = large_report
    entered, resume = Event(), Event()
    calls = 0

    def paused(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 2:
            entered.set()
            assert resume.wait(5)
        return build_document(*args, **kwargs)

    def handler(path):
        request = object.__new__(ZScopeHandler)
        request.server = SimpleNamespace(project_library=None)
        request.path = path
        request._report_feedback_service = feedback
        request._source_snippet_service = request._scan_jobs_http_service = None
        request._semantics_service = SimpleNamespace(progress=SimpleNamespace(current=None))
        request.headers = {}
        request.response_headers = {}
        request.send_response = Mock()
        request.send_header = request.response_headers.__setitem__
        request.end_headers = Mock()
        request.wfile = io.BytesIO()
        return request

    monkeypatch.setattr(review_reports, "build_document", paused)
    url = "/api/offline_report?split=1&export_id=active"
    download = handler(url)
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(download.do_GET)
        try:
            assert entered.wait(5)
            for export_id in ("active", "another"):
                poll = handler("/api/report_progress?export_id=" + export_id)
                poll.do_GET()
                data = json.loads(poll.wfile.getvalue())
                if export_id == "active":
                    assert data["export"] == {"processed": 1, "total": 2, "parts": 1}
                else:
                    assert data["export"] is None
            download.send_response.assert_not_called()
        finally:
            resume.set()
        pending.result()
    download.send_response.assert_called_once_with(200)
    headers = download.response_headers
    assert headers["Content-Type"] == "application/zip"
    assert headers["X-ZScope-Report-Parts"] == "1"
    assert int(headers["Content-Length"]) == len(download.wfile.getvalue())
    with zipfile.ZipFile(download.wfile) as archive:
        assert len(archive.namelist()) == 3
    assert feedback.export_progress == {}
    monkeypatch.setattr(review_reports, "MAX_DOCUMENT_BYTES", 1)
    failed = handler(url)
    failed.do_GET()
    failed.send_response.assert_called_once_with(400)
    assert "单条报告" in json.loads(failed.wfile.getvalue())["error"]
    assert feedback.export_progress == {}


@pytest.mark.parametrize("fail", [False, True])
def test_http_import_progress_visible_while_report_locked_and_cleared(large_report, fail):
    from zscope.reporting.issue_markdown import REVIEW_START
    from zscope.web.server import ZScopeHandler

    path, report, feedback = large_report
    documents = []
    report_id = report_identity(report, str(path))
    for index, row in enumerate(report["report_views"]["with_needs_review"]["issues"]):
        content = build_document(row, report_id).replace(REVIEW_START, REVIEW_START + "\nreceived")
        documents.append({"path": f"row_{index}.md", "content": content})
    entered, resume = Event(), Event()
    seen = []

    def persist(*args):
        seen.append(args)
        if len(seen) == 2:
            entered.set()
            assert resume.wait(8)
            if fail:
                raise OSError("write failed")

    feedback.user_config_store = SimpleNamespace(upsert_finding_baseline=persist)

    def handler(url):
        request = object.__new__(ZScopeHandler)
        request.server = SimpleNamespace(project_library=None)
        request.path = url
        request._report_feedback_service = feedback
        request._scan_jobs_http_service = None
        request._semantics_service = SimpleNamespace(progress=SimpleNamespace(current=None))
        request._send_json = Mock()
        return request

    body = json.dumps({"documents": documents, "import_id": "tab1"}).encode()
    request = handler("/api/import_reviews")
    request.headers = {"Content-Length": str(len(body))}
    request.rfile = io.BytesIO(body)
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(request.do_POST)
        try:
            assert entered.wait(5)
            for tab in ("tab1", "tab2"):
                poll = handler("/api/report_progress?import_id=" + tab)
                poll.do_GET()
                progress = poll._send_json.call_args.args[0]["import"]
                if tab == "tab1":
                    assert progress == {"stage": "feedback", "processed": 1, "total": 2}
                else:
                    assert progress is None
        finally:
            resume.set()
        pending.result()
    assert feedback.import_progress == {}
    response = request._send_json.call_args
    if fail:
        assert response.kwargs["status"] == 500 and "write failed" in response.args[0]["error"]
    else:
        assert response.args[0]["counts"] == {"updated": 2}


def test_native_archive_claim_is_project_scoped_single_use_and_unchanged(large_report, monkeypatch):
    from zscope.web import server

    monkeypatch.setattr(server, "NATIVE_DOWNLOAD_BYTES", 1)
    path, _, feedback = large_report
    service = ReportReviewService(feedback)

    def request(owner, params):
        handler = object.__new__(server.ZScopeHandler)
        handler._report_feedback_service = owner
        handler.headers = {}
        handler.send_response = Mock()
        handler.end_headers = Mock()
        headers = {}
        handler.send_header = headers.__setitem__
        handler.wfile = io.BytesIO()
        handler._send_offline_report(service, params)
        return handler.send_response.call_args.args[0], headers, handler.wfile

    status, _, response = request(feedback, {"delivery": ["browser"], "split": ["1"]})
    assert status == 200
    ready = json.loads(response.getvalue())
    assert ready["parts"] == 1 and ready["bytes"] > 1
    params = {"download_id": [ready["download_id"]]}
    assert request(ReportFeedbackService(), params)[0] == 410
    path.write_text("replacement")
    status, headers, body = request(feedback, params)
    assert status == 200 and int(headers["Content-Length"]) == ready["bytes"]
    with zipfile.ZipFile(body) as archive:
        assert archive.testzip() is None and len(archive.namelist()) == 3
    assert request(feedback, params)[0] == 410


def test_unused_downloads_expire_without_another_request():
    from zscope.web.review_reports import PreparedDownloads

    closed = Event()
    stream = Mock()
    stream.close.side_effect = closed.set
    pending = PreparedDownloads(lifetime=0.05)
    key = pending.offer(stream, 1, 1)
    assert closed.wait(3) and pending.claim(key) is None
    stream.close.assert_called_once()
    pending = PreparedDownloads()
    files = [io.BytesIO() for _ in range(3)]
    assert pending.offer(files[0], 1, 1) and pending.offer(files[1], 1, 1)
    assert pending.offer(files[2], 1, 1) is None
    pending.close()
    assert files[0].closed and files[1].closed and not files[2].closed


def test_dashboard_reads_only_the_fields_for_the_visible_page(large_report):
    path, report, feedback = large_report
    second = report["report_views"]["with_needs_review"]["issues"][1]
    second["evidence_pack"].update(final_score=0.8, value_flow=["flow"] * 8)
    second["wiki_excerpts"] = [{"text": "source text"}]
    second.update(
        reasoning="read in detail", code_snippet="example snippet", positive_evidence=["sample"],
        suggested_fix="notes only", validation_reasoning="unabridged explanation",
        root_cause="旧版标题" + "长文本" * 500,
    )
    instance = {
        "usr": "symbol",
        "build_context_id": "build-b",
        "source": "sample.c",
        "candidates": [{"category": "demo", "trace": "x" * 200000}],
    }
    report["metadata"]["entry_instances"] = {
        "schema": "zscope.entry-instances.v1",
        "instances": [instance],
    }
    json_io.write_report_atomic(path, report)
    prefix = "/api/findings?view=with_needs_review&projection="
    overview = feedback.selected_view_payload(prefix + "overview")
    assert "report" not in overview and "findings" not in overview
    assert sum(overview["acceptance_counts"].values()) == overview["issue_count"] == 2
    queue = feedback.selected_view_payload(prefix + "queue")
    assert "entry_instances" not in queue["report"]["metadata"]
    row = queue["findings"][1]
    assert row["root_cause"] == second["root_cause"][:320] + "…"
    assert "root_cause" in row["_truncated_fields"]
    assert row["evidence_pack"] == {"final_score": 0.8} and "wiki_excerpts" not in row
    assert not row.keys() & {
        "reasoning", "code_snippet", "positive_evidence", "suggested_fix", "validation_reasoning"
    }
    detail = ReportReviewService(feedback).issue_report(row["issue_id"], with_details=True)
    assert detail["details"]["code_snippet"] == second["code_snippet"]
    assert detail["details"]["positive_evidence"] == second["positive_evidence"]
    for field in ("root_cause", "reasoning", "suggested_fix", "validation_reasoning"):
        assert second[field] in detail["markdown"]
    assert detail["details"]["evidence_pack"]["value_flow"] == ["flow"] * 8
    assert detail["details"]["wiki_excerpts"] == second["wiki_excerpts"]
    assert "validation_status" not in detail["details"]
    coverage = feedback.selected_view_payload(prefix + "coverage")
    assert coverage["coverage"] == overview["coverage"] == queue["coverage"]
    reduced = coverage["report"]["metadata"]["entry_instances"]["instances"][0]
    assert reduced == {**instance, "candidates": [{"category": "demo"}]}
    assert len(json.dumps(coverage)) < 8192
    original = feedback.selected_view_payload("/api/findings?view=with_needs_review")
    assert original["report"]["metadata"]["entry_instances"]["instances"][0] == instance
    assert original["findings"][1]["wiki_excerpts"] == second["wiki_excerpts"]


def test_save_feedback_reuses_hot_indexed_cache_without_reindexing(large_report, monkeypatch):
    from zscope.reporting import indexed_report

    path, _report, feedback = large_report
    feedback.project_config.project_root = path.parent
    index_spy = Mock(wraps=indexed_report._index)
    monkeypatch.setattr(indexed_report, "_index", index_spy)

    page = feedback.selected_view_payload("/api/findings?view=with_needs_review&projection=queue")
    assert index_spy.call_count == 1
    row = page["findings"][1]
    reviews = ReportReviewService(feedback)
    memory = ReviewMemoryService(feedback, None, None, None)

    # First rebuttal evaluation and issue detail read must reuse the indexed report.
    quality = memory.handle(
        "POST",
        ["evaluate_rebuttal"],
        {
            "report_id": row["report_id"],
            "issue_id": row["issue_id"],
            "build_context_id": row["acceptance"]["build_context_id"],
            "rebuttal": "已在调用方释放前检查句柄非空且返回错误码，此处不可达",
        },
    )
    assert "tier" in quality
    assert index_spy.call_count == 1

    # Two consecutive single-finding saves + post-save issue_report must trigger 0 re-indexes.
    for round_no in (1, 2):
        saved = feedback.save_validation_feedback(
            [
                {
                    "issue_id": row["issue_id"],
                    "report_id": row["report_id"],
                    "build_context_id": row["acceptance"]["build_context_id"],
                    "validation_status": "rejected",
                    "user_rebuttal": f"调用方入口处已校验状态并提前返回，第 {round_no} 次复核确认误报",
                }
            ],
            persist_snapshots=False,
            save_scope="single",
        )
        assert saved["success"] is True
        detail = reviews.issue_report(row["issue_id"], with_details=True)
        assert detail["review"]["validation_status"] == "rejected"
        assert f"第 {round_no} 次复核确认误报" in detail["review"]["user_rebuttal"]
        assert index_spy.call_count == 1

    # Strict disk read confirms persisted report content matches.
    on_disk = json_io.read_report(path, strict=True)
    disk_row = on_disk["report_views"]["with_needs_review"]["issues"][1]
    assert disk_row["validation_status"] == "rejected"
    assert "第 2 次复核确认误报" in disk_row["user_rebuttal"]
