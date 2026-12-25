"""Scale regressions use access counts, cache state and exact output, not timing limits."""

import hashlib
import gzip
import io
import json
import os
import sqlite3
import subprocess
import zipfile
from http.server import ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from test_validation_progress_accounting import result, writer
from test_scan_jobs import create_row
from zscope.mcp.assistant_findings import _current_findings, _page
from zscope.mcp.provider import ZScopeMcpProvider
from zscope.orchestration import validation_store
from zscope.orchestration.jobs.service import ScanJobService
from zscope.reporting import indexed_report, json_io
from zscope.reporting.issue_markdown import issue_identity, review_revision
from zscope.reporting.job_result_projection import (
    project_job_result,
    project_live_validation_result,
)
from zscope.reporting.json_stream import bounded_json_bytes, json_prefix
from zscope.snapshots.store import SnapshotStore
from zscope.web.review_reports import ReportReviewService, live_detail_keys
from zscope.web.services import ReportFeedbackService, SourceSnippetService


@pytest.fixture
def path(tmp_path, monkeypatch):
    monkeypatch.setattr(json_io, "LARGE_REPORT_BYTES", 1)
    return tmp_path / "report.json"


def download_report(path, count, monkeypatch, *, native):
    from zscope.web import server

    requests = []
    config = SimpleNamespace(project_root=path.parent, include_paths=[], language="c_cpp")
    feedback = ReportFeedbackService(report_filename=str(path), project_config=config)

    class Handler(server.ZScopeHandler):
        project_library = None
        _report_feedback_service = feedback
        _source_snippet_service = SourceSnippetService(config)

        def _send_offline_report(self, service, params):
            requests.append("download" if "download_id" in params else "prepare")
            super()._send_offline_report(service, params)

        def log_message(self, *args):
            pass

    if native:
        monkeypatch.setattr(server, "NATIVE_DOWNLOAD_BYTES", 1)
    script = Path(__file__).parent / "fixtures/offline_review_scale.cjs"
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as httpd:
        thread = Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{httpd.server_port}"
            proc = subprocess.run(
                ["node", str(script), str(path.parent), url, str(count)],
                capture_output=True,
                text=True,
                timeout=120,
            )
            assert proc.returncode == 0, proc.stdout + proc.stderr
            assert requests == (["prepare", "download"] if native else ["prepare"])
            assert not feedback.export_progress
        finally:
            httpd.shutdown()
            thread.join()
            feedback.prepared_downloads.close()
    return ReportReviewService(feedback)


@pytest.mark.skipif(
    not os.environ.get("ZSCOPE_UI_PLAYWRIGHT_MODULE"), reason="requires Linux Playwright"
)
@pytest.mark.parametrize("count", [1, 4601])
def test_dashboard_download_and_offline_review_round_trip(path, count, monkeypatch):
    rows = [
        {
            "function": f"row_{i}",
            "obligation_uid": f"row_{i}",
            "location": f"sample.c:{i + 1}",
            "validation_status": "validated",
            "validation_reasoning": "original " * 128,
        }
        for i in range(count)
    ]
    views = {view: {"issues": rows} for view in ("default", "with_needs_review")}
    json_io.write_report_atomic(path, {"issues": rows, "report_views": views})
    root = path.parent
    service = download_report(path, count, monkeypatch, native=count > 1)
    with zipfile.ZipFile(root / "data.zip") as archive:
        assert archive.testzip() is None
        assert sum(name.endswith(".md") for name in archive.namelist()) == count
        if count == 1:
            return
        (root / "index.html").write_bytes(archive.read("zscope-report/index.html"))
    script = Path(__file__).parent / "fixtures/offline_review_scale.cjs"
    proc = subprocess.run(
        ["node", str(script), str(root)], capture_output=True, text=True, timeout=90
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    with zipfile.ZipFile(root / "changes.zip") as changes:
        assert changes.testzip() is None and len(changes.namelist()) == 1
        assert b"row_4600" in changes.read(changes.namelist()[0])
    submitted = json.loads(proc.stdout)
    result = service.import_reviews({"documents": submitted})
    assert result["counts"] == {"updated": 1}
    issues = service.feedback.load_report()["issues"]
    assert issues[-1]["user_rebuttal"] == "单条复核\n内容保留"
    assert issues[-1]["validation_reasoning"] == rows[-1]["validation_reasoning"]
    assert not issues[0].get("user_rebuttal")


def test_one_snapshot_hash_per_round_and_replacement_rechecked(path, monkeypatch):
    source = {"issues": [{"id": "first"}], "unknown": "shared" * 128}
    json_io.write_report_atomic(path, source)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    service = ScanJobService(path.with_suffix(".yaml"), store_root=path.parent)
    store = service._locate_store()
    store.initialize()
    job = create_row(store, status="completed")
    store.update_job(
        job["job_id"],
        expected_revision=job["revision"],
        updates={"report_json": {"available": True, "report_id": digest, "path": str(path)}},
    )

    def project():
        status, data = project_job_result(
            service,
            job["job_id"],
            full_report=True,
            projection="detail",
            current_report_path=path.with_name("missing.json"),
        )
        assert status == 200
        return data

    hashes = Mock(wraps=hashlib.file_digest)
    monkeypatch.setattr(hashlib, "file_digest", hashes)
    first = project()["findings"]["report"]
    first["issues"][0]["id"] = "changed"
    # Cold pass hashes inline while indexing (0 separate file_digest reads).
    assert hashes.call_count <= 1
    after_first = hashes.call_count
    assert project()["findings"]["report"] == source
    assert hashes.call_count == after_first + 1
    stamp = path.stat()
    path.write_bytes(path.read_bytes().replace(b"first", b"other"))
    os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    assert project()["reason"] == "report_artifact_mismatch"


def test_verified_read_never_relabels_different_bytes_at_same_path(path, monkeypatch):
    source = {"issues": [{"id": "original"}]}
    json_io.write_report_atomic(path, source)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    service = ScanJobService(path.with_suffix(".yaml"), store_root=path.parent)
    store = service._locate_store()
    store.initialize()
    job = create_row(store, status="completed")
    store.update_job(
        job["job_id"],
        expected_revision=1,
        updates={"report_json": {"available": True, "report_id": digest, "path": str(path)}},
    )
    json_io.write_report_atomic(path, {"issues": [{"id": "other"}]})
    other, sha = service.snapshot_reader.read_with_digest(path)
    new = indexed_report.VerifiedReport(other, path, sha)
    monkeypatch.setattr(service, "load_bound_report", lambda _: new)
    response = service.result(job["job_id"])
    assert response.verified_report is None
    assert response.payload["reason"] == "report_artifact_mismatch"


def test_repeated_details_and_failed_feedback_leave_cached_evidence_cold(path, monkeypatch):
    rows = [
        {
            "id": str(i),
            "description": "original",
            "build_context_id": "direct" if i % 2 else "",
            "evidence_pack": {"build_context_id": "nested", "notes": "x" * 4096},
        }
        for i in range(20)
    ]
    json_io.write_report_atomic(
        path,
        {
            "issues": rows,
            "report_views": {"default": {"issues": rows}, "with_needs_review": {"issues": rows}},
        },
    )
    feedback = ReportFeedbackService(report_filename=str(path))
    review = ReportReviewService(feedback)
    catalog = review.catalog(include_suppressed=True)[2]
    for row in rows:
        key = issue_identity(row)
        detail = review.issue_report(key, with_details=True)
        assert detail["base_revision"] == review_revision(row)
        if row["build_context_id"]:
            assert detail["build_context_id"] == "direct"
            assert "evidence_pack" not in catalog[key]._loaded
        else:
            assert detail["build_context_id"] == "nested"
            assert "notes" not in catalog[key]["evidence_pack"]._loaded

    def failed_write(*_):
        raise OSError("disk full")

    with monkeypatch.context() as patch:
        patch.setattr(indexed_report, "_index", lambda *_a, **_k: pytest.fail("rebuilt index"))
        patch.setattr(feedback, "save_report", failed_write)
        with pytest.raises(OSError, match="disk full"):
            feedback.save_validation_feedback([{"issue_id": key, "user_rebuttal": "unsaved"}])
        assert not feedback.load_report()["issues"][-1].get("user_rebuttal")
    stamp = path.stat()
    path.write_bytes(path.read_bytes().replace(b"original", b"modified"))
    os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    assert indexed_report.verified_edit_copy(path, feedback._report_cache) is None


@pytest.mark.parametrize("compressed", [True, False])
def test_http_nested_indexed_payload_stays_cold_and_fails_before_headers(path, compressed):
    from zscope.web.server import ZScopeHandler

    rows = [{"text": "中文\t" * 2048}] * 256
    json_io.write_report_atomic(path, {"issues": rows})
    report = json_io.read_report(path, indexed=True)
    handler = object.__new__(ZScopeHandler)
    handler.headers = {"Accept-Encoding": "gzip" if compressed else ""}
    handler.send_response = Mock()
    handler.end_headers = Mock()
    headers = {}
    handler.send_header = headers.__setitem__
    handler.wfile = io.BytesIO()
    handler._send_json({"report": report})
    body = handler.wfile.getvalue()
    assert len(body) == int(headers["Content-Length"])
    assert json.loads(gzip.decompress(body) if compressed else body) == {"report": {"issues": rows}}
    assert not report._loaded
    handler.send_response.reset_mock()
    with pytest.raises(TypeError):
        handler._send_json({"report": report, "invalid": object()})
    handler.send_response.assert_not_called()


@pytest.mark.parametrize("indent", [None, 2])
def test_streamed_json_prefix_matches_python_including_escapes_and_dirty_edits(path, indent):
    row = {"nested": [None, True, 1, 1.25, "🌐\n\t" * 200, [], {}]}
    source = {"issues": [row, row], "extra": ["尾部" * 120]}
    json_io.write_report_atomic(path, source)
    loaded = json_io.read_report(path, indexed=True)
    text = json.dumps(source, ensure_ascii=False, indent=indent)
    for limit in (0, 3, 64, 1000, len(text) - 1, len(text), len(text) + 1):
        assert json_prefix(loaded, limit, indent=indent) == (text[:limit], len(text) > limit)
    assert loaded._loaded == {}
    output = path.with_name("out.json")
    json_io.write_json_atomic(output, loaded)
    assert json.loads(output.read_text()) == source
    assert loaded._loaded == {}
    loaded["issues"][0]["nested"].append("edited")
    assert json_prefix(loaded, 10000, indent=indent) == (
        json.dumps(loaded, ensure_ascii=False, indent=indent),
        False,
    )


def test_batch_baselines_save_full_edited_data_without_pinning_shared_children(path):
    rows = [
        {
            "id": str(i),
            "function": "row",
            "validation_status": "validated",
            "evidence_pack": {"notes": "x" * 10000},
            "call_path": [{"value": "original"}],
        }
        for i in range(10)
    ]
    json_io.write_report_atomic(path, {"issues": rows})
    saved = []
    store = SimpleNamespace(
        upsert_finding_baseline=lambda key, status, row: saved.append(json.dumps(row))
    )
    feedback = ReportFeedbackService(user_config_store=store)
    updates = list(json_io.read_report(path, indexed=True)["issues"])
    updates[0]["call_path"][0]["value"] = "edited"
    result = feedback.persist_validation_feedback(updates)
    assert result["baseline_upserts"] == len(rows)
    assert json.loads(saved[0])["call_path"][0]["value"] == "edited"
    for update, encoded in zip(updates, saved):
        assert json.loads(encoded)["evidence_pack"]["notes"] == "x" * 10000
        assert update["evidence_pack"]._loaded == {}
    assert updates[-1]["call_path"]._cache is None


def test_compact_nested_value_preserves_digest_and_does_not_warm_shared_rows(path):
    source = {"nested": [{"key": "🌐\n\t" * 700}, {}, 0, None], "extra": "尾部" * 120}
    json_io.write_report_atomic(path, {"issues": [source, source]})
    row = json_io.read_report(path, indexed=True)["issues"][0]

    def expected():
        text = json.dumps(source, ensure_ascii=False, default=str)
        return ReportFeedbackService._compact_text(text, 1200)

    for value in (row, indexed_report.ReportRowReader().read(row)):
        assert ReportFeedbackService._compact_value(value, depth=3) == expected()
        assert value._loaded == {}
    row["nested"][0]["key"] = source["nested"][0]["key"] = "edited"
    assert ReportFeedbackService._compact_value(row, depth=3) == expected()


def test_suppressed_queue_keeps_verification_fallback_for_older_rows():
    finding = {"validation_reasoning": "earlier decision"}
    project = ReportFeedbackService._compact_issue
    assert "validation_reasoning" not in project(finding, queue=True)
    assert (
        project(finding, queue=True, suppressed=True)["validation_reasoning"] == "earlier decision"
    )


def test_truncated_mcp_resource_and_tool_do_not_visit_tail_or_exceed_escaped_budget(
    path, monkeypatch
):
    json_io.write_report_atomic(path, {"lead": '"\\\n' * 6000, "tail": ["unneeded" * 200]})
    loaded = json_io.read_report(path, indexed=True)
    original = indexed_report._Nodes.bulk_reader
    fetched = []

    def bulk(nodes):
        read = original(nodes)

        def fetch(uid):
            fetched.append(uid)
            return read(uid)

        return fetch

    monkeypatch.setattr(indexed_report._Nodes, "bulk_reader", bulk)
    provider = object.__new__(ZScopeMcpProvider)
    provider.max_result_chars = 1000
    text = provider._bounded_json_text({"report": loaded})
    assert len(text) <= 1000 and json.loads(text)["truncated"]
    assert json.loads(text)["original_chars_at_least"] == 1001
    tool = provider._bounded_tool_result("status", {"success": False, "data": loaded})
    assert not tool["success"] and tool["data"]["preview"].startswith('{"success": false')
    assert len(json.dumps(tool, ensure_ascii=False)) <= 1000
    assert fetched == [loaded._fields["lead"][1]] * 2
    assert not loaded._loaded


def test_dashboard_and_mcp_skip_unrequested_evidence_and_preserve_page_facets(path):
    pack = {
        "ast_cfg": {"large": "x" * 50000},
        "path": {"sink_file": "src/common.c", "sink_line": 12},
    }
    rows = [
        {
            "id": i,
            "function": f"item-{i}",
            "description": f"description {i}",
            "impact_level": "high",
            "validation_status": "validated",
            "evidence_pack": pack,
        }
        for i in range(100)
    ]
    source = {"issues": rows, "report_views": {"default": {"issues": rows}}}
    json_io.write_report_atomic(path, source)
    service = ReportFeedbackService(report_filename=str(path))
    args = {"page": 2, "limit": 10, "path_prefix": "src", "query": "item-"}
    expected = _page(service.project_report(source, str(path), view="default"), path.parent, args)
    actual = _page(_current_findings(service, "default"), path.parent, args)
    assert actual == expected
    assert actual["filtered_total"] == 100 and actual["findings"][0]["function"] == "item-10"
    queue = service.selected_view_payload("/?view=default&projection=queue")
    assert len(queue["findings"]) == 100
    assert service.load_report()["report_views"]["default"]["issues"]._cache is None


@pytest.fixture
def live(tmp_path):
    service = ScanJobService(tmp_path / "zscope.yaml", store_root=tmp_path)
    run = writer(tmp_path)
    run.start(5, [])
    first = result("one")
    first.issue.update(
        build_context_id="A",
        impact_level="low",
        review_priority_signal=True,
        dedup_key="long" * 1000,
        evidence_pack={"ast_cfg": {"text": "raw" * 10000}},
    )
    child = result("child", bucket="observations", status="needs_review")
    child.issue.update(
        occurrence_uids=["shared", "other"],
        analysis_scope="conditional_source_branch",
        review_disposition_reason="rejection_refuted_unconfirmed",
        impact_level="high",
    )
    first.stats["_related_results"] = [{"bucket": child.bucket, "issue": child.issue}]
    second = result("two")
    second.issue.update(first.issue, build_context_id="B", impact_level="medium")
    second.issue["obligation_uid"] = "two"
    folded = result("folded", bucket="suppressed", disposition="suppressed_by_human_baseline")
    folded.issue.update(validation_cluster_uid="group", build_context_id="A")
    hidden = result("hidden", bucket="suppressed", disposition="suppressed_by_human_baseline")
    hidden.issue.update(validation_cluster_uid="group", build_context_id="A")
    operational = result("unlisted", status="needs_review", bucket="observations")
    operational.issue.update(
        record_role="operational_obligation", reason="validation_not_completed"
    )
    run.commit([first, second, folded, hidden, operational])
    binding = {
        "job_id": "job_test",
        "run_id": "run_test",
        "input_revision": "fp0",
        "status": "running",
    }

    def read(view="with_needs_review", projection="queue", full_report=False, **kwargs):
        return project_live_validation_result(
            service, binding, view=view, projection=projection, full_report=full_report, **kwargs
        )

    return run, first, child, read


@pytest.mark.parametrize("view", ["default", "with_needs_review", "suppressed"])
def test_live_reductions_match_complete_canonical_projection(live, view):
    _, _, _, read = live
    full = read(view, "detail", True)
    source = full["findings"]["report"]
    scope = full["review_scope"]["filename"]
    for projection in ("queue", "snapshot", "cards", "overview", "coverage", ""):
        expected = ReportFeedbackService.project_report(
            source, scope, view=view, projection=projection
        )
        assert read(view, projection)["findings"] == expected
        assert read(view, projection)["findings"] == expected


def test_live_cache_isolated_invalidates_only_changed_row_and_related_results(live, monkeypatch):
    run, first, child, read = live
    decode = Mock(wraps=validation_store._unpack_json)
    monkeypatch.setattr(validation_store, "_unpack_json", decode)
    one = read()["findings"]
    assert len(one["findings"]) == 3 and decode.call_count == 10
    assert len({r["issue_id"] for r in one["findings"]}) == 3
    one["findings"][0]["acceptance"]["state"] = "edited"
    decode.reset_mock()
    assert read()["findings"]["findings"][0]["acceptance"]["state"] != "edited"
    assert decode.call_count == 0
    child.issue["description"] = "updated child"
    run.commit([first])
    assert read()["findings"]["findings"][0]["description"] == "updated child"
    assert decode.call_count == 2
    with sqlite3.connect(run.path) as conn:
        conn.execute(
            "UPDATE validation_results SET resolved_issue_json='!' WHERE obligation_uid='one'"
        )
    assert read() == {}


def test_live_detail_reads_one_build_or_related_result_without_unpacking_other_evidence(
    live, monkeypatch
):
    _, first, child, read = live
    decode = Mock(wraps=validation_store._unpack_json)
    monkeypatch.setattr(validation_store, "_unpack_json", decode)
    for issue in (first.issue, child.issue):
        key = "partial:" + issue_identity(issue)
        projected = read(
            projection="detail",
            full_report=True,
            detail_keys=live_detail_keys(key, issue.get("build_context_id")),
        )
        source = projected["findings"]["report"]
        assert len(source["report_views"]["with_needs_review"]["issues"]) == 1
        detail = ReportReviewService(
            ReportFeedbackService(), bound=(source, projected["review_scope"]["filename"])
        )
        assert detail.issue_report(key)["issue_id"] == key
    # Large evidence is packed only on the first two parent rows.
    assert sum(isinstance(c.args[0], bytes) for c in decode.call_args_list) == 1


def test_snapshot_cache_stops_before_large_tail_and_uses_filename_indexes(tmp_path):
    store = SnapshotStore(tmp_path / "state", cache_max_bytes=512)

    class Unreachable(dict):
        def items(self):
            raise AssertionError("visited oversized cache tail")

    payload = {"notes": ["中" * 200, Unreachable(extra="ignored")]}
    store._cache_final_report("oversized", payload)
    assert store.cache_stats()["entries"] == 0
    exact = {"name": "中文\n"}
    raw = json.dumps(exact, ensure_ascii=False, separators=(",", ":")).encode()
    assert bounded_json_bytes(exact, len(raw)) == raw
    assert bounded_json_bytes(exact, len(raw) - 1) is None
    with sqlite3.connect(store.db_path) as conn:
        for field in ("snapshot_file", "final_report_file"):
            plan = conn.execute(
                f"EXPLAIN QUERY PLAN SELECT COUNT(*) FROM snapshots WHERE {field}=?", ("file",)
            )
            assert "SEARCH" in plan.fetchone()[-1]
