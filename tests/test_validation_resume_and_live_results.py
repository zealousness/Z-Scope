"""Committed Validator windows through the job, MCP and Web entry points."""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import sqlite3
import subprocess
from threading import Event, RLock, Thread
import time
from types import SimpleNamespace
from urllib.request import urlopen

import pytest

from test_scan_jobs import make_project, start_job, store_for
from zscope.common.cancellation import CancellationToken
from zscope.core.validation.runner import (
    ValidationRunner,
    _PreparedValidation,
    _ValidationWorkerResult,
)
from zscope.mcp.assistant import AssistantProvider
from zscope.orchestration.candidates import CandidateLedger
from zscope.orchestration.jobs.identity import read_process_start_ticks
from zscope.orchestration.jobs.scan_work import InstanceWorkHandlers, WORK_KIND_VALIDATION
from zscope.orchestration.jobs.scheduler_hook import JobWindowHook
from zscope.orchestration.jobs.service import ScanJobService
from zscope.orchestration.jobs.session_scheduler import ClaimedWork, WorkComplete, WorkDefer
from zscope.orchestration.parallel_analyzer import ParallelAnalyzer
from zscope.orchestration.scheduler import ScanScheduler
from zscope.orchestration.validation_store import FILENAME, ValidationRun
from zscope.reporting.views import build_report_views
from zscope.retrieval.instance_index import InstanceScope
from zscope.web import server
from zscope.web.projects import ProjectLibrary
from zscope.web.review_reports import ReportReviewService
from zscope.web.scan_jobs_service import ScanJobsHttpService
from zscope.web.services import ReportFeedbackService


@pytest.fixture
def project_job(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    project = make_project(tmp_path)
    library = ProjectLibrary(tmp_path / "registry")
    project_id = library.open(str(project / "zscope.yaml"))["project"]["project_id"]
    provider = AssistantProvider(library)
    service = ScanJobService(project / "zscope.yaml", spawn_owner=False)
    store = store_for(project)
    job_id = start_job(service, request_id="validation-start", scan_depth="balanced")["job_id"]
    try:
        yield project, service, store, job_id, lambda name, **kwargs: provider.call_tool(
            name,
            {"project_id": project_id, **kwargs},
        )
    finally:
        provider.close()


def _update(store, job_id, **updates):
    job = store.get_job(job_id)
    return store.update_job(job_id, expected_revision=job["revision"], updates=updates)


def _running(store, job_id):
    return _update(
        store,
        job_id,
        status="running",
        owner_pid=os.getpid(),
        owner_start_ticks=read_process_start_ticks(os.getpid()),
    )


def _issue(index):
    return {
        "id": f"issue-{index}",
        "obligation_uid": f"obligation-{index}",
        "candidate_uid": f"candidate-{index}",
        "validation_cluster_uid": f"cluster-{index}",
        "occurrence_uid": f"occurrence-{index}",
        "build_context_id": "build",
        "evidence_hash": f"evidence-{index}",
        "decision_evidence_hash": f"decision-{index}",
        "context_signature": f"context-{index}",
        "file": "src/main.c",
        "line": 1,
        "location": "src/main.c:1",
        "function": f"entry_{index}",
        "category": "resource",
        "severity": "high",
        "code_snippet": "int main(void) { return 0; }",
        "evidence_pack": {"details": "evidence for the controlled decision"},
    }


def _run_windows(
    monkeypatch, store, job, calls, *, count=35, model="model-v1", semantics="sem-v1", prewarm=None
):
    """Use the real work handler, coordinator, scheduler and persistence with a fake model."""
    token = CancellationToken()
    analyzer = object.__new__(ParallelAnalyzer)
    analyzer.base_config = SimpleNamespace(
        scan=SimpleNamespace(depth="balanced"), project=SimpleNamespace(language="c_cpp")
    )
    analyzer._cancellation_token = token
    analyzer._validation_semantics_snapshots = {}
    analyzer._validation_semantics_receipts = {}
    analyzer._validation_semantics_fact_receipts = {}
    analyzer._validation_contracts_by_build = {}
    analyzer._prepare_validation_semantic_window = prewarm or (lambda scopes: None)
    analyzer._require_validation_window_current = lambda scopes: None
    analyzer.require_current_instance_inputs = lambda: None
    ledger = CandidateLedger(project_id="project", revision="test")
    groups = []
    for index in range(count):
        row = _issue(index)
        ledger.restore_review_candidate(row)
        groups.append((InstanceScope("build", f"usr-{index}", f"scope-{index}"), [row]))
    ledger.freeze()
    analyzer._candidate_ledger = ledger
    state = {"issues": [], "observations": [], "notes": [], "candidate_ledger": ledger}

    def build_helper(scope):
        runner = object.__new__(ValidationRunner)
        runner.config = analyzer.base_config
        runner._instance_scope = scope
        runner.checkpoint_model_identity = lambda: model
        return SimpleNamespace(
            _instance_semantics_snapshot=SimpleNamespace(scope=scope, digest=semantics),
            validation_runner=runner,
            _require_instance_semantics_current=lambda: None,
        )

    def execute(item, **kwargs):
        calls[item.raw_issue["id"]] += 1
        return _ValidationWorkerResult(
            item.index,
            item.raw_issue,
            item.issue_func,
            True,
            metadata={
                "validator_session_count": 1,
                "validator_api_call_count": 1,
                "validator_turn_count": 2,
                "cumulative_total_tokens": 11,
            },
        )

    def apply_result(runner, current, result):
        issue = result.raw_issue
        index = int(issue["id"].split("-")[-1])
        bucket, status, disposition = (
            ("suppressed", "rejected", "suppressed_by_review_memory")
            if index == 2
            else (
                ("observations", "needs_review", "needs_review")
                if index % 2
                else ("issues", "validated", "confirmed")
            )
        )
        issue.update(
            validation_status=status,
            candidate_disposition=disposition,
            validation_reasoning="Controlled decision with complete evidence.",
            validator_pass_history=[{"pass": "initial", "verdict": status}],
            suppression_metadata=(
                {"verification_summary": "controlled review match"} if index == 2 else {}
            ),
        )
        current.setdefault(bucket, []).append(issue)
        runner._update_candidate_ledger(current, issue)
        runner._accumulate_token_metadata(current, result.metadata)
        current["_validation_checkpoint_stats"][id(issue)] = result.metadata

    monkeypatch.setattr(
        ValidationRunner,
        "_prepare_validation_group",
        lambda self, state, issues, fast: (
            issues,
            [_PreparedValidation(0, issue, issue["function"], "", {}) for issue in issues],
        ),
    )
    monkeypatch.setattr(
        ValidationRunner, "_assign_v3_investigation_budget", lambda self, prepared: prepared
    )
    monkeypatch.setattr(
        ValidationRunner, "_validate_with_deadline", lambda self, item, **kw: execute(item, **kw)
    )
    monkeypatch.setattr(ValidationRunner, "_finish_validation_group", lambda *args: None)
    monkeypatch.setattr(ValidationRunner, "_apply_validation_worker_result", apply_result)
    analyzer._instance_validation_helper = build_helper

    def validate_queue():
        analyzer._run_instance_validation_windows(
            state,
            groups,
            validator_workers=1,
            started=time.monotonic(),
            total_obligations=count,
        )
        analyzer._global_validation_state = state

    analyzer._run_scan_validation_queue = validate_queue
    binding = {key: job[key] for key in ("job_id", "run_id", "owner_token", "input_revision")}
    hook = JobWindowHook(store.db_path, **binding, run_dir=job["run_dir"])
    handler = InstanceWorkHandlers(
        plan=None,
        analyzer=analyzer,
        run_dir=job["run_dir"],
        store_path=store.db_path,
        hook=hook,
        **binding,
    )
    batch = SimpleNamespace(
        instances=[],
        settled_instances=set(),
        restored_instances=set(),
        executed_instances=set(),
        admission_lock=RLock(),
        validation_state="NOT_STARTED",
    )
    handler._ensure_batch = lambda: batch
    work = ClaimedWork(1, WORK_KIND_VALIDATION, "", None, {}, 0, 1, 0, None, None, token)

    def run():
        with ScanScheduler(
            entry_workers=1, validator_workers=1, investigator_workers=1
        ) as scheduler:
            analyzer._scheduler = scheduler
            outcome = handler.handle_validation(work)
        return outcome, state, ledger

    return run, token


def _http(project, service, monkeypatch, handler=server.ZScopeHandler):
    feedback = ReportFeedbackService(report_filename=str(project / "zscope_batch_report.json"))
    monkeypatch.setattr(server, "_report_feedback_service", feedback)
    monkeypatch.setattr(
        server,
        "_scan_jobs_http_service",
        ScanJobsHttpService(
            project / "zscope.yaml",
            feedback,
            engine=service,
        ),
    )
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = Thread(target=httpd.serve_forever, daemon=True)
    thread.start()

    def get(path):
        with urlopen(f"http://127.0.0.1:{httpd.server_port}{path}", timeout=10) as response:
            return json.load(response)

    return httpd, thread, get


def _last_event(caplog, name):
    prefix = f"[validation-queue] {name} "
    return json.loads(next(
        message[len(prefix):] for message in reversed(caplog.messages) if message.startswith(prefix)
    ))


def test_streaming_commit_timer_runs_while_waiting_for_prewarm(project_job, monkeypatch):
    from zscope.orchestration import parallel_analyzer as pa

    _, service, store, job_id, _ = project_job
    job = _running(store, job_id)
    blocked, release, prepared, committed = Event(), Event(), Event(), Event()
    now = 0.0
    batches = []

    def prewarm(scopes):
        batches.append(len(scopes))
        if len(batches) == 2:
            blocked.set()
            assert release.wait(8)

    def finish_sync(self, state, issues, *, fast):
        for issue in issues:
            issue.update(validation_status="validated", candidate_disposition="confirmed")
            state["issues"].append(issue)
            if issue["id"] == "issue-3":
                prepared.set()
        return issues, None

    original = ValidationRun.commit

    def commit(writer, results):
        original(writer, results)
        committed.set()

    run, token = _run_windows(monkeypatch, store, job, Counter(), count=5, prewarm=prewarm)
    monkeypatch.setattr(ValidationRunner, "_prepare_validation_group", finish_sync)
    monkeypatch.setattr(ValidationRun, "commit", commit)
    monkeypatch.setattr(pa, "time", SimpleNamespace(monotonic=lambda: now))
    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(run)
        try:
            assert blocked.wait(3) and prepared.wait(3)
            assert batches == [4, 1]
            now = 29.0
            assert not committed.wait(0.15)
            now = 30.0
            assert committed.wait(2), "coordinator stalled inside the prewarm iterator"
            assert not release.is_set()
            progress = service.detail(job_id).payload["validation_progress"]
            assert (progress["completed"], progress["pending"]) == (4, 1)
        finally:
            token.cancel("stop with second batch still blocked")
            release.set()
        assert isinstance(future.result(timeout=5)[0], WorkDefer)
    progress = service.detail(job_id).payload["validation_progress"]
    assert (progress["state"], progress["completed"], progress["pending"]) == ("interrupted", 4, 1)


def test_resume_committed_window_and_serve_partial_results(project_job, monkeypatch, caplog):
    caplog.set_level("INFO", logger="zscope.orchestration.parallel_analyzer")
    project, service, store, job_id, mcp = project_job
    first = _running(store, job_id)
    calls = Counter()
    run, token = _run_windows(monkeypatch, store, first, calls)
    committed, release = Event(), Event()
    original = ValidationRun.commit

    def commit_window(writer, results):
        original(writer, results)
        if writer.run_id == first["run_id"]:
            committed.set()
            assert release.wait(15)
            token.cancel("test stopped after first window")

    monkeypatch.setattr(ValidationRun, "commit", commit_window)
    httpd, thread, get = _http(project, service, monkeypatch)
    try:
        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(run)
            try:
                assert committed.wait(8), future.result(timeout=2)[0]
                status = mcp("zscope.scan.status", job_id=job_id)
                progress = status["validation_progress"]
                assert status["data"]["job"]["progress"]["unit"] == "validation_obligations"
                limits = progress["streaming_limits"]
                assert limits["commit_every_scopes"] == 32
                assert limits["commit_interval_seconds"] == 30
                assert limits["max_active_scopes"] == 1
                assert limits["max_active_obligations"] == 4
                assert isinstance(limits["under_memory_pressure"], bool)
                assert (progress["total"], progress["completed"], progress["pending"]) == (
                    35,
                    32,
                    3,
                )
                assert (
                    progress["validated"],
                    progress["needs_review"],
                    progress["suppressed"],
                ) == (15, 16, 1)
                page = mcp(
                    "findings.list",
                    job_id=job_id,
                    path_prefix="src",
                    validation_status="needs_review",
                )
                assert page["partial"] and page["filtered_total"] == 16
                key = page["findings"][0]["issue_id"]
                detail = mcp("findings.detail", job_id=job_id, issue_id=key)
                assert detail["partial"] and "Controlled decision" in detail["markdown"]
                folded = mcp("findings.list", job_id=job_id, view="suppressed")
                assert mcp(
                    "findings.detail", job_id=job_id, issue_id=folded["findings"][0]["issue_id"]
                )["partial"]
                result = mcp("scan.result", job_id=job_id)["data"]
                assert (
                    result["partial"]
                    and not result["report_available"]
                    and result["report_id"] is None
                )
                for name, args in [
                    (
                        "feedback",
                        {
                            "items": [
                                {
                                    "issue_id": key,
                                    "validation_status": "validated",
                                    "user_rebuttal": "example",
                                }
                            ]
                        },
                    ),
                    (
                        "business_review",
                        {
                            "report_id": page["report_id"],
                            "issue_id": key,
                            "context_revision": "rev",
                            "answers": [],
                        },
                    ),
                    (
                        "disposition",
                        {
                            "report_id": page["report_id"],
                            "issue_id": key,
                            "action": "followup",
                            "base_revision": 0,
                            "base_context_revision": "rev",
                        },
                    ),
                ]:
                    with pytest.raises(ValueError, match="请待验证完成生成正式报告"):
                        mcp(f"findings.{name}", job_id=job_id, **args)
                assert get(f"/api/jobs/detail?job_id={job_id}")["validation_progress"] == progress
                assert get("/api/jobs")["jobs"][0]["validation_progress"] == progress
                assert get(f"/api/jobs/result?job_id={job_id}")["validation_progress"] == progress
                assert get(f"/api/findings?job_id={job_id}")["partial"]
                assert (
                    "Controlled decision"
                    in get(f"/api/issue_report?job_id={job_id}&issue_id={key}")["markdown"]
                )
            finally:
                release.set()
            assert isinstance(future.result(timeout=15)[0], WorkDefer)
        assert len(calls) == 32
        path = project / ".zscope" / "jobs" / job_id / FILENAME
        with sqlite3.connect(path) as connection:
            assert connection.execute("PRAGMA journal_mode").fetchone() == ("wal",)
            assert connection.execute(
                "SELECT state, pending_obligations FROM validation_progress"
            ).fetchone() == ("interrupted", 3)
        stopped = _update(store, job_id, status="cancelled")
        paused = get(f"/api/findings?job_id={job_id}")
        assert paused["partial"] and paused["validation_progress"]["state"] == "interrupted"

        resumed = service.resume(
            job_id, base_revision=stopped["revision"], request_id="validation-resume"
        )
        assert resumed.status_code == 202
        current = _running(store, job_id)
        assert current["input_revision"] == first["input_revision"]
        run, _ = _run_windows(monkeypatch, store, current, calls)
        outcome, final_state, ledger = run()
        assert isinstance(outcome, WorkComplete)
        assert calls == {f"issue-{index}": 1 for index in range(35)}
        assert final_state["validator_api_call_count"] == 35
        assert final_state["validator_turn_distribution"] == {"2": 35}
        assert final_state["total_cumulative_total_tokens"] == 385
        summary = _last_event(caplog, "resume_summary")
        assert summary["previous_results"] == summary["matched_results"] == 32
        assert summary["planned_members"] == 35
        assert summary["skip_reasons"] == {"missing_members": 3}
        timing = _last_event(caplog, "window_timing")
        assert timing["window"] == 2
        assert timing["outstanding_scopes"] == timing["items"] == 3
        assert timing["prep_s"] >= 0 and timing["wave1_s"] > 0 and timing["wave2_s"] == 0
        assert timing["commit_s"] > 0 and timing["gc_s"] >= 0
        assert all(record.disposition for record in ledger.records())

        final_views = build_report_views(
            final_state["issues"],
            final_state["observations"],
            canonical_projection=True,
            suppressed=final_state["suppressed"],
        )
        final_path = Path(current["run_dir"]) / "report.snapshot.json"
        final_path.write_text(
            json.dumps({"schema_version": 2, "report_views": final_views}), encoding="utf-8"
        )
        _update(
            store,
            job_id,
            status="completed",
            report_json={
                "available": True,
                "path": str(final_path),
                "report_id": hashlib.sha256(final_path.read_bytes()).hexdigest(),
            },
        )
        for path in ("/api/jobs/result", "/api/findings"):
            report = get(f"{path}?job_id={job_id}")
            assert not report["partial"]
            progress = report["validation_progress"]
            assert (progress["state"], progress["resumed"], progress["pending"]) == (
                "completed",
                32,
                0,
            )
        assert mcp("scan.result", job_id=job_id)["data"]["report_available"]

        baseline = start_job(service, request_id="uninterrupted", scan_depth="balanced")["job_id"]
        baseline_run, _ = _run_windows(monkeypatch, store, _running(store, baseline), Counter())
        outcome, expected, _ = baseline_run()
        assert isinstance(outcome, WorkComplete)
        assert final_views == build_report_views(
            expected["issues"],
            expected["observations"],
            canonical_projection=True,
            suppressed=expected["suppressed"],
        )
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


@pytest.mark.parametrize("changed", ["source", "semantics", "model"])
def test_resume_revalidates_when_frozen_binding_changes(project_job, monkeypatch, changed, caplog):
    caplog.set_level("INFO", logger="zscope.orchestration.parallel_analyzer")
    project, service, store, job_id, _mcp = project_job
    first = _running(store, job_id)
    calls = Counter()
    run, _ = _run_windows(monkeypatch, store, first, calls, count=1)
    assert isinstance(run()[0], WorkComplete)
    stopped = _update(store, job_id, status="failed")
    if changed == "source":
        (project / "src" / "main.c").write_text("int main(void) { return 1; }\n", encoding="utf-8")
    assert (
        service.resume(job_id, base_revision=stopped["revision"], request_id="changed").status_code
        == 202
    )
    current = _running(store, job_id)
    run, _ = _run_windows(
        monkeypatch,
        store,
        current,
        calls,
        count=1,
        model="model-v2" if changed == "model" else "model-v1",
        semantics="sem-v2" if changed == "semantics" else "sem-v1",
    )
    assert isinstance(run()[0], WorkComplete)
    assert calls == {"issue-0": 2}
    assert service.detail(job_id).payload["validation_progress"]["resumed"] == 0
    summary = _last_event(caplog, "resume_summary")
    if changed == "source":
        assert summary["previous_results"] == 0
        events, _ = store.list_events(job_id, after_seq=0, limit=50)
        assert any(event["kind"] == "input_revoked" for event in events)
    elif changed == "model":
        assert summary["skip_reasons"] == {"changed_model_identity": 1}
    else:
        # This test double only supplied the aggregate digest.
        assert summary["skip_reasons"] == {"legacy_digest_unavailable": 1}


def _publish_report(project, store, current, views):
    # A real job binds a separate immutable copy of the editable project report.
    snapshot = Path(current["run_dir"]) / "report.snapshot.json"
    snapshot.parent.mkdir(parents=True, exist_ok=True)
    snapshot.write_text(
        json.dumps({"schema_version": 2, "report_views": views}), encoding="utf-8"
    )
    (project / "zscope_batch_report.json").write_bytes(snapshot.read_bytes())
    _update(
        store,
        current["job_id"],
        status="completed",
        report_json={
            "available": True,
            "path": str(snapshot),
            "report_id": hashlib.sha256(snapshot.read_bytes()).hexdigest(),
        },
    )


def test_completed_job_suppressed_evidence_is_readable_but_not_exported(project_job, monkeypatch):
    project, service, store, job_id, mcp = project_job
    folded = {
        **_issue(2),
        "candidate_disposition": "suppressed_by_review_memory",
        "validation_status": "rejected",
        "validation_reasoning": "Folded evidence for this job.",
    }
    _publish_report(
        project, store, _running(store, job_id), build_report_views([], [], suppressed=[folded])
    )
    listing = mcp("findings.list", job_id=job_id, view="suppressed")
    key = listing["findings"][0]["issue_id"]
    detail = mcp("findings.detail", job_id=job_id, issue_id=key)
    assert not detail["partial"] and folded["validation_reasoning"] in detail["markdown"]
    httpd, thread, get = _http(project, service, monkeypatch)
    try:
        for suffix in (f"&job_id={job_id}", ""):
            data = get(f"/api/issue_report?issue_id={key}{suffix}")
            assert folded["validation_reasoning"] in data["markdown"]
            assert not data["business_review"]["available"]
        # A detail read must not broaden the cached offline review catalog.
        reviews = ReportReviewService(server._report_feedback_service)
        assert key not in reviews.catalog()[2]
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


@pytest.mark.parametrize("scenario", ["return_to_project", "save_one_draft"])
def test_web_browser_shows_live_findings_then_switches_to_report(project_job, monkeypatch, scenario):
    if not os.environ.get("ZSCOPE_UI_PLAYWRIGHT_MODULE"):
        pytest.skip("Set ZSCOPE_UI_PLAYWRIGHT_MODULE for the shipped dashboard browser check")
    project, service, store, job_id, _mcp = project_job
    current = _running(store, job_id)
    run, _ = _run_windows(monkeypatch, store, current, Counter(), count=3)
    outcome, state, _ = run()
    assert isinstance(outcome, WorkComplete)

    class TestHandler(server.ZScopeHandler):
        def do_POST(self):
            if self.path != "/__test_publish":
                return super().do_POST()
            _publish_report(
                project,
                store,
                current,
                build_report_views(
                    state["issues"],
                    state["observations"],
                    canonical_projection=True,
                    suppressed=state["suppressed"],
                ),
            )
            self._send_json({"success": True})

    httpd, thread, _ = _http(project, service, monkeypatch, handler=TestHandler)
    try:
        result = subprocess.run(
            [
                "node",
                "-e",
                """
                const assert = require('node:assert/strict');
                const {chromium} = require(process.env.ZSCOPE_UI_PLAYWRIGHT_MODULE);
                (async () => {
                    const browser = await chromium.launch({executablePath: process.env.ZSCOPE_UI_CHROMIUM});
                    try {
                        const page = await browser.newPage({viewport: {width: 1280, height: 900}});
                        page.setDefaultTimeout(12000);
                        const errors = [];
                        page.on('pageerror', error => errors.push(error.message));
                        const base = process.env.VALIDATION_TEST_URL;
                        await page.goto(base + '/#tab=jobs&job=' + process.env.VALIDATION_TEST_JOB);
                        for (const text of ['已折叠 1', '已合并 0', '其他终态 0']) {
                            await page.getByText(text, {exact: true}).filter({visible: true}).first().waitFor();
                        }
                        await page.getByText(/每完成 32 组或每隔 30 秒保存一次.*最多同时处理 1 组.*合计上限为 4 项/).waitFor();
                        await page.getByRole('button', {name: '查看已验出问题'}).filter({visible: true}).first().click();
                        const banner = page.getByText('当前为实时部分结果', {exact: false});
                        await banner.waitFor();
                        assert.equal(await page.getByRole('button', {name: '保存全部复核草稿'}).isDisabled(), true);
                        const reason = page.locator('.markdown-report').getByText('Controlled decision with complete evidence.', {exact: false}).first();
                        await reason.waitFor({state: 'attached'});
                        const evidence = reason.locator('xpath=ancestor::details[1]');
                        if (await evidence.count() && (await evidence.getAttribute('open')) === null) {
                            await evidence.locator('summary').first().click();
                        }
                        await reason.waitFor();
                        const back = page.getByRole('button', {name: '返回项目报告'});
                        if (process.env.VALIDATION_TEST_SCENARIO === 'return_to_project') {
                            await back.click();
                            await back.waitFor({state: 'hidden'});
                            await page.waitForFunction(() => !location.hash.includes('job='));
                            assert.deepEqual(errors, []);
                            return;
                        }
                        assert.equal((await page.request.post(base + '/__test_publish')).status(), 200);
                        await banner.waitFor({state: 'hidden'});
                        await page.locator('button:not([disabled])').filter({hasText: '保存全部复核草稿'}).waitFor();
                        const review = page.locator('.ui-detail-tabs button').filter({hasText: '复核与处置'});
                        const note = page.getByLabel('人工反驳 / 复核说明');
                        const other = page.locator('.ui-finding-card[aria-pressed=false]').first();
                        await review.click();
                        await note.fill('first pending review');
                        await other.click();
                        await review.click();
                        await note.fill('second saved review');
                        const save = () => page.waitForResponse(r => r.url().includes('/api/save_findings'));
                        const detail = () => page.waitForResponse(r => r.url().includes('/api/issue_report?'));
                        const saved = save();
                        const reloaded = detail();
                        await page.getByRole('button', {name: '保存复核', exact: true}).click();
                        assert.equal((await (await saved).json()).success, true);
                        assert.equal(new URL((await reloaded).url()).searchParams.has('job_id'), false);
                        assert.equal(new URLSearchParams(page.url().split('#')[1]).has('job'), false);
                        const refreshed = detail();
                        await page.getByRole('button', {name: '刷新', exact: true}).first().click();
                        await refreshed;
                        await other.click();
                        await review.click();
                        assert.equal(await note.inputValue(), 'first pending review');
                        const allSaved = save();
                        await page.getByRole('button', {name: '保存全部复核草稿'}).click();
                        const response = await allSaved;
                        assert.equal((await response.json()).success, true);
                        assert.deepEqual(response.request().postDataJSON().issues.map(i => i.user_rebuttal).sort(),
                            ['first pending review', 'second saved review']);
                        assert.deepEqual(errors, []);
                    } finally {
                        await browser.close();
                    }
                })().catch(error => { console.error(error); process.exitCode = 1; });
            """,
            ],
            env={
                **os.environ,
                "VALIDATION_TEST_URL": f"http://127.0.0.1:{httpd.server_port}",
                "VALIDATION_TEST_JOB": job_id,
                "VALIDATION_TEST_SCENARIO": scenario,
            },
            capture_output=True,
            text=True,
            timeout=50,
        )
        assert result.returncode == 0, result.stdout + result.stderr
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def test_empty_validation_file_from_killed_attempt_is_initialized(project_job, monkeypatch):
    project, service, store, job_id, _mcp = project_job
    path = project / ".zscope" / "jobs" / job_id / FILENAME
    path.touch()
    run, _ = _run_windows(monkeypatch, store, _running(store, job_id), Counter(), count=1)
    assert isinstance(run()[0], WorkComplete)
    assert service.detail(job_id).payload["validation_progress"]["completed"] == 1


def test_resume_matches_when_occurrence_and_member_arrival_order_varies(project_job, monkeypatch, caplog):
    caplog.set_level("INFO", logger="zscope.orchestration.parallel_analyzer")
    """Multi-occurrence and multi-obligation scopes must still resume when thread arrival order differs."""
    _project, service, store, job_id, _mcp = project_job
    first = _running(store, job_id)
    calls = Counter()

    def build_scoped_run(job, *, reverse_order: bool, extra_occ: bool = False):
        token = CancellationToken()
        analyzer = object.__new__(ParallelAnalyzer)
        analyzer.base_config = SimpleNamespace(
            scan=SimpleNamespace(depth="balanced"), project=SimpleNamespace(language="c_cpp")
        )
        analyzer._cancellation_token = token
        analyzer._validation_semantics_snapshots = {}
        analyzer._validation_semantics_receipts = {}
        analyzer._validation_semantics_fact_receipts = {}
        analyzer._validation_contracts_by_build = {}
        analyzer._prepare_validation_semantic_window = lambda scopes: None
        analyzer._require_validation_window_current = lambda scopes: None
        analyzer.require_current_instance_inputs = lambda: None
        ledger = CandidateLedger(project_id="project", revision="test")
        row_a = _issue(0)
        row_a["occurrence_uids"] = (
            ["OCC_b", "OCC_a"] if not reverse_order else ["OCC_a", "OCC_b"]
        )
        if extra_occ:
            row_a["occurrence_uids"].append("OCC_c")
        row_b = _issue(1)
        row_b["occurrence_uids"] = (
            ["OCC_z", "OCC_x", "OCC_y"] if not reverse_order else ["OCC_y", "OCC_z", "OCC_x"]
        )
        issues = [row_a, row_b] if not reverse_order else [row_b, row_a]
        for row in issues:
            ledger.restore_review_candidate(row)
        ledger.freeze()
        analyzer._candidate_ledger = ledger
        scope = InstanceScope("build", "usr-shared", "scope-shared")
        groups = [(scope, issues)]
        state = {"issues": [], "observations": [], "notes": [], "candidate_ledger": ledger}

        def build_helper(target_scope):
            runner = object.__new__(ValidationRunner)
            runner.config = analyzer.base_config
            runner._instance_scope = target_scope
            runner.checkpoint_model_identity = lambda: "model-v1"
            return SimpleNamespace(
                _instance_semantics_snapshot=SimpleNamespace(scope=target_scope, digest="sem-v1"),
                validation_runner=runner,
                _require_instance_semantics_current=lambda: None,
            )

        def execute(item, **kwargs):
            calls[item.raw_issue["id"]] += 1
            return _ValidationWorkerResult(
                item.index,
                item.raw_issue,
                item.issue_func,
                True,
                metadata={"validator_api_call_count": 1, "cumulative_total_tokens": 5},
            )

        def apply_result(runner, current, result):
            issue = result.raw_issue
            issue.update(
                validation_status="validated",
                candidate_disposition="confirmed",
                validation_reasoning="Order-independent validation result.",
                validator_pass_history=[{"pass": "initial", "verdict": "validated"}],
            )
            current.setdefault("issues", []).append(issue)
            runner._update_candidate_ledger(current, issue)
            runner._accumulate_token_metadata(current, result.metadata)
            current["_validation_checkpoint_stats"][id(issue)] = result.metadata

        monkeypatch.setattr(
            ValidationRunner,
            "_prepare_validation_group",
            lambda self, st, grp, fast: (
                grp,
                [_PreparedValidation(idx, item, item["function"], "", {}) for idx, item in enumerate(grp)],
            ),
        )
        monkeypatch.setattr(
            ValidationRunner, "_assign_v3_investigation_budget", lambda self, prepared: prepared
        )
        monkeypatch.setattr(
            ValidationRunner, "_validate_with_deadline", lambda self, item, **kw: execute(item, **kw)
        )
        monkeypatch.setattr(ValidationRunner, "_finish_validation_group", lambda *args: None)
        monkeypatch.setattr(ValidationRunner, "_apply_validation_worker_result", apply_result)
        analyzer._instance_validation_helper = build_helper

        def validate_queue():
            analyzer._run_instance_validation_windows(
                state,
                groups,
                validator_workers=1,
                started=time.monotonic(),
                total_obligations=len(issues),
            )
            analyzer._global_validation_state = state

        analyzer._run_scan_validation_queue = validate_queue
        binding = {key: job[key] for key in ("job_id", "run_id", "owner_token", "input_revision")}
        hook = JobWindowHook(store.db_path, **binding, run_dir=job["run_dir"])
        handler = InstanceWorkHandlers(
            plan=None,
            analyzer=analyzer,
            run_dir=job["run_dir"],
            store_path=store.db_path,
            hook=hook,
            **binding,
        )
        batch = SimpleNamespace(
            instances=[],
            settled_instances=set(),
            restored_instances=set(),
            executed_instances=set(),
            admission_lock=RLock(),
            validation_state="NOT_STARTED",
        )
        handler._ensure_batch = lambda: batch
        work = ClaimedWork(1, WORK_KIND_VALIDATION, "", None, {}, 0, 1, 0, None, None, token)

        def run():
            with ScanScheduler(
                entry_workers=1, validator_workers=1, investigator_workers=1
            ) as scheduler:
                analyzer._scheduler = scheduler
                return handler.handle_validation(work), state

        return run

    assert isinstance(build_scoped_run(first, reverse_order=False)()[0], WorkComplete)
    assert calls == {"issue-0": 1, "issue-1": 1}

    # Resume with reversed issue order AND reversed occurrence_uids -> must restore both (0 extra LLM calls)
    stopped = _update(store, job_id, status="cancelled")
    assert (
        service.resume(job_id, base_revision=stopped["revision"], request_id="order-perm").status_code
        == 202
    )
    second = _running(store, job_id)
    assert isinstance(build_scoped_run(second, reverse_order=True)()[0], WorkComplete)
    assert calls == {"issue-0": 1, "issue-1": 1}
    assert service.detail(job_id).payload["validation_progress"]["resumed"] == 2

    # Adding a genuinely new occurrence UID must still fail closed and re-validate both members
    stopped2 = _update(store, job_id, status="cancelled")
    assert (
        service.resume(job_id, base_revision=stopped2["revision"], request_id="occ-added").status_code
        == 202
    )
    third = _running(store, job_id)
    assert isinstance(build_scoped_run(third, reverse_order=True, extra_occ=True)()[0], WorkComplete)
    assert calls == {"issue-0": 2, "issue-1": 2}
    assert _last_event(caplog, "resume_summary")["skip_reasons"] == {"changed_members": 2}
    assert service.detail(job_id).payload["validation_progress"]["resumed"] == 0


def test_resume_refuses_batch_db_when_indexer_unavailable(project_job, monkeypatch):
    project, service, store, job_id, _mcp = project_job
    config_path = project / "zscope.yaml"
    config_path.write_text(
        config_path.read_text(encoding="utf-8").replace("backend: regex", "backend: clang", 1),
        encoding="utf-8",
    )
    db_path = project / ".zscope" / "knowledge" / "code_knowledge.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as connection:
        connection.execute("CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT)")
        connection.execute(
            "INSERT INTO metadata (key, value) VALUES ('clang_fact_frontend', 'batch')"
        )
    first = _running(store, job_id)
    stopped = _update(store, job_id, status="failed")
    monkeypatch.setattr(
        "zscope.retrieval.clang_batch.probe_indexer",
        lambda _cmd: (None, "missing"),
    )
    response = service.resume(
        job_id, base_revision=stopped["revision"], request_id="missing-indexer-resume"
    )
    assert response.status_code == 409
    assert response.payload["code"] == "batch_indexer_unavailable"
    assert store.get_job(job_id)["run_id"] == first["run_id"]


def test_resume_reuses_completed_validations_across_config_only_input_revision_change(
    project_job, monkeypatch, caplog
):
    caplog.set_level("INFO", logger="zscope.orchestration.parallel_analyzer")
    project, service, store, job_id, _mcp = project_job
    first = _running(store, job_id)
    calls = Counter()
    run1, _ = _run_windows(monkeypatch, store, first, calls, count=3)
    assert isinstance(run1()[0], WorkComplete)
    assert calls == {"issue-0": 1, "issue-1": 1, "issue-2": 1}
    stopped = _update(store, job_id, status="cancelled")

    config_path = project / "zscope.yaml"
    config_path.write_text(
        config_path.read_text(encoding="utf-8") + "\n# config-only change\n",
        encoding="utf-8",
    )
    resumed = service.resume(
        job_id, base_revision=stopped["revision"], request_id="config-only-resume"
    )
    assert resumed.status_code == 202
    second = _running(store, job_id)
    assert second["input_revision"] != first["input_revision"]
    events, _ = store.list_events(job_id, after_seq=0, limit=50)
    assert any(event["kind"] == "input_revoked" for event in events)

    run2, _ = _run_windows(monkeypatch, store, second, calls, count=3)
    assert isinstance(run2()[0], WorkComplete)
    assert calls == {"issue-0": 1, "issue-1": 1, "issue-2": 1}
    summary = _last_event(caplog, "resume_summary")
    assert summary["previous_results"] == 3
    assert summary["matched_results"] == 3
    assert summary["cross_revision_matched"] == 3
    assert service.detail(job_id).payload["validation_progress"]["resumed"] == 3

    path = project / ".zscope" / "jobs" / job_id / FILENAME
    with sqlite3.connect(path) as connection:
        counts = dict(
            connection.execute(
                "SELECT input_revision, COUNT(*) FROM validation_results GROUP BY input_revision"
            ).fetchall()
        )
    assert counts == {first["input_revision"]: 3, second["input_revision"]: 3}


def test_gap_report_annotates_lsp_frontend_when_compile_commands_present(tmp_path):
    from zscope.orchestration.entry_instances import EntryInstancePlan
    from zscope.orchestration.scan_session import ScanSessionRunner
    from zscope.reporting.schema import exit_code_for_report

    db_path = tmp_path / ".zscope_knowledge" / "code_knowledge.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as connection:
        connection.execute("CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT)")
        connection.execute(
            "INSERT INTO metadata (key, value) VALUES ('clang_fact_frontend', 'lsp')"
        )
    runner = object.__new__(ScanSessionRunner)
    runner.config = SimpleNamespace(
        indexing=SimpleNamespace(knowledge_db_path=".zscope_knowledge/code_knowledge.db"),
        project=SimpleNamespace(
            project_root=tmp_path,
            compile_commands_path=tmp_path / "compile_commands.json",
        ),
    )
    runner.task_id = None
    runner.task_slug = None
    plan = EntryInstancePlan(status="unavailable", reasons=["compilation_instances_unavailable"])
    report = runner._write_instance_gap_report({"entry_instance_plan": plan})
    assert report["completeness"] == "incomplete"
    assert exit_code_for_report(report) == 2
    execution = report["metadata"]["instance_execution"]
    assert execution["clang_fact_frontend"] == "lsp"
    assert execution["compile_commands_configured"] is True
    assert "LSP frontend" in execution["hint"]
    markdown = runner._instance_gap_markdown(report)
    assert "clang_fact_frontend: lsp" in markdown
    assert "LSP frontend" in markdown
