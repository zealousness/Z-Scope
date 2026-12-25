"""Real native sessions keep jobs.db writable while checking inputs and rendering."""

from pathlib import Path
import sqlite3

import pytest

from test_job_runtime_footprint_r34 import project
from test_scan_session_instances import _config, _read_report
from test_scan_session_jobs import JOB_ID, OWNER_TOKEN, _run_dir
from zscope.orchestration import scan_session
from zscope.orchestration.jobs import prevalidation_plan
from zscope.orchestration.jobs.models import JobError, utc_now_iso
from zscope.orchestration.parallel_analyzer import ParallelAnalyzer
from zscope.orchestration.scan_session import ScanSessionRunner
from zscope.retrieval.code_index import _JobRuntimeOutputs


def test_actual_report_and_input_checks_leave_the_heartbeat_writable(project, monkeypatch):
    root, store = project
    report = root / "zscope_batch_report_large_heartbeat.json"
    report.write_bytes(b'{"previous":true}')
    config = _config(root, single=False, entry_list=True)
    observed = set()
    held = set()

    def probe(stage):
        # Check every occurrence, including repeated checks inside a borrowed
        # transaction. Also do one real independent write per expensive phase.
        try:
            store._active_transaction_connection()
        except JobError as error:
            assert error.code == "store_transaction_unavailable"
        else:
            held.add(stage)
        if stage not in observed:
            assert store.heartbeat(
                JOB_ID, owner_token=OWNER_TOKEN, at=utc_now_iso(), busy_timeout_ms=200
            )
            observed.add(stage)

    def observe(module, method, stage):
        original = getattr(module, method)

        def measured(*args, **kwargs):
            probe(stage)
            return original(*args, **kwargs)

        monkeypatch.setattr(module, method, measured)

    observe(_JobRuntimeOutputs, "_namespace_current", "namespace")
    observe(_JobRuntimeOutputs, "require_current", "native")
    observe(ParallelAnalyzer, "generate_combined_markdown_report", "markdown")
    observe(scan_session, "write_report_atomic", "json")
    encoder = prevalidation_plan._stream_encode_prevalidation_plan

    def stage_plan(payload, *, staging_path):
        probe("plan")
        assert staging_path.parent == _run_dir(root) / prevalidation_plan.PREVALIDATION_ARTIFACT_DIR
        return encoder(payload, staging_path=staging_path)

    monkeypatch.setattr(prevalidation_plan, "_stream_encode_prevalidation_plan", stage_plan)
    original_backup = ScanSessionRunner._copy_job_batch_backup

    def backup(source, target, scope):
        with monkeypatch.context() as patch:
            copy = scan_session.shutil.copyfileobj

            def checked_copy(*args, **kwargs):
                probe("backup")
                return copy(*args, **kwargs)

            patch.setattr(scan_session.shutil, "copyfileobj", checked_copy)
            original_backup(source, target, scope)

    monkeypatch.setattr(ScanSessionRunner, "_copy_job_batch_backup", staticmethod(backup))
    published = set()
    expected = {
        report,
        report.with_suffix(".md"),
        report.with_suffix(".timings.json"),
        _run_dir(root) / "instance-report.md",
    }
    replace = scan_session.os.replace

    def publish(source, target, *args, **kwargs):
        if Path(target) in expected:
            assert store._active_transaction_connection().in_transaction
            with sqlite3.connect(store.db_path, timeout=0.01) as competing:
                with pytest.raises(sqlite3.OperationalError, match="locked"):
                    competing.execute("BEGIN IMMEDIATE")
            published.add(Path(target))
        return replace(source, target, *args, **kwargs)

    monkeypatch.setattr(scan_session.os, "replace", publish)
    ScanSessionRunner(config, task_id="large/heartbeat").run()
    assert observed == {"namespace", "native", "json", "markdown", "backup", "plan"}
    assert not held
    assert published == expected
    assert _read_report(report)["metadata"]["job"]["checkpointed"]
    assert all(path.stat().st_size for path in expected)
    backups = list((root / ".zscope" / "knowledge" / "backups").glob("zscope_batch_report_*.json"))
    assert [item.read_bytes() for item in backups] == [b'{"previous":true}']
    assert not list(root.rglob(".report-*"))
    assert not list(root.rglob(".plan-*.tmp"))
    assert not list(root.rglob(".bundle-*.tmp"))


def test_owner_change_during_encoding_keeps_every_previous_report(project, monkeypatch):
    root, store = project
    config = _config(root)
    previous = {
        root / f"report{task}{suffix}": f"old{task}{suffix}".encode()
        for task in ("", "_large_takeover")
        for suffix in (".json", ".md", ".timings.json")
    }
    for path, content in previous.items():
        path.write_bytes(content)
    write = scan_session.write_report_atomic
    encoded = []

    def takeover(path, report, **kwargs):
        result = write(path, report, **kwargs)
        assert Path(path).name.startswith(".report-")
        assert store.heartbeat(
            JOB_ID, owner_token=OWNER_TOKEN, at=utc_now_iso(), busy_timeout_ms=200
        )
        job = store.get_job(JOB_ID)
        store.update_job(
            JOB_ID, expected_revision=job["revision"], updates={"owner_token": "replacement"}
        )
        encoded.append(path)
        return result

    monkeypatch.setattr(scan_session, "write_report_atomic", takeover)
    with pytest.raises((JobError, ValueError)):
        ScanSessionRunner(config, task_id="large/takeover").run()
    assert len(encoded) == 1
    assert {path: path.read_bytes() for path in previous} == previous
    assert not list(root.rglob(".report-*"))
