"""Durable validation accounting survives retries and interrupted publication."""

from contextlib import contextmanager, nullcontext
from dataclasses import replace
import json
import multiprocessing
import os
import sqlite3

import pytest

from test_scan_jobs import create_row
from zscope.orchestration.jobs.service import ScanJobService
from zscope.orchestration.jobs.store import JobStore
from zscope.orchestration.validation_store import (
    ValidationKey,
    ValidationResult,
    ValidationRun,
    read_validation_snapshot,
)
from zscope.reporting.job_result_projection import project_live_validation_result


def result(uid="one", *, status="validated", disposition=None, bucket="issues", **kwargs):
    return ValidationResult(
        ValidationKey(uid, "build", "evidence", "decision", "context", "semantics", "fp0", "model"),
        {
            "id": uid,
            "obligation_uid": uid,
            "validation_status": status,
            "candidate_disposition": disposition or status,
            "severity": "high",
            "file": "main.c",
            "line": 1,
        },
        {},
        bucket,
        **kwargs,
    )


def writer(root, *, run_id="run_test", report=None, fence=nullcontext):
    (root / "job_test").mkdir(parents=True, exist_ok=True)
    return ValidationRun(
        root,
        job_id="job_test",
        run_id=run_id,
        input_revision="fp0",
        fence=fence,
        report_progress=report or (lambda _: None),
    )


def snapshot(root, run_id="run_test"):
    return read_validation_snapshot(
        root,
        {"job_id": "job_test", "run_id": run_id, "input_revision": "fp0", "status": "running"},
        include_issues=True,
    )


def test_duplicate_commit_counts_each_key_once_and_aliases_separately(tmp_path):
    run = writer(tmp_path)
    run.start(5, [])
    rows = [
        result(),
        result("two", status="needs_review"),
        result("three", status="rejected"),
        result("four", bucket="suppressed"),
        result("five", status="validated", disposition="deduplicated_alias", bucket=""),
    ]
    run.commit(rows + [rows[0]])
    before = dict(run.progress)
    run.commit(rows)
    progress, visible = snapshot(tmp_path)
    assert progress["completed"] == 5
    assert progress["pending"] == 0
    assert len(visible) == 4
    for key in ("validated", "needs_review", "rejected", "suppressed", "deduplicated_alias"):
        assert progress[key] == before[key] == 1
    assert progress["resumed"] == 0
    assert progress["other"] == 0
    run.finish(drained=True)


def test_update_keeps_display_order_and_distinguishes_builds(tmp_path):
    run = writer(tmp_path)
    run.start(2, [])
    first = result(status="needs_review")
    other = replace(first, key=first.key._replace(build_context_id="other"))
    run.commit([first, other, result()])

    progress, visible = snapshot(tmp_path)
    assert progress["completed"] == 2
    assert progress["validated"] == progress["needs_review"] == 1
    assert [issue["validation_status"] for _, issue in visible] == ["validated", "needs_review"]
    assert {item.key.build_context_id: item.status for item in run.previous_results()["one"]} == {
        "build": "validated",
        "other": "needs_review",
    }


def test_compressed_results_mix_with_legacy_rows_and_restore_full_evidence(tmp_path):
    run = writer(tmp_path)
    run.start(2, [])
    small, large = result(), result("two")
    contracts = {"name": "示例", "data": ["a" * 160] * 400}
    child = {"semantic_contracts": contracts, "number": 2**90}
    large.issue.update(
        evidence_pack={"ast_cfg": [{"index": i} for i in range(1024)], **child},
        semantic_contracts=contracts,
    )
    large.stats["_related_results"] = [{"bucket": "observations", "issue": child}]
    run.commit([small, large])
    with sqlite3.connect(run.path) as conn:
        rows = conn.execute(
            "SELECT resolved_issue_json, stats_json FROM validation_results ORDER BY rowid"
        ).fetchall()
    assert json.loads(rows[0][0]) == small.issue and isinstance(rows[0][0], str)
    assert isinstance(rows[1][0], bytes) and isinstance(rows[1][1], bytes)
    assert len(rows[1][0]) < len(json.dumps(large.issue)) // 10
    expected = [("issues", small.issue), ("issues", large.issue), ("observations", child)]
    assert snapshot(tmp_path)[1] == expected
    restored = run.previous_results()
    assert restored == {"one": [small], "two": [large]}
    restarted = writer(tmp_path, run_id="later")
    restarted.start(2, [restored["one"][0], restored["two"][0]])
    assert snapshot(tmp_path, "later")[1] == expected
    assert restarted.previous_results() == restored


@pytest.mark.parametrize("column", ["resolved_issue_json", "stats_json"])
@pytest.mark.parametrize("damage", ["truncated", "trailing"])
def test_damaged_compressed_results_cannot_be_reused_or_published(tmp_path, column, damage):
    run = writer(tmp_path)
    run.start(2, [])
    large = result("bad")
    large.stats["data"] = large.issue["data"] = "text" * 5000
    run.commit([result(), large])
    with sqlite3.connect(run.path) as conn:
        original = conn.execute(
            f"SELECT {column} FROM validation_results WHERE obligation_uid='bad'"
        ).fetchone()[0]
        conn.execute(
            f"UPDATE validation_results SET {column}=? WHERE obligation_uid='bad'",
            (original[:12] if damage == "truncated" else original + b"extra",),
        )
    assert run.previous_results() == {"one": [result()]}
    assert snapshot(tmp_path) == (None, [])


def test_resumed_source_stays_stable_across_duplicate_commit(tmp_path):
    old = writer(tmp_path, run_id="old")
    old.start(2, [])
    old.commit([result()])
    run = writer(tmp_path)
    resumed = run.previous_results()["one"][0]
    run.start(2, [resumed, resumed])
    run.commit([resumed, result("two")])
    run.commit([resumed, result("two")])
    assert run.progress["completed"] == 2
    assert run.progress["resumed"] == 1
    with sqlite3.connect(run.path) as connection:
        rows = connection.execute(
            "SELECT obligation_uid, producer_run_id, resumed_run_id FROM validation_results ORDER BY obligation_uid"
        ).fetchall()
    assert rows == [("one", "old", "run_test"), ("two", "run_test", "")]


def test_other_terminal_states_remain_distinct_and_are_counted_once(tmp_path, caplog):
    run = writer(tmp_path)
    run.start(4, [])
    rows = [
        result(),
        result("failed", status="engine_failed", bucket="observations"),
        result("shadow", status="shadow", disposition="shadow_observation", bucket=""),
        result("alias", status="deduplicated_alias", bucket=""),
    ]
    with caplog.at_level("INFO", logger="zscope.orchestration.validation_store"):
        run.commit(rows)
        run.commit(rows)
    progress, visible = snapshot(tmp_path)
    assert progress["completed"] == 4
    assert progress["validated"] == progress["deduplicated_alias"] == 1
    assert progress["other"] == 2
    assert progress["needs_review"] == 0
    assert {issue["validation_status"] for _, issue in visible} == {"validated", "engine_failed"}
    assert "suppressed=0 deduplicated_alias=1 other=2" in caplog.text
    restarted = writer(tmp_path, run_id="next")
    resumed = [row for group in restarted.previous_results().values() for row in group]
    restarted.start(4, resumed)
    assert restarted.progress["resumed"] == 4
    assert restarted.progress["other"] == 2
    restarted.commit(resumed)
    assert restarted.progress["other"] == 2


def test_live_report_summary_includes_alias_and_other_counts(tmp_path):
    from types import SimpleNamespace

    run = writer(tmp_path)
    run.start(2, [])
    run.commit(
        [
            result("alias", status="deduplicated_alias", bucket=""),
            result("failed", status="engine_failed", bucket="observations"),
        ]
    )
    binding = {
        "job_id": "job_test",
        "run_id": "run_test",
        "input_revision": "fp0",
        "status": "running",
    }
    service = SimpleNamespace(
        config_path=tmp_path / "zscope.yaml",
        validation_snapshot=lambda job, **kwargs: read_validation_snapshot(tmp_path, job, **kwargs),
    )
    payload = project_live_validation_result(
        service, binding, view="with_needs_review", full_report=True
    )
    assert payload["validation_progress"]["deduplicated_alias"] == 1
    assert payload["validation_progress"]["other"] == 1
    assert payload["findings"]["report"]["summary"] == {
        "validated": 0,
        "needs_review": 0,
        "rejected": 0,
        "suppressed": 0,
        "deduplicated_alias": 1,
        "other": 1,
    }


def test_transaction_failure_rolls_back_results_and_progress(tmp_path):
    run = writer(tmp_path)
    run.start(2, [])
    run.commit([result()])
    before = dict(run.progress)
    with sqlite3.connect(run.path) as connection:
        connection.execute("""CREATE TRIGGER fail_progress BEFORE INSERT ON validation_progress
               BEGIN SELECT RAISE(ABORT, 'injected progress failure'); END""")
    with pytest.raises(sqlite3.IntegrityError, match="injected progress failure"):
        run.commit([result("two")])
    assert run.progress == before
    progress, visible = snapshot(tmp_path)
    assert progress["completed"] == 1
    assert [issue["obligation_uid"] for _, issue in visible] == ["one"]


def test_over_total_and_wrong_input_never_publish_results(tmp_path):
    run = writer(tmp_path)
    run.start(1, [])
    with pytest.raises(ValueError, match="exceeds_total"):
        run.commit([result(), result("two")])
    item = result()
    item.key = item.key._replace(input_revision="other")
    with pytest.raises(ValueError, match="input_revision_mismatch"):
        run.commit([item])
    progress, visible = snapshot(tmp_path)
    assert progress["completed"] == 0
    assert visible == []


def test_durable_results_survive_jobs_projection_failure(tmp_path):
    store = JobStore(tmp_path / "jobs.db")
    store.initialize()
    create_row(store, status="running")

    def failed_projection(_):
        raise RuntimeError("injected jobs projection failure")

    run = writer(tmp_path)
    run.start(1, [])
    run._report_progress = failed_projection
    with pytest.raises(RuntimeError, match="jobs projection"):
        run.commit([result()])
    assert store.get_job("job_test")["progress_json"] == {}
    service = ScanJobService(tmp_path / "zscope.yaml", store_root=tmp_path, spawn_owner=False)
    projected = service._serialize_job(store.get_job("job_test"))
    assert projected["validation_progress"]["completed"] == 1
    assert projected["progress"]["completed"] == 1
    run._report_progress = lambda _: None
    run.commit([result()])
    assert run.progress["completed"] == 1
    restarted = writer(tmp_path, run_id="next")
    restarted.start(1, restarted.previous_results()["one"])
    assert restarted.progress["completed"] == restarted.progress["resumed"] == 1


def _exit_at_commit(root, committed):
    """Only runs in a temporary child. Skip normal cleanup at the commit boundary."""
    run = writer(root)
    run.start(2, [])
    run.commit([result("one")])
    write = run._write

    @contextmanager
    def interrupted_write(**kwargs):
        with write(**kwargs) as connection:
            yield connection
            if not committed:
                os._exit(71)

    run._write = interrupted_write
    run._report_progress = lambda _: os._exit(72)
    run.commit([result("two")])


@pytest.mark.parametrize("committed", [False, True])
def test_abrupt_exit_keeps_only_committed_results_and_progress(tmp_path, committed):
    child = multiprocessing.get_context("spawn").Process(
        target=_exit_at_commit, args=(tmp_path, committed)
    )
    child.start()
    child.join(30)
    if child.is_alive():
        child.terminate()
        child.join()
        pytest.fail("test writer did not exit")
    assert child.exitcode == (72 if committed else 71)
    progress, visible = snapshot(tmp_path)
    expected = 2 if committed else 1
    assert progress["completed"] == progress["validated"] == len(visible) == expected
    restarted = writer(tmp_path, run_id="next")
    history = restarted.previous_results()
    resumed = [row for versions in history.values() for row in versions]
    restarted.start(2, resumed)
    assert restarted.progress["resumed"] == expected
    assert restarted.progress["pending"] == 2 - expected


def test_diagnostics_are_optional_hashes_and_do_not_change_identity(tmp_path):
    run = writer(tmp_path)
    run.start(1, [])
    item = result(
        diagnostics={
            "effect_sha256": "a" * 64,
            "source_path": "/private/path",
            "bad_sha256": "text",
        }
    )
    run.commit([item])
    restored = run.previous_results()["one"][0]
    assert restored.diagnostics == {"effect_sha256": "a" * 64}
    assert restored.key == item.key
    run.commit([replace(item, diagnostics={"effect_sha256": "b" * 64})])
    assert run.progress["completed"] == 1
    assert run.previous_results()["one"][0].diagnostics == {"effect_sha256": "b" * 64}


@pytest.mark.parametrize("terminal", ["validated", "deduplicated_alias", "engine_failed"])
def test_old_database_can_be_read_then_migrated(tmp_path, terminal):
    alias = terminal == "deduplicated_alias"
    other = terminal == "engine_failed"
    run = writer(tmp_path, run_id="old")
    run.start(1, [])
    run.commit([result(status=terminal)])
    # Remove only newly added columns to recreate the original on-disk schema.
    with sqlite3.connect(run.path) as connection:
        for column in ("resumed_run_id", "diagnostics_json"):
            connection.execute(f"ALTER TABLE validation_results DROP COLUMN {column}")
        connection.execute("ALTER TABLE validation_progress DROP COLUMN deduplicated_alias_count")
        connection.execute("ALTER TABLE validation_progress DROP COLUMN streaming_limits_json")
    progress, _ = snapshot(tmp_path, "old")
    assert progress["completed"] == 1
    assert "streaming_limits" not in progress
    assert progress["deduplicated_alias"] == int(alias)
    assert progress["other"] == int(other)
    restarted = writer(tmp_path)
    previous = restarted.previous_results()["one"]
    assert previous[0].diagnostics == {}
    restarted.streaming_limits = {
        "commit_every_scopes": 5,
        "commit_interval_seconds": 7.5,
        "max_active_scopes": 8,
        "max_active_obligations": 16,
        "under_memory_pressure": False,
    }
    restarted.start(1, previous)
    assert snapshot(tmp_path)[0]["streaming_limits"] == restarted.streaming_limits
    restarted.streaming_limits.update(max_active_scopes=4, under_memory_pressure=True)
    restarted.commit(previous)
    assert snapshot(tmp_path)[0]["streaming_limits"] == restarted.streaming_limits
    assert restarted.progress["completed"] == restarted.progress["resumed"] == 1
    assert restarted.progress["deduplicated_alias"] == int(alias)
    assert restarted.progress["other"] == int(other)
    assert restarted.previous_results()["one"][0].diagnostics == {}


def test_aggregation_excludes_foreign_run_and_input_rows(tmp_path):
    run = writer(tmp_path)
    run.start(3, [])
    run.commit([result(), result("two"), result("three")])
    with sqlite3.connect(run.path) as connection:
        connection.execute(
            "UPDATE validation_results SET visible_run_id = 'old' WHERE obligation_uid = 'two'"
        )
        connection.execute(
            "UPDATE validation_results SET input_revision = 'other' WHERE obligation_uid = 'three'"
        )
    run.commit([])
    assert run.progress["completed"] == 1
    assert run.progress["pending"] == 2
