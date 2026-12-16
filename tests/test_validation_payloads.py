"""Validation records kept in one SQLite snapshot, including shared large JSON values."""

from contextlib import closing
from copy import deepcopy
import json
import sqlite3

import pytest

from test_validation_progress_accounting import result, snapshot, writer
from zscope.orchestration import validation_payloads
from zscope.orchestration.validation_store import (
    ValidationProjectionCache,
    read_validation_snapshot,
)
from zscope.reporting.json_io import read_report, write_report_atomic
from zscope.reporting.shared_objects import SharedDict, SharedList


def example(key, *, text="文档" * 5000, build="a"):
    item = result(key)
    item.key = item.key._replace(build_context_id=build)
    contracts = [{"number": 2**84, "text": text, "extra": [False, None, 0]}]
    item.issue.update(
        build_context_id=build,
        semantic_contracts=contracts,
        evidence_pack={
            "before": 1,
            "ast_cfg": {"text": text},
            "semantic_contracts": contracts,
            "after": "0" * 64,
        },
        extra="0" * 64,
    )
    return item


def stored_parts(run):
    with closing(sqlite3.connect(run.path)) as db:
        return db.execute("SELECT digest FROM validation_payloads ORDER BY digest").fetchall()


def structured(key, build):
    item = example(key, build=build)
    records = [{"i": i, "label": f"row {i}", "values": [i, i + 1]} for i in range(512)]
    item.issue["semantic_contracts"] = records
    item.issue["evidence_pack"].update(semantic_contracts=records, ast_cfg={"nodes": records})
    return item


def test_structured_recovery_is_lazy_and_rebinding_retains_only_unedited_roots(tmp_path):
    run = writer(tmp_path)
    builds = [str(i) for i in range(validation_payloads._PROMOTE_AFTER + 3)]
    run.start(len(builds), [])
    run.commit([structured("same", build) for build in builds])
    assert len(stored_parts(run)) == 2
    rows = run.previous_results()["same"]
    assert {row.key.build_context_id for row in rows} == set(builds)
    edited, untouched, moved = [row.issue for row in rows[-3:]]
    tree = untouched["evidence_pack"]["ast_cfg"]
    contracts = untouched["semantic_contracts"]
    assert isinstance(tree, SharedDict) and isinstance(contracts, SharedList)
    assert tree._cache is None and contracts._cache is None
    assert tree._decoder is edited["evidence_pack"]["ast_cfg"]._decoder

    editable = edited["evidence_pack"]["ast_cfg"]
    editable["nodes"][0]["values"].append(999)
    edited["semantic_contracts"][-1]["values"].clear()
    assert edited["evidence_pack"]["semantic_contracts"][-1]["values"] == [511, 512]
    # A clean child belongs to the same decoder but has different bytes.
    moved["evidence_pack"]["ast_cfg"] = moved["evidence_pack"]["ast_cfg"]["nodes"]
    copied = deepcopy(untouched)
    copied["evidence_pack"]["ast_cfg"]["nodes"][0]["i"] = -1

    resumed = writer(tmp_path, run_id="later")
    resumed.start(len(rows), rows)
    resumed.finish(drained=True)
    assert tree._cache is None and contracts._cache is None
    path = tmp_path / "report.json"
    write_report_atomic(path, {"issues": [row.issue for row in rows]})
    assert tree._cache is None and contracts._cache is None
    saved = {issue["build_context_id"]: issue for _, issue in snapshot(tmp_path, "later")[1]}
    assert (
        saved[untouched["build_context_id"]]
        == structured("same", untouched["build_context_id"]).issue
    )
    assert saved[edited["build_context_id"]]["evidence_pack"]["ast_cfg"]["nodes"][0]["values"] == [
        0,
        1,
        999,
    ]
    assert saved[edited["build_context_id"]]["semantic_contracts"][-1]["values"] == []
    assert saved[moved["build_context_id"]]["evidence_pack"]["ast_cfg"] == contracts
    assert read_report(path)["issues"] == [saved[row.key.build_context_id] for row in rows]


def test_one_record_with_two_identical_fields_needs_no_object_table(tmp_path, monkeypatch):
    run = writer(tmp_path)
    item = structured("one", "a")
    run.start(1, [])
    run.commit([item])
    assert len(stored_parts(run)) == 1

    def unexpected_table(*args, **kwargs):
        pytest.fail("a field repeated only inside one row should stay plain")

    monkeypatch.setattr(validation_payloads.ObjectEncoder, "envelope", unexpected_table)
    restored = run.previous_results()["one"][0].issue
    assert restored == item.issue
    restored["semantic_contracts"][0]["values"].clear()
    assert restored["evidence_pack"]["semantic_contracts"][0]["values"] == [0, 1]


def test_small_groups_and_cached_polls_do_not_build_object_tables(tmp_path, monkeypatch):
    run = writer(tmp_path)
    run.start(12, [])
    rows = [structured(str(i), "build") for i in range(12)]
    for i, row in enumerate(rows):
        row.issue["evidence_pack"]["ast_cfg"]["pair"] = i // 2
        row.issue.pop("semantic_contracts")
        row.issue["evidence_pack"].pop("semantic_contracts")
    run.commit(rows)

    def unexpected_table(*args, **kwargs):
        pytest.fail("only repeated materialization of one field should build a table")

    monkeypatch.setattr(validation_payloads.ObjectEncoder, "envelope", unexpected_table)
    with closing(sqlite3.connect(run.path)) as db:
        raw = db.execute("SELECT resolved_issue_json FROM validation_results LIMIT 1").fetchone()[0]
        reader = validation_payloads.PayloadReader(db)
        for _ in range(32):
            reader.resolve(raw)
    restored = run.previous_results()
    assert len(restored) == 12
    restored["0"][0].issue["evidence_pack"]["ast_cfg"]["nodes"].clear()
    assert restored["1"][0].issue == rows[1].issue


def test_shared_values_rebind_without_aliasing_or_changing_order(tmp_path):
    run = writer(tmp_path)
    run.start(3, [])
    first, second, third = example("a"), example("a", build="b"), example("b")
    original = [json.dumps(row.issue, ensure_ascii=False) for row in (first, second, third)]
    run.commit([first, second])
    run.commit([third])
    assert len(stored_parts(run)) == 2
    assert [json.dumps(row.issue, ensure_ascii=False) for row in (first, second, third)] == original
    progress, rows = snapshot(tmp_path)
    assert progress["completed"] == 3
    assert [json.dumps(issue, ensure_ascii=False) for _, issue in rows] == original
    rows[0][1]["semantic_contracts"][0]["extra"].clear()
    assert rows[0][1]["evidence_pack"]["semantic_contracts"][0]["extra"]
    assert rows[1][1]["semantic_contracts"][0]["extra"]
    # Repeated strings dominate many real checkpoints. Mutable state above stays isolated.
    assert (
        rows[0][1]["evidence_pack"]["ast_cfg"]["text"]
        is rows[1][1]["evidence_pack"]["ast_cfg"]["text"]
    )
    assert run.previous_results() == {"a": [first, second], "b": [third]}
    resumed = writer(tmp_path, run_id="later")
    resumed.start(3, [first, second, third])
    resumed.finish(drained=True)
    assert len(stored_parts(run)) == 2
    assert [
        json.dumps(issue, ensure_ascii=False) for _, issue in snapshot(tmp_path, "later")[1]
    ] == original


@pytest.mark.parametrize("damage", ["deleted", "wrong_bytes", "header", "trailing"])
def test_shared_damage_rejected_even_after_projection_cache_hit(tmp_path, damage):
    run = writer(tmp_path)
    run.start(3, [])
    first, second = example("a"), example("b")
    run.commit([first, second, result()])
    cache = ValidationProjectionCache()

    def visible():
        return read_validation_snapshot(
            tmp_path,
            {
                "job_id": "job_test",
                "run_id": "run_test",
                "input_revision": "fp0",
                "status": "running",
            },
            include_issues=True,
            project_issue=lambda bucket, issue: {"key": issue["id"]},
            cache=cache,
            cache_key=("same",),
        )

    before = visible()
    assert len(before[1]) == 3
    with sqlite3.connect(run.path) as db:
        if damage == "deleted":
            db.execute("DELETE FROM validation_payloads")
        elif damage == "wrong_bytes":
            db.execute("UPDATE validation_payloads SET data=?", (b'{"different":true}',))
        else:
            raw = db.execute(
                "SELECT resolved_issue_json FROM validation_results WHERE obligation_uid='b'"
            ).fetchone()[0]
            assert raw.startswith(b"ZSJ2\0")
            damaged = raw[:5] + bytes(32) + raw[37:] if damage == "header" else raw + b"!"
            db.execute(
                "UPDATE validation_results SET resolved_issue_json=? WHERE obligation_uid='b'",
                (damaged,),
            )
    assert visible() == (None, [])
    assert "b" not in run.previous_results()
    assert run.previous_results()["one"] == [result()]
    run.commit([first, second])
    progress, items = visible()
    assert items == before[1]
    assert dict(progress, updated_at=before[0]["updated_at"]) == before[0]
    assert run.previous_results()["b"] == [second]


def test_same_snapshot_and_cleanup_preserve_invisible_history(tmp_path):
    run = writer(tmp_path)
    run.start(2, [])
    first, second = example("a"), example("b")
    run.commit([first, second])
    old = stored_parts(run)
    assert old
    later = writer(tmp_path, run_id="later")
    later.start(1, [])
    later.commit([example("a", text="other" * 10000)])
    later.finish(drained=True)
    assert set(old) <= set(stored_parts(run))
    assert later.previous_results()["b"] == [second]
    final = writer(tmp_path, run_id="final")
    final.start(2, [])
    # Replace the old keys including their build ID.
    for key in ("a", "b"):
        item = result(key)
        item.key = item.key._replace(build_context_id="a")
        final.commit([item])
    final.finish(drained=True)
    assert stored_parts(run) == []


def test_parts_are_read_from_same_wal_snapshot_as_progress(tmp_path, monkeypatch):
    monkeypatch.setattr(validation_payloads, "_READ_CACHE_BYTES", 1)
    run = writer(tmp_path)
    run.start(2, [])
    previous = [example("a"), example("b")]
    updated = [example("a", text="新" * 9000), example("b", text="新" * 9000)]
    run.commit(previous)

    def replace_while_reading(bucket, issue):
        if issue["id"] == "a":
            run.commit(updated)
            run.finish(drained=True)
        return issue

    progress, rows = read_validation_snapshot(
        tmp_path,
        {"job_id": "job_test", "run_id": "run_test", "input_revision": "fp0", "status": "running"},
        include_issues=True,
        project_issue=replace_while_reading,
    )
    assert progress["state"] == "running"
    assert rows == [("issues", item.issue) for item in previous]
    assert snapshot(tmp_path)[1] == [("issues", item.issue) for item in updated]
    assert len(stored_parts(run)) == 2


def test_lost_table_is_not_mistaken_for_a_legacy_inline_record(tmp_path):
    run = writer(tmp_path)
    run.start(3, [])
    run.commit([result(), example("a"), example("b")])
    with sqlite3.connect(run.path) as db:
        db.execute("DROP TABLE validation_payloads")
    assert snapshot(tmp_path) == (None, [])
    assert run.previous_results() == {"one": [result()]}


def test_unique_values_stay_inline_and_small_windows_can_still_share(tmp_path):
    run = writer(tmp_path)
    run.start(6, [])
    items = [result(f"i{i}") for i in range(6)]
    for index, item in enumerate(items):
        item.issue["evidence_pack"] = {"ast_cfg": {"text": str(min(index, 3)) * 18000}}
    run.commit(items[:4])
    assert stored_parts(run) == []
    run.commit(items[4:5])
    run.commit(items[5:])
    assert len(stored_parts(run)) == 1
    assert [row for _, row in snapshot(tmp_path)[1]] == [item.issue for item in items]


def test_shared_write_rolls_back_with_window_and_old_database_is_readable(tmp_path):
    run = writer(tmp_path)
    run.start(3, [])
    run.commit([result()])
    with sqlite3.connect(run.path) as db:
        db.execute("DROP TABLE validation_payloads")
    assert run.previous_results() == {"one": [result()]}
    assert snapshot(tmp_path)[1] == [("issues", result().issue)]
    resumed = writer(tmp_path, run_id="second")
    resumed.start(3, run.previous_results()["one"])
    with sqlite3.connect(run.path) as db:
        db.execute("""CREATE TRIGGER fail_progress BEFORE INSERT ON validation_progress
                     BEGIN SELECT RAISE(ABORT, 'abort progress'); END""")
    with pytest.raises(sqlite3.IntegrityError, match="abort progress"):
        resumed.commit([example("a"), example("b")])
    assert stored_parts(run) == []
    assert resumed.previous_results() == {"one": [result()]}
    assert snapshot(tmp_path, "second")[0]["completed"] == 1
