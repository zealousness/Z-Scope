"""Storage changes must preserve report values, isolation and scoring."""

from copy import deepcopy
import json
import pytest
from zscope.reporting.shared_objects import ObjectEncoder, ObjectDecoder
from zscope.reporting.json_io import read_report, write_report_atomic, write_json_atomic


@pytest.mark.parametrize("value", [None, -0.0, '引号"\n', "λ" * 96, [], {}, (2, 3)])
def test_streamed_root_matches_v1_storage_bytes(tmp_path, value):
    path = tmp_path / "shared.json"
    write_json_atomic(path, value, shared=True)
    expected = json.dumps(
        ObjectEncoder().envelope(value), ensure_ascii=False, separators=(",", ":")
    )
    assert path.read_bytes() == (expected + "\n").encode()


def test_streamed_report_imports_and_deduplicates_across_flushes(tmp_path, monkeypatch):
    source = {"data": [{"field": str(i) + "Ω" * 96} for i in range(5000)]}
    decoded = ObjectDecoder(ObjectEncoder().envelope(source)).root
    changed = deepcopy(decoded)
    changed["data"][0]["field"] = "edited"
    payload = {"original": decoded, "copy": source, "changed": changed, "again": source}
    expected = json.dumps(
        ObjectEncoder().envelope(payload), ensure_ascii=False, separators=(",", ":")
    )
    monkeypatch.setattr(ObjectEncoder, "envelope", lambda *_: pytest.fail("materialized a table"))
    path = tmp_path / "shared.json"
    timings = write_report_atomic(path, payload)
    assert path.read_bytes() == (expected + "\n").encode()
    assert read_report(path, strict=True) == payload
    assert json.loads(path.with_suffix(".timings.json").read_bytes()) == timings
    assert all(
        timings[name] >= 0
        for name in ("serialization_seconds", "object_table_seconds", "write_seconds")
    )


def test_streamed_failure_after_flush_keeps_previous_report_and_timings(tmp_path):
    path = tmp_path / "shared.json"
    write_report_atomic(path, {"old": True})
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    cycle = ["x" * (512 * 1024)]
    cycle.append(cycle)
    with pytest.raises(ValueError, match="cyclic"):
        write_report_atomic(path, cycle)
    assert {p.name: p.read_bytes() for p in tmp_path.iterdir()} == before


def test_shared_report_roundtrip_and_independent_mutation(tmp_path):
    evidence = {"code": "complete source" * 1000, "facts": [{"line": 9, "value": 2**80}]}
    original = {
        "issues": [{"id": "a", "evidence": evidence}, {"id": "b", "evidence": deepcopy(evidence)}],
        "ref": ["ref", "ordinary user data"],
    }
    path = tmp_path / "report.json"
    write_report_atomic(path, original)
    raw = json.loads(path.read_text())
    assert sum(node == ["value", evidence["code"]] for node in raw["objects"].values()) == 1
    result = read_report(path)
    assert result == original
    assert original == result
    assert json.loads(json.dumps(result)) == original
    assert dict(result)["issues"] == original["issues"]
    copied = deepcopy(result)
    result["issues"][0]["evidence"]["facts"][0]["line"] = 17
    assert result["issues"][1]["evidence"]["facts"][0]["line"] == 9
    assert copied == original
    export = tmp_path / "legacy.json"
    write_json_atomic(export, copied)
    assert json.loads(export.read_text()) == original


def test_missing_and_corrupt_references_are_rejected():
    encoded = ObjectEncoder().envelope({"a": [1, 2]})
    corrupt = deepcopy(encoded)
    corrupt["objects"].pop(corrupt["root"][1])
    with pytest.raises(ValueError, match="missing"):
        ObjectDecoder(corrupt)
    encoded["objects"][encoded["root"][1]][1].append(["x", ["value", 4]])
    with pytest.raises(ValueError, match="integrity"):
        ObjectDecoder(encoded)


def test_legacy_json_remains_readable(tmp_path):
    path = tmp_path / "legacy.json"
    path.write_text('{"storage_schema":"user-data","value":-0.0}')
    assert read_report(path) == {"storage_schema": "user-data", "value": -0.0}


def test_checkpoint_objects_commit_once_and_corruption_fails_closed(tmp_path):
    from zscope.core.validation.review_checkpoint import ReviewCheckpointStore
    import sqlite3

    store = ReviewCheckpointStore(tmp_path)
    facts = {"complete": [{"source": "unchanged" * 1000, "uid": "fact-1"}]}
    one = store.save({"id": "a"}, stage="validation", facts=facts, runtime={})
    two = store.save({"id": "b"}, stage="validation", facts=deepcopy(facts), runtime={})
    db_path = tmp_path / "evidence/objects.sqlite3"
    with sqlite3.connect(db_path) as db:
        raw = [json.loads(row[0]) for row in db.execute("SELECT node FROM objects")]
        assert sum(node == ["value", facts["complete"][0]["source"]] for node in raw) == 1
    a, b = store.load(one), store.load(two)
    a["facts"]["complete"][0]["uid"] = "changed"
    assert b["facts"]["complete"][0]["uid"] == "fact-1"
    with sqlite3.connect(db_path) as db:
        db.execute("DELETE FROM objects WHERE digest=?", (one[3:],))
    with pytest.raises(ValueError, match="missing"):
        store.load(one)
    assert store.load(two)["candidate"]["id"] == "b"
