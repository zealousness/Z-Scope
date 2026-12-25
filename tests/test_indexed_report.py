"""The dashboard index must preserve report identity, values, and independent edits."""

from copy import deepcopy
import hashlib
import json
import os
from unittest.mock import Mock

import pytest

from zscope.reporting import indexed_report, json_io
from zscope.reporting.shared_objects import ObjectEncoder, node_digest


@pytest.fixture
def path(tmp_path, monkeypatch):
    monkeypatch.setattr(json_io, "LARGE_REPORT_BYTES", 1)
    return tmp_path / "report.json"


@pytest.mark.parametrize("block", [1, 67, 128, 1000, 4096])
def test_boundaries_escaped_markers_and_lazy_edits(path, monkeypatch, block):
    monkeypatch.setattr(indexed_report, "_BLOCK", block)
    evidence = {"ref": ['end":[', '","objects":{', '["ref","not an address"]', "Ω" * 150]}
    original = {"a": evidence, "b": evidence, "unread": {"other": True}}
    json_io.write_report_atomic(path, original)
    indexed = json_io.read_report(path, indexed=True)
    assert indexed["a"]["ref"] == evidence["ref"]
    indexed["a"]["ref"].append(10**60)
    copied = deepcopy(indexed)
    assert copied["a"]["ref"][-1] == 10**60
    assert copied["b"] == indexed["b"] == evidence
    json_io.write_report_atomic(path, indexed)
    assert json_io.read_report(path, strict=True) == copied


def test_bulk_read_coalesces_small_nodes_and_still_checks_each_digest(path, monkeypatch):
    values = [{"key": i, "label": "sentinel"} for i in range(400)]
    row = {"points": values, "large": "x" * (300 * 1024)}
    json_io.write_report_atomic(path, {"issues": [row]})
    source = json_io.read_report(path, indexed=True)["issues"][0]
    original = os.pread
    reads = Mock(wraps=original)
    monkeypatch.setattr(os, "pread", reads)
    view = indexed_report.ReportRowReader(read_ahead=True).read(source)
    assert view["points"] == values
    assert reads.call_count < 10
    assert view["large"] == row["large"]

    def corrupted(*args):
        return original(*args).replace(b"sentinel", b"modified")

    monkeypatch.setattr(os, "pread", corrupted)
    with pytest.raises(ValueError, match="integrity"):
        indexed_report.ReportRowReader(read_ahead=True).read(source)["points"]


def test_shared_view_revision_matches_canonical_json_and_nested_edits(path):
    from zscope.reporting.issue_markdown import same_issue_revision

    rows = [
        {"id": "a", "evidence_pack": {"a": 1, "b": [True]}, "reasoning": True},
        {"id": "a", "evidence_pack": {"b": [True], "a": 1}, "reasoning": True},
        {"id": "a", "evidence_pack": {"a": 1, "b": [True]}, "reasoning": 1},
        {"id": "a", "evidence_pack": {"a": 1, "b": [False]}, "reasoning": True},
    ]
    json_io.write_report_atomic(path, {"issues": rows})
    first, reordered, changed_type, changed_value = json_io.read_report(path, indexed=True)[
        "issues"
    ]
    assert same_issue_revision(first, reordered)
    assert not same_issue_revision(first, changed_type)
    assert not same_issue_revision(first, changed_value)
    reordered["evidence_pack"]["b"].append(2)
    assert not same_issue_revision(first, reordered)


def test_forward_references_and_replacement_keep_unread_values_bound(path):
    original = {"issues": [{"a": "中文" * 120, "b": [-0.0, False, None]}]}
    storage = ObjectEncoder().envelope(original)
    storage["objects"] = dict(reversed(storage["objects"].items()))
    path.write_text(json.dumps(storage, separators=(",", ":")), encoding="utf-8")
    old = json_io.read_report(path, indexed=True)
    json_io.write_report_atomic(path, {"issues": []})
    assert old == original
    assert json_io.read_report(path, indexed=True) == {"issues": []}


@pytest.mark.parametrize("damage", ["missing", "corrupt", "orphan", "truncated", "trailing"])
def test_rejects_corruption_even_in_unopened_branches(path, damage):
    storage = ObjectEncoder().envelope({"issues": [], "unused": ["x" * 200]})
    key = node_digest(["value", "x" * 200])
    if damage == "missing":
        del storage["objects"][key]
    elif damage == "corrupt":
        storage["objects"][key][1] = "y" * 200
    elif damage == "orphan":
        storage["objects"]["f" * 64] = ["value", "corrupt"]
    raw = json.dumps(storage, separators=(",", ":"))
    if damage == "truncated":
        raw = raw[:-1]
    if damage == "trailing":
        raw += "{}"
    path.write_text(raw, encoding="utf-8")
    with pytest.raises(ValueError):
        json_io.read_report(path, indexed=True)


def test_pretty_shared_and_plain_json_still_use_standard_reader(path):
    pytest.importorskip("ijson")
    payload = {"issues": [{"title": "旧格式", "number": 2**80}]}
    for value in [payload, ObjectEncoder().envelope(payload)]:
        path.write_text(json.dumps(value, indent=2), encoding="utf-8")
        assert json_io.read_report(path, indexed=True) == payload


def test_bound_snapshots_reuse_only_offsets_and_recheck_all_bytes(path, monkeypatch):
    original = {"issues": [{"id": "first"}], "other": ["unopened" * 200]}
    json_io.write_report_atomic(path, original)
    raw = path.read_bytes()
    expected = hashlib.sha256(raw).hexdigest()
    reader = indexed_report.SnapshotReader()
    index = Mock(wraps=indexed_report._index)
    monkeypatch.setattr(indexed_report, "_index", index)
    monkeypatch.setattr(
        type(path), "read_bytes", Mock(side_effect=AssertionError("whole file read"))
    )
    monkeypatch.setattr(
        json_io, "read_json_streaming", Mock(side_effect=AssertionError("expanded graph"))
    )
    first = reader.read(path, expected)
    first["issues"][0]["id"] = "draft"
    assert reader.read(path, expected) == original
    index.assert_called_once()
    stamp = path.stat()
    path.write_bytes(raw.replace(b"unopened", b"modified"))
    os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    with pytest.raises(indexed_report.SnapshotMismatch):
        reader.read(path, expected)
    index.assert_called_once()


def test_bound_snapshots_validate_unread_shapes_and_legacy_json(path):
    malformed = ["map", [["repeated", ["value", 0]], ["repeated", ["value", 1]]]]
    storage = ObjectEncoder().envelope({"issues": []})
    storage["objects"][node_digest(malformed)] = malformed
    raw = json.dumps(storage, separators=(",", ":")).encode()
    path.write_bytes(raw)
    reader = indexed_report.SnapshotReader()
    with pytest.raises(ValueError, match="duplicate shared JSON map key"):
        reader.read(path, hashlib.sha256(raw).hexdigest())
    pytest.importorskip("ijson")
    raw = b'{"issues":[{"value":1.5}]}'
    path.write_bytes(raw)
    assert reader.read(path, hashlib.sha256(raw).hexdigest()) == json.loads(raw)


def test_scope_comparison_skips_shared_branches_and_detects_nested_changes(path):
    data = {"trace": [{"content": "x" * 8192}], "issues": [{"a": 1, "b": "ok"}]}
    json_io.write_report_atomic(path, data)
    first = json_io.read_report(path, indexed=True)
    json_io.write_report_atomic(path, {**data, "issues": [{"b": "ok", "a": 1}]})
    reordered = json_io.read_report(path, indexed=True)
    assert indexed_report.same_report_content(first, reordered)
    json_io.write_report_atomic(path, {**data, "issues": [{"a": 2, "b": "ok"}]})
    changed = json_io.read_report(path, indexed=True)
    assert not indexed_report.same_report_content(first, changed)
    for item in (first, reordered, changed):
        assert "trace" not in item._loaded
    reordered["issues"][0]["a"] = 2
    assert not indexed_report.same_report_content(first, reordered)
    assert indexed_report.same_report_content(changed, reordered)


def test_patch_copy_write_hot_handoff_lazy_list_and_orphan_gc(path, monkeypatch):
    issues = [
        {"id": f"i{i}", "validation_status": "needs_review", "trace": f"payload-{i}-" + "x" * 64}
        for i in range(40)
    ]
    report = {"issues": issues, "unopened": {"blob": "z" * (256 * 1024)}}
    json_io.write_report_atomic(path, report)
    loaded = json_io.read_report(path, indexed=True)
    assert isinstance(loaded, indexed_report._IndexedDict)
    assert isinstance(loaded["issues"], indexed_report._IndexedList)

    # Single-index lazy read and edit must not decode untouched sibling rows or branches.
    edit = indexed_report.verified_edit_copy(path, loaded)
    assert edit is not None
    edit["issues"][5]["validation_status"] = "rejected"
    edit["issues"][5]["user_rebuttal"] = "checked"
    assert edit["issues"]._cache is None
    assert list(edit["issues"]._loaded.keys()) == [5]
    assert "unopened" not in edit._loaded

    _timings, handle = json_io.write_report_atomic_indexed(path, edit)
    assert handle is not None
    hot, _stat = handle
    assert isinstance(hot, indexed_report._IndexedDict)
    assert hot._decoder.objects.patch_appends == 1
    assert json_io.read_report(path, strict=True)["issues"][5]["validation_status"] == "rejected"
    assert hot["issues"][5]["user_rebuttal"] == "checked"
    assert hot["unopened"]["blob"] == "z" * (256 * 1024)

    # Exceeding _PATCH_MAX_APPENDS triggers a clean full-compaction rewrite.
    monkeypatch.setattr(indexed_report, "_PATCH_MAX_APPENDS", 2)
    current = hot
    appends = []
    for step in range(2):
        copy = indexed_report.verified_edit_copy(path, current)
        assert copy is not None
        copy["issues"][step]["user_rebuttal"] = f"step-{step}"
        _timings, next_handle = json_io.write_report_atomic_indexed(path, copy)
        assert next_handle is not None
        current = next_handle[0]
        appends.append(current._decoder.objects.patch_appends)
    assert appends == [2, 0]
    strict_final = json_io.read_report(path, strict=True)
    assert strict_final["issues"][0]["user_rebuttal"] == "step-0"
    assert strict_final["issues"][1]["user_rebuttal"] == "step-1"
    assert strict_final["issues"][5]["validation_status"] == "rejected"


def test_compact_shared_report_above_512kib_opens_indexed(tmp_path):
    report_path = tmp_path / "medium_report.json"
    rows = [{"id": f"i{i}", "detail": f"entry-{i}-" + "a" * 300} for i in range(1800)]
    json_io.write_report_atomic(report_path, {"issues": rows})
    size = report_path.stat().st_size
    assert json_io.INDEXED_REPORT_BYTES <= size < json_io.LARGE_REPORT_BYTES
    loaded = json_io.read_report(report_path, indexed=True)
    assert isinstance(loaded, indexed_report._IndexedDict)
    assert isinstance(loaded["issues"], indexed_report._IndexedList)
    assert loaded["issues"][42]["id"] == "i42"
    assert list(loaded["issues"]._loaded.keys()) == [42]
