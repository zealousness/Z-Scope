"""The dashboard index must preserve report identity, values, and independent edits."""

from copy import deepcopy
import json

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
