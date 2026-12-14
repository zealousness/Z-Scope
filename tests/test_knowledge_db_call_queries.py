"""Call graph file identity and SQLite transaction visibility."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest

from zscope.retrieval.knowledge_db import KnowledgeDB


@pytest.fixture
def db(tmp_path):
    with closing(KnowledgeDB(str(tmp_path / "knowledge.db"))) as database:
        yield database


def names(rows):
    return sorted(row["name"] for row in rows)


def test_call_paths_distinguish_nested_and_hidden_directories(db):
    files = {"src/a.c": "left", "sub/src/a.c": "right", ".src/a.c": "hidden"}
    for path, target in files.items():
        db.insert_call_edge("shared", path, target, "helpers.c")
        db.insert_call_edge(target, "helpers.c", "shared", path)
        db.insert_indirect_call("shared", target, call_file=path)
    db.commit()

    for path, target in files.items():
        for query in (db.get_callees, db.get_all_callees, db.get_call_edge_records):
            assert names(query("shared", caller_file="./" + path)) == [target]
        for query in (db.get_callers, db.get_all_callers):
            assert names(query("shared", callee_file=path)) == [target]
        assert names(db.get_indirect_call_records("shared", caller_file=path, limit=1)) == [target]
    assert names(db.get_callees("shared")) == sorted(files.values())
    assert db.get_callers("shared", callee_file="missing/src/a.c") == []


def test_call_paths_bridge_absolute_and_relative_spellings(db):
    db.insert_call_edge("shared", "src/a.c", "left")
    db.insert_call_edge("shared", "sub/src/a.c", "right")
    db.insert_call_edge("other", "/project/src/a.c", "legacy")
    db.insert_call_edge("other", "/another/project/src/a.c", "foreign")
    db.insert_call_edge("caller", "helper.c", "shared", r"C:\project\.src\a.c")
    db.commit()

    assert names(db.get_callees("shared", caller_file="/project/sub/src/a.c")) == ["right"]
    assert names(db.get_callees("other", caller_file="/project/src/a.c")) == ["legacy"]
    assert names(db.get_callers("shared", callee_file=".src/a.c")) == ["caller"]
    assert db.get_callees("other", caller_file="src/a.c") == []


def graph(db):
    return names(db.get_callees("entry")), names(db.get_indirect_callees("entry"))


def uncached_graph(db):
    return names(db.get_all_callees("entry")), names(db.get_indirect_call_records("entry"))


def write_edges(db, target):
    db.insert_call_edge("entry", "entry.c", target)
    db.insert_indirect_call("entry", target, call_file="entry.c")


@pytest.mark.parametrize("native", [False, True])
def test_batch_commit_expires_another_threads_cached_snapshot(db, native):
    with ThreadPoolExecutor(max_workers=1) as reader:
        with db.replace_tu_facts_batch_transaction(native_publication=native):
            write_edges(db, "work")
            assert reader.submit(graph, db).result(timeout=5) == ([], [])
            assert graph(db) == (["work"], ["work"])
        assert (
            reader.submit(graph, db).result(timeout=5)
            == uncached_graph(db)
            == (
                ["work"],
                ["work"],
            )
        )


def test_batch_rollback_does_not_expose_uncommitted_calls(db):
    write_edges(db, "old")
    db.commit()
    with ThreadPoolExecutor(max_workers=1) as reader:
        with pytest.raises(RuntimeError, match="cancel batch"):
            with db.replace_tu_facts_batch_transaction():
                write_edges(db, "new")
                assert graph(db) == (["new", "old"], ["new", "old"])
                assert reader.submit(graph, db).result(timeout=5) == (["old"], ["old"])
                raise RuntimeError("cancel batch")
    assert graph(db) == uncached_graph(db) == (["old"], ["old"])


def test_outermost_svf_savepoint_publishes_cached_indirect_calls(db):
    db.insert_indirect_call("entry", "before", call_file="entry.c")
    db.commit()
    assert graph(db) == ([], ["before"])
    with db.svf_materialization_transaction():
        db.purge_svf_data(commit=False)
        db.insert_indirect_call("entry", "after", call_file="entry.c")
    assert graph(db) == uncached_graph(db) == ([], ["after"])


def test_inner_savepoint_rollback_and_explicit_rollback(db):
    tu_id, _ = db.register_tu_hash("entry.c", "hash")
    with db.replace_tu_facts_batch_transaction():
        write_edges(db, "kept")
        with pytest.raises(ValueError, match="discard TU"):
            with db.replace_tu_facts_transaction(tu_id):
                write_edges(db, "discarded")
                assert graph(db) == (["discarded"], ["discarded"])
                raise ValueError("discard TU")
        assert graph(db) == (["kept"], ["kept"])
    write_edges(db, "later")
    assert graph(db) == (["kept", "later"], ["kept", "later"])
    db.rollback()
    assert graph(db) == uncached_graph(db) == (["kept"], ["kept"])
