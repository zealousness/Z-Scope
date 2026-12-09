"""Real v3 transport, compression and incremental publication checks."""

import json
import os
import subprocess
from itertools import zip_longest
from pathlib import Path

import pytest

from test_clang_batch import build, project  # noqa: F401 - shared native fixture
from zscope.retrieval.build_context import context_input_status
from zscope.retrieval.clang_batch import BatchIndexer
from zscope.retrieval.clang_fact_storage import records, wire_records
from zscope.retrieval.code_index import CodeIndex, _JobRuntimeOutputs


def test_real_protocol_v3_hydrates_to_v2(tmp_path):
    old = os.environ.get("Z_SCOPE_TEST_CLANG_INDEXER_V2")
    current = os.environ.get("Z_SCOPE_TEST_CLANG_INDEXER")
    if not old or not current:
        pytest.skip("requires both real native protocol versions")
    source = tmp_path / "sample.c"
    source.write_text(
        "struct Box { int fields[2]; };\n"
        "struct Node { struct Box box; };\n"
        "int consume(struct Box *box) { return box->fields[0]; }\n"
        "int write(struct Node *node, int i) {\n"
        "  node->box.fields[0] = node->box.fields[i];\n"
        "  return consume(&node->box);\n"
        "}\n",
        encoding="utf-8",
    )
    resource_dir = subprocess.check_output(
        ["/usr/lib/llvm-18/bin/clang", "-print-resource-dir"], text=True
    ).strip()
    job = tmp_path / "job.json"
    job.write_text(json.dumps({
        "root": str(tmp_path), "directory": str(tmp_path), "source": str(source),
        "arguments": ["clang", "-resource-dir", resource_dir, "-c", str(source)],
    }), encoding="utf-8")
    plain = tmp_path / "v2.jsonl"
    compressed = tmp_path / "v3.jsonl.gz"
    for binary, output, flags in ((old, plain, []), (current, compressed, ["--compress", "gzip"])):
        subprocess.run(
            [binary, "--job", str(job), "--output", str(output), *flags],
            cwd=tmp_path, check=True, timeout=60,
        )
    keys = set()
    for a, b in zip_longest(records(plain), records(compressed)):
        assert a is not None and b is not None
        for row in (a, b):
            if row["kind"] == "header":
                del row["protocol"]
            if row["kind"] == "complete":
                for attempt in row["argument_adjustments"]["attempts"]:
                    del attempt["wall_seconds"]
        assert a == b
        keys.update(key for key in ("expression", "base_expression", "identity_complete", "record_layouts") if f'"{key}"' in json.dumps(a))
    assert keys == {"expression", "base_expression", "identity_complete", "record_layouts"}
    assert any(row.get("value_table") for row, _ in wire_records(compressed))


def test_add_remove_tu_refreshes_receipts_without_rewriting_facts(project):
    backend, root, cdb = project
    source = root / "spare.c"
    source.write_text("int spare(void) { return 0; }\n")
    original = json.loads(cdb.read_text())
    assert build(project)
    db = backend.db
    receipts = db.get_build_contexts()
    original_ids = {row["build_context_id"] for row in receipts}
    conn = db._conn
    key_set = ",".join(f"'{key}'" for key in sorted(original_ids))
    for action in ("DELETE", "UPDATE"):
        conn.execute(
            f"CREATE TEMP TRIGGER preserve_facts_{action} BEFORE {action} ON compilation_facts "
            f"WHEN old.context_id IN ({key_set}) BEGIN SELECT RAISE(ABORT,'rewrote old facts'); END"
        )
    added = {
        **original[0], "file": str(source),
        "arguments": [*original[0]["arguments"][:-1], str(source)],
    }
    for database in ([*original, added], original):
        cdb.write_text(json.dumps(database), encoding="utf-8")
        assert build(project)
        for identity in original_ids:
            assert context_input_status(db.get_build_context(identity)) == "current"
            assert db.get_compilation_facts(identity)
        stats = json.loads(db.get_metadata("clang_batch_stats"))
        assert stats["reused_compilation_facts"] == len(original_ids)
        assert stats["refreshed_manifests"] == len(original_ids)


def test_native_publication_revalidates_headers_and_rolls_back(project, monkeypatch):
    backend, root, _ = project
    assert build(project)
    before = backend.db.get_build_contexts()
    input_key = backend.db.get_metadata("clang_batch_input")
    a = root / "a.c"
    a.write_text(a.read_text() + "\nint added(void) { return 0; }\n")
    original = BatchIndexer._publish_program_facts

    def after_import(indexer, *args):
        original(indexer, *args)
        assert indexer.db._conn.in_transaction
        header = root / "shared.h"
        header.write_text(header.read_text() + "\n#define MUTATED 1\n")

    monkeypatch.setattr(BatchIndexer, "_publish_program_facts", after_import)
    assert not build(project)
    assert not backend.db._conn.in_transaction
    assert backend.db.get_build_contexts() == before
    assert backend.db.get_metadata("clang_batch_input") == input_key
    assert not backend.db.get_functions_by_name("added")


def test_corrupted_blob_is_rechecked_between_native_current_calls(project):
    backend, root, cdb = project
    assert build(project)
    db = backend.db
    conn = db._conn
    context, blob = conn.execute(
        "SELECT f.context_id,f.blob_id FROM function_program_facts p "
        "JOIN compilation_facts f ON f.blob_id=p.blob_id WHERE p.function='use' AND p.fact_kind='program_function'"
    ).fetchone()
    index = CodeIndex(root, cdb, backend=backend)
    binding = object.__new__(_JobRuntimeOutputs)
    binding._issued = lambda: None
    binding._native_db = db
    binding._index = index
    binding._contexts = {context: db.get_build_context(context)}
    binding._native_rows = {context: db.verify_and_digest_compilation_facts(context)}
    assert binding.native_current()
    assert db.get_function_program_facts("use")
    conn.execute("UPDATE fact_blobs SET payload=? WHERE blob_id=?", (b"corrupted", blob))
    conn.commit()
    assert not binding.native_current()
    with pytest.raises(ValueError, match="native fact blob"):
        db.get_compilation_facts(context)
    with pytest.raises(ValueError, match="native fact blob"):
        db.get_function_program_facts("use")


def test_identical_header_facts_share_one_blob_across_tus(project):
    backend, root, cdb = project
    header = root / "shared.h"
    header.write_text(
        header.read_text()
        + "\n#ifndef MODE\n#define MODE 0\n#endif\n"
        "static inline int same_header(Item *p) { return p->value + MODE; }\n",
    )
    commands = json.loads(cdb.read_text())
    variant = {**commands[0], "arguments": [commands[0]["arguments"][0], "-DMODE=99", *commands[0]["arguments"][1:]]}
    cdb.write_text(json.dumps([*commands, variant]))
    assert build(project)
    conn = backend.db._conn
    counts = conn.execute(
        "SELECT blob_id,COUNT(*) FROM compilation_facts "
        "WHERE file_path='shared.h' AND symbol='same_header' AND kind='program_function' "
        "GROUP BY blob_id ORDER BY COUNT(*)"
    ).fetchall()
    assert [count for _, count in counts] == [1, 2]
    shared = counts[1][0]
    assert conn.execute("SELECT COUNT(*) FROM fact_blobs WHERE blob_id=?", (shared,)).fetchone()[0] == 1
    assert conn.execute(
        "SELECT blob_id FROM function_program_facts WHERE function='same_header' AND fact_kind='program_function'"
    ).fetchone()[0] == shared
