"""Real v3 transport, compression and incremental publication checks."""

import json
import os
import subprocess
import threading
from pathlib import Path

import pytest

from test_clang_batch import build, project  # noqa: F401 - shared native fixture
from zscope.retrieval.build_context import context_input_status
from zscope.retrieval.clang_batch import BatchIndexer
from zscope.retrieval.clang_fact_storage import PROTOCOL, records, wire_records
from zscope.retrieval.code_index import CodeIndex, _JobRuntimeOutputs


def test_projection_only_lookup_rejoins_split_access_owner(tmp_path):
    from zscope.retrieval.clang_backend import ClangBackend
    from zscope.retrieval.knowledge_db import KnowledgeDB

    db = KnowledgeDB(str(tmp_path / "legacy.db"))
    # Simulate a SQLite build without the JSON extension, even on newer hosts.
    db._conn.create_function("json_extract", 2, None)
    backend = object.__new__(ClangBackend)
    backend._db = db
    owner = {"usr": "c:@F@get", "name": "get", "file": "macro.c", "line": 1}
    try:
        for name in ("get", "set"):
            body = {
                "kind": "program_function",
                "complete": True,
                "owner": owner,
                "callable": {"usr": f"c:@F@{name}", "name": name},
                "events": [],
            }
            db._conn.execute(
                "INSERT INTO function_program_facts "
                "(function, file_path, start_line, fact_kind, identity, data) "
                "VALUES (?, 'macro.c', 1, 'program_function', ?, ?)",
                (name, name, json.dumps(body)),
            )
        for query in ("get", "set", "c:@F@get", "c:@F@set"):
            assert backend.get_function_program_facts(query)["complete"], query
        access = {"kind": "program_access", "owner": owner, "access_kind": "write"}
        db._conn.execute(
            "INSERT INTO function_program_facts "
            "(function, file_path, start_line, fact_kind, identity, data) "
            "VALUES ('get', 'macro.c', 1, 'program_access', 'write', ?)",
            (json.dumps(access),),
        )
        for query in ("get", "set", "c:@F@get", "c:@F@set"):
            facts = backend.get_function_program_facts(query)
            assert facts["reason"] == "ambiguous_program_access_owner", query
            assert not facts["complete"] and not facts["accesses"] and not facts["events"]
    finally:
        db.close()


def test_unscoped_lookup_keeps_current_and_legacy_definition_contexts(tmp_path):
    from zscope.retrieval.knowledge_db import KnowledgeDB

    db = KnowledgeDB(str(tmp_path / "mixed.db"))
    try:
        for build, owner, declaration in (
            ("current", "set", False),
            ("legacy", "get", False),
            ("prototype", "get", True),
        ):
            db._conn.execute(
                "INSERT INTO compilation_instances(context_id,command_id,source,manifest) VALUES(?,?,?,?)",
                (build, build, build + ".c", json.dumps({"build_context_id": build})),
            )
            definition = {
                "kind": "function",
                "usr": "c:@F@set",
                "name": "set",
                "is_declaration": declaration,
            }
            db._conn.executemany(
                "INSERT INTO compilation_facts(context_id,sequence,kind,file_path,symbol,owner_usr,data) "
                "VALUES(?,?,?,'macro.h',?,?,?)",
                [
                    (build, 0, "program_function", owner, "c:@F@" + owner, "{}"),
                    (build, 1, "function", "set", "", json.dumps(definition)),
                ],
            )
        for query in ("set", "c:@F@set"):
            assert [c["build_context_id"] for c in db.get_function_build_contexts(query)] == [
                "current",
                "legacy",
            ]
    finally:
        db.close()


def test_real_protocol_v3_hydrates_to_v2(tmp_path):
    old = os.environ.get("Z_SCOPE_TEST_CLANG_INDEXER_V2")
    current = os.environ.get("Z_SCOPE_TEST_CLANG_INDEXER")
    if not current:
        pytest.skip("requires the real native indexer")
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
    plain = tmp_path / "v3.jsonl"
    compressed = tmp_path / "v3.jsonl.gz"

    def extract(binary, output, flags=()):
        subprocess.run(
            [binary, "--job", str(job), "--output", str(output), *flags],
            cwd=tmp_path, check=True, timeout=60,
        )
        rows = list(records(output))
        assert rows[-1]["kind"] == "complete" and rows[-1]["success"]
        for attempt in rows[-1]["argument_adjustments"]["attempts"]:
            del attempt["wall_seconds"]
        return rows

    plain_rows = extract(current, plain)
    compressed_rows = extract(current, compressed, ("--compress", "gzip"))
    assert compressed_rows[0]["protocol"] == PROTOCOL
    assert plain_rows == compressed_rows
    assert any(row.get("value_table") for row, _ in wire_records(compressed))

    def stable_facts(rows):
        # Releases expose different optional fields. Compare the identities and
        # source locations shared by the two wire protocols.
        return {
            "functions": {
                (r["owner"]["name"], r["owner"]["line"], r["owner"]["file"])
                for r in rows if r["kind"] == "program_function"
            },
            "calls": {
                (r["owner"]["name"], r["target"]["name"], r["location"]["line"])
                for r in rows if r["kind"] == "call"
            },
            "accesses": {
                (r["owner"]["name"], r["expression"], r["location"]["line"])
                for r in rows if r["kind"] == "program_access"
            },
        }

    facts = stable_facts(compressed_rows)
    assert facts["functions"] == {("consume", 3, str(source)), ("write", 4, str(source))}
    assert facts["calls"] == {("write", "consume", 6)}
    assert ("write", "node->box.fields", 5) in facts["accesses"]
    body = next(
        r for r in compressed_rows
        if r["kind"] == "program_function" and r["owner"]["name"] == "write"
    )
    assert set(body["callable"]["record_layouts"]) == {"c:@S@Box", "c:@S@Node"}
    call = next(e for e in body["events"] if e["event_kind"] == "call")
    assert call["argument_objects"][0] == {"expression": "&node->box", "identity_complete": False}
    if old:
        old_rows = extract(old, tmp_path / "v2.jsonl")
        assert old_rows[0]["protocol"] == "zscope.clang-facts.v2"
        assert stable_facts(old_rows) == facts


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
    binding._lock = threading.RLock()
    binding._stamp_epoch = 0
    binding._conn_watermarks = {}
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


def test_extract_and_fresh_probes_hydrate_v3_footer_include_lookups(tmp_path, monkeypatch):
    import gzip
    from types import SimpleNamespace
    from zscope.retrieval import bitcode_compile, clang_batch
    from zscope.retrieval.compiler_compat import POLICY_DIGEST, POLICY_VERSION
    from zscope.retrieval.indexing_identity import (
        InputValidator,
        _runtime_lookup_candidates,
        file_digest,
    )
    from zscope.retrieval.indexing_runtime import MeasuredProcess

    source = (tmp_path / "unit.c").resolve()
    header = (tmp_path / "shared.h").resolve()
    source.write_text('#include "shared.h"\nint f(void) { return 0; }\n', encoding="utf-8")
    header.write_text("#define X 1\n", encoding="utf-8")
    resource_dir = (tmp_path / "clang-resource").resolve()
    (resource_dir / "include").mkdir(parents=True)
    dependencies = {str(source): file_digest(source), str(header): file_digest(header)}
    arguments = ["clang", "-I", str(tmp_path.resolve()), "-c", str(source)]
    wire_rows = [
        {
            "kind": "header",
            "protocol": "zscope.clang-facts.v3",
            "clang_version": "18.1.0",
            "source": str(source),
            "position_encoding": "utf-8",
        },
        {
            "kind": "dictionary",
            "files": [str(source), str(header)],
            "record_layouts": [],
            "targets": [],
        },
        {
            "kind": "complete",
            "success": True,
            "dependencies_complete": True,
            "dependencies": [str(source), str(header)],
            "dependency_digests": dependencies,
            "search_directories": [str(tmp_path.resolve()), str(resource_dir / "include")],
            "include_lookups": {
                "version": "zscope.include-lookups.v1",
                "complete": True,
                "queries": [
                    {
                        "name": "shared.h",
                        "angled": False,
                        "directive": "include",
                        "including_file": str(source),
                        "location": {"f": 0, "line": 1, "column": 10, "offset": 9},
                        "source_spelling": '"shared.h"',
                        "spelling_begin": {"f": 0, "line": 1, "column": 10, "offset": 9},
                        "spelling_end": {"f": 0, "line": 1, "column": 20, "offset": 19},
                        "found": True,
                        "target_file": str(header),
                        "target_lexical": str(header),
                        "search_path": str(tmp_path.resolve()),
                        "relative_path": "shared.h",
                    }
                ],
                "probe_lookups": [],
                "search_directories": [
                    {
                        "path": str(tmp_path.resolve()),
                        "classification": "quoted",
                        "framework": False,
                        "header_map": False,
                    },
                    {
                        "path": str(resource_dir / "include"),
                        "classification": "system",
                        "framework": False,
                        "header_map": False,
                    },
                ],
                "configured_directories": [
                    {
                        "path": str(tmp_path.resolve()),
                        "group": 1,
                        "framework": False,
                        "quoted_only": False,
                        "ignore_sysroot": False,
                    }
                ],
                "sysroot": "",
                "resource_directory": str(resource_dir),
                "unsupported_reasons": [],
            },
            "include_probes": {
                "version": "zscope.include-probes.v1",
                "search_directories": [str(tmp_path.resolve()), str(resource_dir / "include")],
                "queries": [],
            },
            "argument_adjustments": {
                "policy_version": POLICY_VERSION,
                "policy_digest": POLICY_DIGEST,
                "original_command": {
                    "directory": str(tmp_path.resolve()),
                    "source": str(source),
                    "arguments": arguments,
                },
                "ignored_warning_errors": [],
                "removed_unknown_options": [],
                "effective_arguments": arguments,
                "attempts": [{"number": 1, "error_count": 0}],
            },
        },
    ]

    def fake_run_process(command, **_kwargs):
        out_path = Path(command[command.index("--output") + 1])
        with gzip.open(out_path, "wt", encoding="utf-8") as handle:
            for item in wire_rows:
                handle.write(json.dumps(item) + "\n")
        return MeasuredProcess(0, stdout="", stderr="", metrics={})

    monkeypatch.setattr(clang_batch, "run_process", fake_run_process)
    backend = SimpleNamespace(
        _source_path=tmp_path.resolve(),
        _compile_commands_path=str(tmp_path / "compile_commands.json"),
        _db=SimpleNamespace(_db_path=str(tmp_path / "index.db")),
    )
    indexer = BatchIndexer(backend, "/fake/zscope-clang-indexer", {"include_lookup_version": 1})
    indexer.validator = InputValidator()
    job = {
        "key": "tu-v3-hydrate",
        "context": "ctx-1",
        "source": str(source),
        "directory": str(tmp_path.resolve()),
        "arguments": arguments,
    }
    package = indexer._extract(job)
    query = package["include_lookups"]["queries"][0]
    assert query["location"] == {"file": str(source), "line": 1, "column": 10, "offset": 9}
    assert query["spelling_begin"]["file"] == str(source)
    assert "f" not in query["location"]

    context = {
        "tool": {"capability": {"include_lookup_version": 1}},
        "command": {"directory": str(tmp_path.resolve()), "arguments": arguments},
        "dependencies": dependencies,
        "include_lookups": package["include_lookups"],
        "include_probes": package["include_probes"],
    }
    assert header in _runtime_lookup_candidates(context)

    # Legacy cached manifests containing unhydrated {"f": ...} locations must not be reused.
    stale_manifest = {
        **package,
        "include_lookups": wire_rows[2]["include_lookups"],
    }
    (indexer.cache / (job["key"] + ".json")).write_text(
        json.dumps(stale_manifest), encoding="utf-8"
    )
    assert indexer._cached(job) is None

    # Hydrated manifests remain reusable on hot runs.
    (indexer.cache / (job["key"] + ".json")).write_text(json.dumps(package), encoding="utf-8")
    reused = indexer._cached(job)
    assert reused is not None and reused["reused"] is True

    # bitcode_compile._fresh_native_probes must also hydrate v3 wire footers.
    monkeypatch.setattr(bitcode_compile, "run_process", fake_run_process)
    builder = SimpleNamespace(
        source_root=tmp_path.resolve(),
        output_dir=tmp_path.resolve(),
        compile_memory_mb=256,
        cancel=None,
        _native_probe_tool=lambda: (
            "/fake/zscope-clang-indexer",
            {"protocol": "zscope.clang-facts.v3", "clang_version": "18.1.0"},
        ),
        _input_validator=SimpleNamespace(resource_directory=lambda *_a: str(resource_dir)),
    )
    probe_args = ["clang", "-resource-dir", str(resource_dir), "-I", str(tmp_path.resolve()), "-c", str(source)]
    wire_rows[2]["argument_adjustments"]["effective_arguments"] = probe_args
    probed = bitcode_compile._fresh_native_probes(
        builder,
        source,
        tmp_path.resolve(),
        probe_args,
        dependencies,
        [tmp_path.resolve(), (resource_dir / "include").resolve()],
        "clang version 18.1.0\n",
        "clang",
        {},
        started=2**62,
        deadline=None,
    )
    assert probed is not None
    assert probed["include_lookups"]["queries"][0]["location"]["file"] == str(source)
    assert "f" not in probed["include_lookups"]["queries"][0]["location"]


def test_real_v3_build_context_matches_hydrated_complete_footer(project):
    from zscope.retrieval.indexing_identity import _runtime_lookup_candidates

    backend, _root, _cdb = project
    assert build(project)
    db = backend.db
    contexts = db.get_build_contexts()
    assert len(contexts) == 2
    for ctx in contexts:
        footer = db.get_compilation_facts(ctx["build_context_id"], kinds=("complete",))
        assert len(footer) == 1
        assert footer[0].get("include_lookups") == ctx.get("include_lookups")
        queries = ctx["include_lookups"]["queries"]
        assert queries
        assert all("file" in q["location"] and "f" not in q["location"] for q in queries)
        assert _runtime_lookup_candidates(ctx)


def test_runtime_lookup_candidates_accepts_parent_relative_includes(tmp_path):
    """Real C projects like FFmpeg use '#include \"../foo.h\"'; verify safe resolution."""
    from zscope.retrieval.indexing_identity import _runtime_lookup_candidates, file_digest

    sub = (tmp_path / "lib" / "x86").resolve()
    sub.mkdir(parents=True)
    header = (tmp_path / "lib" / "internal.h").resolve()
    source = (sub / "kernel.c").resolve()
    header.write_text("#define X 1\n", encoding="utf-8")
    source.write_text('#include "../internal.h"\nint k(void) { return X; }\n', encoding="utf-8")
    resource_dir = (tmp_path / "clang-res").resolve()
    (resource_dir / "include").mkdir(parents=True)

    context = {
        "tool": {"capability": {"include_lookup_version": 1, "clang_version": "18.1.3"}},
        "command": {"directory": str(tmp_path.resolve()), "arguments": ["clang", "-I", str(tmp_path.resolve()), "-c", str(source)]},
        "dependencies": {str(source): file_digest(source), str(header): file_digest(header)},
        "include_lookups": {
            "version": "zscope.include-lookups.v1",
            "complete": True,
            "unsupported_reasons": [],
            "resource_directory": str(resource_dir),
            "search_directories": [
                {"path": str(tmp_path.resolve()), "classification": "angled", "framework": False, "header_map": False}
            ],
            "configured_directories": [],
            "queries": [
                {
                    "directive": "include",
                    "name": "../internal.h",
                    "relative_path": "../internal.h",
                    "angled": False,
                    "found": True,
                    "including_file": str(source),
                    "location": {"file": str(source), "line": 1, "offset": 0},
                    "search_path": str(sub),
                    "target_file": str(header),
                    "target_lexical": str(sub / "../internal.h"),
                }
            ],
            "probe_lookups": [],
        },
        "include_probes": {
            "version": "zscope.include-probes.v1",
            "search_directories": [str(tmp_path.resolve())],
            "queries": [],
        },
    }
    candidates = _runtime_lookup_candidates(context)
    assert header in candidates
