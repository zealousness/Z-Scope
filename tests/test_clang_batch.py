"""Native compiler integration; set Z_SCOPE_TEST_CLANG_INDEXER to the built tool."""

import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from zscope.retrieval.clang_backend import ClangBackend
from zscope.retrieval.clang_batch import BatchIndexer, find_indexer
from zscope.retrieval.knowledge_db import KnowledgeDB


def test_import_cleanup_retains_reusable_facts_and_failure_diagnostics(tmp_path):
    indexer = BatchIndexer.__new__(BatchIndexer)
    indexer.cache = tmp_path
    retained = ("tu.jsonl", "tu.json", "tu.stderr.log", "failed.job.json", "failed.stderr.log")
    disposable = ("tu.job.json", "tu.stdout.log", "tu.partial.jsonl")
    for name in (*retained, *disposable):
        (tmp_path / name).write_text(name, encoding="utf-8")
    indexer._trim_package_cache("tu")
    for name in retained:
        assert (tmp_path / name).read_text(encoding="utf-8") == name
    assert not any((tmp_path / name).exists() for name in disposable)


def test_prune_stale_cache_removes_obsolete_generations_and_preserves_active(tmp_path):
    indexer = BatchIndexer.__new__(BatchIndexer)
    indexer.cache = tmp_path
    old_key, active_key = "a" * 64, "b" * 64
    stale = tuple(old_key + suffix for suffix in indexer._STALE_CACHE_SUFFIXES)
    preserved = (
        active_key + ".json",
        active_key + ".jsonl.gz",
        "latest_run.json",
        "keep_note.txt",
        "team-memo.json",
        "manual.jsonl",
        "build.stderr.log",
        "f" * 63 + ".json",
        "g" * 64 + ".json",
    )
    for name in (*stale, *preserved):
        (tmp_path / name).write_text(name, encoding="utf-8")

    removed = indexer._prune_stale_cache({active_key})
    assert removed == len(stale)
    assert not any((tmp_path / name).exists() for name in stale)
    for name in preserved:
        assert (tmp_path / name).read_text(encoding="utf-8") == name


@pytest.mark.parametrize(
    "legacy,reservation,expected",
    [(None, None, (2048, 8192)), ("3072", None, (3072, 3072)), ("8192", "1024", (1024, 8192))],
)
def test_batch_worker_reservation_is_independent_of_process_limit(
    tmp_path, monkeypatch, legacy, reservation, expected
):
    for setting, value in (
        ("Z_SCOPE_CLANG_BATCH_MEMORY_MB", legacy),
        ("Z_SCOPE_CLANG_BATCH_RESERVATION_MB", reservation),
    ):
        if value is None:
            monkeypatch.delenv(setting, raising=False)
        else:
            monkeypatch.setenv(setting, value)
    backend = SimpleNamespace(
        _source_path=tmp_path,
        _compile_commands_path=None,
        _db=SimpleNamespace(_db_path=str(tmp_path / "index.db")),
    )
    indexer = BatchIndexer(backend, str(tmp_path / "test-indexer"), {})
    assert (indexer.worker_reservation_mb, indexer.process_memory_limit_mb) == expected


def test_publish_base_coalesces_absolute_and_relative_tu_identities(tmp_path):
    source = tmp_path / "src" / "unit.c"
    source.parent.mkdir()
    source.write_text("int unit(void) { return 0; }\n", encoding="utf-8")
    db = KnowledgeDB(str(tmp_path / "knowledge.db"))
    try:
        digest = "a" * 64
        db._conn.execute(
            "INSERT INTO translation_units(file_path,file_hash,status) VALUES (?,?, 'indexed')",
            ("src/unit.c", digest),
        )
        db._conn.execute(
            "INSERT INTO translation_units(file_path,file_hash,status) VALUES (?,?, 'indexed')",
            (str(source), digest),
        )
        db._conn.execute("CREATE TEMP TABLE native_projection(file TEXT PRIMARY KEY, context TEXT)")
        db._conn.execute("INSERT INTO native_projection VALUES ('src/unit.c', 'test-build')")
        db._conn.execute(
            "INSERT INTO compilation_instances(context_id,command_id,source,manifest) VALUES(?,?,?,?)",
            ("test-build", "test-command", "src/unit.c", "{}"),
        )
        db._conn.execute(
            "INSERT INTO compilation_facts(context_id,sequence,kind,file_path,symbol,data) "
            "VALUES('test-build',0,'function','src/unit.c','unit',?)",
            (json.dumps({
                "kind": "function", "name": "unit", "begin": {"line": 1}, "end": {"line": 1},
                "signature": "int unit(void)", "is_static": False, "is_inline": False,
                "is_declaration": False,
            }),),
        )
        db.commit()
        indexer = BatchIndexer.__new__(BatchIndexer)
        indexer.root = tmp_path
        indexer.backend = SimpleNamespace()
        indexer._native_sources = None
        indexer._native_cache = None
        with db.replace_tu_facts_batch_transaction(native_publication=True):
            indexer._publish_base(db, {str(source.resolve()): digest}, set(), definitions={})

        rows = db.get_all_tus()
        assert [(row["file_path"], row["status"]) for row in rows] == [
            ("src/unit.c", "indexed")
        ]
        assert db.get_function("unit")["file_path"] == "src/unit.c"
    finally:
        db.close()


@pytest.fixture
def project(tmp_path, monkeypatch):
    executable = os.environ.get("Z_SCOPE_TEST_CLANG_INDEXER")
    if not executable:
        pytest.skip("native indexer integration requires Z_SCOPE_TEST_CLANG_INDEXER")
    monkeypatch.setenv("Z_SCOPE_CLANG_BATCH_MEMORY_MB", "512")
    monkeypatch.setattr(
        ClangBackend, "_ensure_extractor", lambda self: pytest.fail("unexpected LSP")
    )
    (tmp_path / "shared.h").write_text(
        "#pragma once\ntypedef struct Item { int value; } Item;\nextern int global;\n"
        "#define PLUS(x) ((x) + global)\nint other(Item *p);\n",
        encoding="utf-8",
    )
    (tmp_path / "a.c").write_text(
        '#include "shared.h"\nint global = 1;\nint use(Item *p) {\n'
        "  global++;\n  Item local = (Item){0};\n  return PLUS(p->value) + other(&local);\n}\n",
        encoding="utf-8",
    )
    (tmp_path / "b.c").write_text(
        '#include "shared.h"\nint other(Item *p) { return global + p->value; }\n', encoding="utf-8"
    )
    commands = [
        {
            "file": str(tmp_path / name),
            "directory": str(tmp_path),
            "arguments": ["clang", "-I", str(tmp_path), "-c", str(tmp_path / name)],
        }
        for name in ("a.c", "b.c")
    ]
    cdb = tmp_path / "compile_commands.json"
    cdb.write_text(json.dumps(commands), encoding="utf-8")
    backend = ClangBackend(frontend="batch", clang_indexer_path=executable, max_threads=2)
    try:
        yield backend, tmp_path, cdb
    finally:
        backend.close()


def build(project):
    backend, root, cdb = project
    if backend.db:
        return backend._run_full_extraction()
    return backend.initialize(str(root), compile_commands_path=str(cdb))


def test_native_header_call_edges_reach_definitions_in_modeling_graph(project):
    from types import SimpleNamespace
    from zscope.retrieval.code_index import CodeIndex
    from zscope.config.function_entry import FunctionEntry
    from test_incremental_semantic_modeling import modeler_for

    backend, root, cdb = project
    assert build(project)
    index = CodeIndex(root, cdb, backend=backend, indexing_config=SimpleNamespace(backend="clang"))
    metadata = index.find_function_metadata("use")[0]
    assert any(c["callee_index_name"].startswith("other@b.c:") for c in metadata["project_callees"])
    modeler = modeler_for(root, index, [])
    graph = modeler._collect_graph([FunctionEntry("use")])
    assert {"use", "other"} <= {key.name for key in graph.impls}


def test_native_macro_global_carrier_reaches_workbook(project):
    from types import SimpleNamespace
    from zscope.retrieval.code_index import CodeIndex
    from zscope.snapshots.modeling_input import build_semantic_model_input
    from test_wrapper_contract_compiler import compile_all, publish

    backend, root, cdb = project
    (root / "a.c").write_text(
        '#include "shared.h"\n#include <pthread.h>\n'
        "static pthread_mutex_t gate = PTHREAD_MUTEX_INITIALIZER;\n"
        "#define ON() pthread_mutex_lock(&gate)\n"
        "#define OFF() pthread_mutex_unlock(&gate)\n"
        "int global;\nint use(Item *p) { ON(); OFF(); return 0; }\n",
        encoding="utf-8",
    )
    assert build(project)
    index = CodeIndex(root, cdb, backend=backend, indexing_config=SimpleNamespace(backend="clang"))
    contexts = [build_semantic_model_input(index, name) for name in ("ON", "OFF")]
    assert all(c["referenced_globals"][0]["name"] == "gate" for c in contexts)
    snapshots = compile_all(contexts)
    _, semantics, _ = publish(root, snapshots)
    assert semantics.contracts.find("ON")[0].carrier.global_name == "gate"
    assert semantics.contracts.allows("ON", "OFF")


def test_program_events_include_cfg_and_compiler_object_identity(tmp_path):
    executable = os.environ.get("Z_SCOPE_TEST_CLANG_INDEXER")
    if not executable:
        pytest.skip("native indexer integration requires Z_SCOPE_TEST_CLANG_INDEXER")
    source = tmp_path / "events.cpp"
    source.write_text(
        "int shared_value; thread_local int private_value;\n"
        "struct State { int total; };\n"
        "void demo(State *s) { shared_value++; s->total++; private_value++; "
        "int *p = new int[4]; delete[] p; }\n"
        "extern void free(void*);\n"
        "#define TWICE(p) do { free(p); free(p); } while (0)\n"
        "void macro_release(int *p) { TWICE(p); }\n"
        "void comma_release(int *p) { free(p), free(p); }\n"
        "void private_fields() { State local; local.total++; thread_local State tls; tls.total++; }\n"
        "struct Guard { ~Guard(); };\nvoid cleanup() { Guard guard; }\n"
        "int conditional(int n) { if (n > 0) return n; return 0; }\n"
        "unsigned atomic_add(volatile unsigned *p) { "
        "return __atomic_fetch_add(p, 1u, __ATOMIC_RELAXED); }\n"
        "bool atomic_cas(volatile unsigned *p) { "
        "return __sync_bool_compare_and_swap(p, 0u, 1u); }\n"
        "template <typename Key> struct DependentEnum { "
        "enum { limit = 12 }; int read() const { return limit; } };\n",
        encoding="utf-8",
    )
    cdb = tmp_path / "compile_commands.json"
    cdb.write_text(
        json.dumps(
            [
                {
                    "file": str(source),
                    "directory": str(tmp_path),
                    "arguments": ["clang++", "-std=c++17", "-c", str(source)],
                }
            ]
        ),
        encoding="utf-8",
    )
    backend = ClangBackend(frontend="batch", clang_indexer_path=executable)
    try:
        assert backend.initialize(str(tmp_path), compile_commands_path=str(cdb))
        facts = backend.get_function_program_facts("demo", "events.cpp")
        assert facts["complete"]
        assert facts["functions"][0]["fact_version"] == "zscope.program-events.v7"
        assert facts["functions"][0]["parameters"][0]["value_kind"] == "parameter"
        total_values = [
            value
            for event in facts["events"]
            for value in [*(event.get("defs") or []), *(event.get("uses") or [])]
            if value.get("name") == "total"
        ]
        assert any(value.get("base_expression") == "s" for value in total_values)
        assert any(value.get("identity_complete") is False for value in total_values)
        assert facts["functions"][0]["cfg_edges"]
        assert {row["resource_family"] for row in facts["events"]} >= {"new_array"}
        releases = [row for row in facts["events"] if row["event_kind"] == "release"]
        assert releases and releases[0]["location"]["column"] > 1
        assert releases[0]["object"]["usr"]
        acquisitions = [row for row in facts["events"] if row["event_kind"] == "acquire"]
        assert acquisitions[0]["object"]["usr"] == releases[0]["object"]["usr"]
        accesses = {row["target"]["name"]: row for row in facts["accesses"]}
        assert {"shared_value", "total"} <= set(accesses)
        assert "private_value" not in accesses
        assert accesses["total"]["target"]["usr"]
        assert accesses["shared_value"]["access_kind"] == "read_write"
        assert not backend.get_function_program_facts("private_fields", "events.cpp")["accesses"]
        cleanup = backend.get_function_program_facts("cleanup", "events.cpp")
        assert any(
            event["event_kind"] == "implicit_release" and event["object"]["usr"]
            for event in cleanup["events"]
        )
        branches = backend.get_function_program_facts("conditional", "events.cpp")
        assert {
            edge["branch"] for edge in branches["functions"][0]["cfg_edges"] if edge["condition"]
        } == {"true", "false"}
        assert {
            event["return_value"] for event in branches["events"] if event["event_kind"] == "return"
        } == {"n", "0"}
        for function, operation in (
            ("atomic_add", "__atomic_fetch_add"),
            ("atomic_cas", "__sync_bool_compare_and_swap"),
        ):
            atomic = backend.get_function_program_facts(function, "events.cpp")
            event = next(
                (
                    row
                    for row in atomic["events"]
                    if str(row.get("callee", {}).get("name") or "").startswith(operation)
                ),
                None,
            )
            assert event is not None, [
                (
                    row.get("event_kind"),
                    row.get("ast_kind"),
                    row.get("expression"),
                    row.get("callee", {}).get("name"),
                )
                for row in atomic["events"]
            ]
            emitted_operation = event["callee"]["name"]
            assert event["callee"]["usr"] == f"c:@F@{emitted_operation}"
            if function == "atomic_add":
                assert event["event_kind"] == "compiler_intrinsic"
                assert event["callee"]["compiler_intrinsic"] is True
        calls = backend.get_function_program_facts("macro_release", "events.cpp")
        assert any(
            event.get("callee", {}).get("usr") and event["arguments"] == ["p"]
            for event in calls["events"]
            if event["event_kind"] == "call"
        )
        from zscope.core.candidates.clang_ast_cfg import ClangAstCfgCandidateGenerator

        generator = ClangAstCfgCandidateGenerator(
            program_facts_provider=backend.get_function_program_facts
        )
        for name, line in (("macro_release", 6), ("comma_release", 7)):
            code = f"{line} | {source.read_text().splitlines()[line - 1]}"
            issues = generator.generate_issues(name, code, "events.cpp")
            double = [issue for issue in issues if issue["defect_class"] == "double_free"]
            assert double and double[0]["validation_required"]
            assert not double[0]["evidence_pack"]["path"]["complete_in_function"]
    finally:
        backend.close()


def test_native_facts_warm_cache_and_header_invalidation(project, caplog):
    caplog.set_level("INFO")
    assert build(project)
    backend, root, _ = project
    db = backend.db
    assert {r[0] for r in db._conn.execute("SELECT name FROM functions")} >= {"use", "other"}
    assert db._conn.execute("SELECT COUNT(*) FROM function_symbol_refs").fetchone()[0] >= 3
    assert db._conn.execute("SELECT COUNT(*) FROM function_macro_refs").fetchone()[0] == 1
    kinds = {r[0] for r in db._conn.execute("SELECT reference_kind FROM function_type_refs")}
    assert {"parameter", "local", "member_access", "compound_literal"} <= kinds
    assert (
        db._conn.execute("SELECT COUNT(*) FROM call_edges WHERE callee_name='other'").fetchone()[0]
        == 1
    )
    assert build(project)
    stats = json.loads(db.get_metadata("clang_batch_stats"))
    assert stats["compiled_tus"] == 0
    assert stats["reused_tus"] == 2
    assert stats["complete"]
    assert stats["completed_tus"] == 2 and stats["remaining_tus"] == 0
    assert "finished complete=True" in caplog.text
    assert "[indexing-process]" not in caplog.text
    assert "[clang-batch] done=" not in caplog.text
    header = root / "shared.h"
    header.write_text(header.read_text() + "\n#define SECOND 2\n")
    assert build(project)
    assert json.loads(db.get_metadata("clang_batch_stats"))["compiled_tus"] == 2


def test_svf_environment_does_not_invalidate_native_build_context(project, monkeypatch):
    from zscope.retrieval.build_context import context_input_status
    from zscope.retrieval.build_llvm import BitcodeBuilder
    from zscope.retrieval.indexing_identity import command_identity

    backend, root, cdb = project
    assert build(project)
    db = backend.db
    contexts = db.get_build_contexts()
    monkeypatch.setenv("LLVM_COMPILER", "clang")
    monkeypatch.setenv("LLVM_CC_NAME", "another-clang")
    monkeypatch.setenv("SVF_EXTAPI", "/another/extapi.bc")
    assert build(project)
    assert json.loads(db.get_metadata("clang_batch_stats"))["reused_tus"] == 2
    assert contexts == db.get_build_contexts()
    assert all(context_input_status(context) == "current" for context in contexts)

    builder = BitcodeBuilder(root, cdb, output_dir=root / ".bitcode")
    source = root / "a.c"
    bitcode = builder.output_dir / "a.bc"
    row = json.loads(cdb.read_text())[0]
    builder._bc_to_src[bitcode] = source
    builder._record_bitcode_manifest(bitcode, source, "test", command=command_identity(row, root))
    assert builder.group_tu_identities("default", [bitcode])["command_ids"] == [
        db.get_build_contexts("a.c")[0]["command_id"]
    ]


def test_macro_contexts_are_not_bound_to_another_tus_type_layout(project):
    backend, root, cdb = project
    (root / "shared.h").write_text(
        "struct Layout {\n#ifdef WIDE\nlong wide;\n#else\nint narrow;\n#endif\n};\n"
    )
    (root / "a.c").write_text(
        '#include "shared.h"\nint a(struct Layout *p) { return p->narrow; }\n'
    )
    (root / "b.c").write_text('#include "shared.h"\nint b(struct Layout *p) { return p->wide; }\n')
    commands = json.loads(cdb.read_text())
    commands[1]["arguments"].insert(1, "-DWIDE")
    cdb.write_text(json.dumps(commands))
    assert build(project)
    rows = list(
        backend.db._conn.execute(
            "SELECT r.type_id,r.resolution_reason FROM function_type_refs r JOIN functions f ON f.id=r.function_id WHERE f.name='b'"
        )
    )
    assert rows and all(row[0] is None and row[1] == "type_context_not_projected" for row in rows)


@pytest.mark.parametrize("pch_restricted", [False, True])
def test_auto_falls_back_only_for_failed_tu(project, monkeypatch, caplog, pch_restricted):
    assert build(project)
    backend, root, cdb = project
    stray = root / "platform.c"
    stray.write_text("int unsupported(void) { return 0; }\n")
    backend.db.register_tu(stray.name, stray.stat().st_mtime)
    if pch_restricted:
        commands = json.loads(cdb.read_text())
        commands[1]["arguments"][1:1] = ["-include-pch", "missing.pch"]
        cdb.write_text(json.dumps(commands))
    backend._frontend = "auto"
    calls = []
    original = BatchIndexer._extract

    def extract(indexer, job):
        if not pch_restricted and Path(job["source"]).name == "b.c":
            raise RuntimeError("injected native TU failure")
        return original(indexer, job)

    class Fallback:
        def stop(self):
            pass

        def seed_project_file_index(self, paths):
            calls.append(("seed", sorted(path.name for path in paths)))

        def run_batch_extraction(self, paths, db, **kwargs):
            calls.append(("base", [path.name for path in paths]))
            return {"failed": 0}

        def rebuild_function_symbol_refs(self, db, **kwargs):
            calls.append(("derived", sorted(kwargs["only_files"])))
            return {"errors": []}

    def ensure(self):
        from zscope.common.layout import clang_batch_cache_dir

        report = json.loads((clang_batch_cache_dir(root) / "latest_run.json").read_text())
        assert report["failed_tus"][0]["reason"] == (
            "module_or_pch_context_requires_lsp" if pch_restricted else "injected native TU failure"
        )
        assert not report["complete"]
        assert "[clang-batch-failed]" in caplog.text
        self._extractor = Fallback()
        return True

    monkeypatch.setattr(BatchIndexer, "_extract", extract)
    monkeypatch.setattr(ClangBackend, "_ensure_extractor", ensure)
    assert build(project)
    assert calls == [
        ("seed", ["a.c", "b.c", "shared.h"]),
        ("base", ["b.c"]),
        ("derived", ["b.c"]),
    ]
    stats = json.loads(backend.db.get_metadata("clang_batch_stats"))
    assert stats["ready_for_queries"] and stats["rpc_requests_native"] == 0
    assert not stats["type_refs_complete"]
    assert stats["fallback_files"] == [str(root / "b.c")]
    assert stats["uncompiled_files_count"] == 1
    assert stats["uncompiled_files_sample"] == [str(stray)]
    assert all(tu["file_path"] != stray.name for tu in backend.db.get_all_tus())


def test_deleted_tu_is_removed_and_compile_context_change_invalidates_package(project):
    assert build(project)
    backend, root, cdb = project
    (root / "b.c").unlink()
    commands = json.loads(cdb.read_text())[:1]
    commands[0]["arguments"].insert(1, "-DNEW_CONTEXT=1")
    cdb.write_text(json.dumps(commands))
    assert build(project)
    assert not backend.db._conn.execute(
        "SELECT 1 FROM functions WHERE name='other' AND is_declaration=0"
    ).fetchone()
    stats = json.loads(backend.db.get_metadata("clang_batch_stats"))
    assert stats["compiled_tus"] == 1


def test_partial_batch_removes_stale_facts_and_keeps_healthy_tu(project, caplog):
    assert build(project)
    backend, root, _ = project
    before = list(backend.db._conn.execute("SELECT name,file_path,start_line FROM functions"))
    (root / "a.c").write_text("this is not C;\n")
    assert build(project)
    after = list(backend.db._conn.execute("SELECT name,file_path,start_line FROM functions"))
    healthy = [tuple(r) for r in before if Path(r["file_path"]).name == "b.c"]
    assert healthy and set(healthy) <= {tuple(r) for r in after}
    assert any(Path(row["file_path"]).name == "a.c" for row in before)
    assert all(Path(row["file_path"]).name != "a.c" for row in after)
    assert "reason=process_exit" in caplog.text and "error:" in caplog.text


def test_build_directory_outside_scanned_root_preserves_relative_includes(project):
    backend, root, cdb = project
    build_dir = root.parent / (root.name + "-external-build")
    generated = build_dir / "generated"
    generated.mkdir(parents=True)
    (generated / "generated.h").write_text("#define GENERATED 42\n", encoding="utf-8")
    source = root / "a.c"
    source.write_text(
        source.read_text()
        + '#include "generated.h"\nint generated_value(void) { return GENERATED; }\n',
        encoding="utf-8",
    )
    commands = json.loads(cdb.read_text())
    for command in commands:
        command["directory"] = str(build_dir)
        command["arguments"][1:1] = ["-Igenerated"]
    cdb.write_text(json.dumps(commands), encoding="utf-8")
    assert build(project)
    assert backend.db.get_function("generated_value") is not None
    stats = json.loads(backend.db.get_metadata("clang_batch_stats"))
    assert stats["compiled_tus"] == 2 and not stats["failed_tus"]


def test_frontend_transition_rebuilds_in_isolation_and_preserves_on_failure(project, monkeypatch):
    assert build(project)
    backend, root, _ = project
    published = backend.db
    before = published.get_metadata("clang_batch_input")
    seen = []

    def attempt():
        assert backend.db is not published
        assert backend._frontend == "lsp"
        assert all(row["status"] == "pending" for row in backend.db.get_all_tus())
        assert backend.db.get_metadata("clang_batch_input") == ""
        seen.append(backend.db.get_metadata("clang_fact_frontend"))
        return False

    monkeypatch.setattr(backend, "_run_full_extraction", attempt)
    assert not backend._transition_to_lsp(published)
    assert backend.db is published and backend._frontend == "batch"
    assert published.get_metadata("clang_batch_input") == before
    assert published.get_metadata("clang_fact_frontend") == "batch"
    assert seen == ["lsp"]


def test_publish_exception_rolls_back(project, monkeypatch):
    assert build(project)
    backend, root, _ = project
    before = backend.db.get_metadata("clang_batch_input")
    (root / "a.c").write_text((root / "a.c").read_text() + "\nint extra(void) { return 2; }\n")

    def fail(*args):
        raise RuntimeError("publication injected failure")

    monkeypatch.setattr(BatchIndexer, "_validate_publication", fail)
    assert not build(project)
    assert backend.db.get_metadata("clang_batch_input") == before
    assert not backend.db._conn.execute("SELECT 1 FROM functions WHERE name='extra'").fetchone()


def test_compiler_binding_shadow_macro_redefinition_and_utf_columns(project):
    backend, root, _ = project
    (root / "a.c").write_text(
        '#include "shared.h"\nint global = 1;\n'
        "#define SWITCH 1\nint first(void) { return SWITCH; }\n"
        "#undef SWITCH\n#define SWITCH 2\nint second(void) { return SWITCH; }\n"
        "int utf(void) { /* 中文 */ global = global + 1; { int global = 9; return global; } }\n",
        encoding="utf-8",
    )
    assert build(project)
    db = backend.db
    definitions = {
        row[0]: row[1]
        for row in db._conn.execute(
            "SELECT f.name,m.start_line FROM function_macro_refs r JOIN functions f ON f.id=r.function_id JOIN macro_definitions m ON m.id=r.macro_id WHERE m.name='SWITCH'"
        )
    }
    assert definitions == {"first": 3, "second": 6}
    refs = list(
        db._conn.execute(
            "SELECT reference_line,access_kind,symbol_file FROM function_symbol_refs WHERE function_name='utf' AND symbol_name='global'"
        )
    )
    assert [tuple(row) for row in refs] == [(8, "read_write", "a.c")]
    from zscope.common.layout import clang_batch_cache_dir
    from zscope.retrieval.clang_batch import records

    uses = [
        row
        for path in clang_batch_cache_dir(root).glob("*.jsonl.gz")
        for row in records(path)
        if row.get("kind") == "symbol_reference" and row["owner"]["name"] == "utf"
    ]
    assert len(uses) == 2
    assert {use["location"]["column"] for use in uses} == {30, 39}


@pytest.mark.parametrize("count", [255, 256, 257, 512, 4096])
def test_many_homonyms_use_compiler_identity(project, count):
    backend, root, cdb = project
    source = root / "names.cpp"
    source.write_text(
        "\n".join(f"namespace n{i} {{ int same = {i}; }}" for i in range(count))
        + f"\nint selected() {{ return n{count - 1}::same; }}\n"
    )
    commands = json.loads(cdb.read_text())
    commands.append(
        {"file": str(source), "directory": str(root), "arguments": ["clang++", "-c", str(source)]}
    )
    cdb.write_text(json.dumps(commands))
    assert build(project)
    rows = list(
        backend.db._conn.execute(
            "SELECT symbol_name FROM function_symbol_refs WHERE function_name='selected'"
        )
    )
    assert [row[0] for row in rows] == [f"n{count - 1}::same"]


def test_missing_tool_handshake():
    assert find_indexer("zscope-indexer-does-not-exist-48323") is None


def test_probe_indexer_distinguishes_missing_and_incompatible(monkeypatch):
    import subprocess
    from zscope.retrieval import clang_batch

    monkeypatch.setattr(clang_batch.shutil, "which", lambda _cmd: None)
    assert clang_batch.probe_indexer("zscope-clang-indexer") == (None, "missing")

    monkeypatch.setattr(clang_batch.shutil, "which", lambda _cmd: "/usr/bin/fake-indexer")
    monkeypatch.setattr(
        clang_batch.subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args[0], 0, stdout=json.dumps({"protocol": "wrong"}), stderr=""
        ),
    )
    assert clang_batch.probe_indexer("zscope-clang-indexer") == (None, "incompatible")

    def boom(*args, **kwargs):
        raise OSError("exec failed")

    monkeypatch.setattr(clang_batch.subprocess, "run", boom)
    assert clang_batch.probe_indexer("zscope-clang-indexer") == (None, "probe_failed")


def _make_batch_db(tmp_path):
    from zscope.retrieval.knowledge_db import KnowledgeDB

    (tmp_path / "a.c").write_text("int f(void) { return 0; }\n", encoding="utf-8")
    cdb = tmp_path / "compile_commands.json"
    cdb.write_text(
        json.dumps([{"directory": str(tmp_path), "file": str(tmp_path / "a.c"), "arguments": ["clang", "-c", "a.c"]}]),
        encoding="utf-8",
    )
    db_rel = ".zscope_knowledge/code_knowledge.db"
    db = KnowledgeDB(str(tmp_path / db_rel))
    db.set_metadata("clang_fact_frontend", "batch")
    db._conn.execute(
        "INSERT INTO compilation_instances (context_id, command_id, source, manifest) VALUES (?, ?, ?, ?)",
        ("ctx-1", "cmd-1", str(tmp_path / "a.c"), "{}"),
    )
    db.commit()
    db.close()
    return cdb, db_rel


def test_auto_frontend_refuses_silent_downgrade_of_batch_db(tmp_path, monkeypatch, caplog):
    from zscope.retrieval import clang_batch
    from zscope.retrieval.knowledge_db import KnowledgeDB

    cdb, db_rel = _make_batch_db(tmp_path)
    monkeypatch.setattr(clang_batch, "probe_indexer", lambda _cmd: (None, "missing"))
    backend = ClangBackend(frontend="auto", clang_indexer_path="zscope-clang-indexer", db_path=db_rel)
    called = []
    monkeypatch.setattr(backend, "_transition_to_lsp", lambda _db: called.append(True) or True)
    with caplog.at_level("ERROR", logger="zscope.retrieval.clang_backend"):
        ok = backend.initialize(str(tmp_path), compile_commands_path=str(cdb))
    assert not ok
    assert not called
    assert "Refusing to silently downgrade" in caplog.text
    assert backend._status == "error"
    db = KnowledgeDB(str(tmp_path / db_rel))
    try:
        assert db.get_metadata("clang_fact_frontend") == "batch"
        assert db._conn.execute("SELECT COUNT(*) FROM compilation_instances").fetchone()[0] == 1
    finally:
        db.close()
        backend.close()


def test_auto_frontend_warns_when_falling_back_on_fresh_db(tmp_path, monkeypatch, caplog):
    from zscope.retrieval import clang_batch

    (tmp_path / "a.c").write_text("int f(void) { return 0; }\n", encoding="utf-8")
    cdb = tmp_path / "compile_commands.json"
    cdb.write_text(
        json.dumps([{"directory": str(tmp_path), "file": str(tmp_path / "a.c"), "arguments": ["clang", "-c", "a.c"]}]),
        encoding="utf-8",
    )
    monkeypatch.setattr(clang_batch, "probe_indexer", lambda _cmd: (None, "missing"))
    monkeypatch.delenv("Z_SCOPE_BUNDLE_ROOT", raising=False)
    backend = ClangBackend(
        frontend="auto",
        clang_indexer_path="zscope-clang-indexer",
        db_path=".zscope_knowledge/code_knowledge.db",
    )
    monkeypatch.setattr(backend, "_ensure_extractor", lambda: False)
    with caplog.at_level("WARNING", logger="zscope.retrieval.clang_backend"):
        ok = backend.initialize(str(tmp_path), compile_commands_path=str(cdb))
    assert not ok
    assert "reason=missing" in caplog.text
    assert "Z_SCOPE_BUNDLE_ROOT_set=False" in caplog.text
    backend.close()


def test_explicit_lsp_frontend_still_transitions_batch_db(tmp_path, monkeypatch):
    cdb, db_rel = _make_batch_db(tmp_path)
    backend = ClangBackend(frontend="lsp", clang_indexer_path="zscope-clang-indexer", db_path=db_rel)
    called = []
    monkeypatch.setattr(backend, "_transition_to_lsp", lambda _db: called.append(True) or True)
    try:
        assert backend.initialize(str(tmp_path), compile_commands_path=str(cdb))
        assert called == [True]
    finally:
        backend.close()


def test_system_declarations_are_covered_without_source_modeling(project):
    from types import SimpleNamespace
    from zscope.retrieval.code_index import CodeIndex
    from zscope.config.function_entry import FunctionEntry
    from test_incremental_semantic_modeling import modeler_for

    backend, root, cdb = project
    (root / "a.c").write_text(
        "#include <stdlib.h>\n#include <pthread.h>\n#include <stdio.h>\n"
        "int use(void) { void *p = malloc(8); free(p); pthread_mutex_t m; "
        'pthread_mutex_init(&m, NULL); pthread_mutex_destroy(&m); return puts("ok"); }\n',
        encoding="utf-8",
    )
    assert build(project)
    records = backend.get_callees("use", limit=100)
    assert all(r["callee_kind"] == "system_function" for r in records)
    assert all(r["callee_signature"] for r in records)
    # A macro-origin lookup may only have an unresolved name record; origin is
    # recovered from the compiler declaration, not from the API spelling.
    index = CodeIndex(root, cdb, backend=backend, indexing_config=SimpleNamespace(backend="clang"))
    assert (
        index.call_model_status(
            "pthread_mutex_init", "MACRO", {"callee_name": "pthread_mutex_init"}
        )
        == "standard_model"
    )
    graph = modeler_for(root, index, [])._collect_graph([FunctionEntry("use")])
    assert {k.name for k in graph.impls} == {"use"}
    assert not graph.unresolved
    assert {k.name for k, value in graph.external_models.items() if value == "standard_model"} >= {
        "malloc",
        "free",
        "pthread_mutex_init",
        "pthread_mutex_destroy",
    }
