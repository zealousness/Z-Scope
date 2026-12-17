"""Scale and concurrency regressions found in the indexing pipeline audit."""

import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest

from zscope.retrieval import indexing_identity as identity
from zscope.retrieval.clang_batch import BatchIndexer


@pytest.mark.parametrize("namespace", ["path", "cache"])
def test_broker_owner_can_join_worker_singleflight(namespace):
    # Keep a deadlock regression from hanging the whole pytest process.
    code = """
from pathlib import Path
from types import SimpleNamespace
import threading
from zscope.retrieval.clang_derived_cache import DerivedCache
from zscope.retrieval.clang_source_snapshot import DerivedSourceSnapshots
cache = DerivedCache()
views = DerivedSourceSnapshots(SimpleNamespace(project_root=Path.cwd()), cache, threading.local())
read = (lambda: views.path('probe.c')) if NAMESPACE == 'path' else (lambda: cache.compute('probe', 'key', lambda: {'ok': True}))
worker = threading.Thread(target=read, daemon=True)
worker.start()
assert cache.wakeup.wait(2)
assert read()
worker.join(2)
assert not worker.is_alive()
cache.close()
""".replace("NAMESPACE", repr(namespace))
    result = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, timeout=10
    )
    assert result.returncode == 0, result.stderr


def test_slow_directory_validation_does_not_block_other_file_hashes(tmp_path, monkeypatch):
    entered, release = threading.Event(), threading.Event()
    # Pause at the validator's directory call, outside the leaf filesystem I/O gate.
    original = identity._search_membership_by_raw

    def slow(*args, **kwargs):
        entered.set()
        assert release.wait(5)
        return original(*args, **kwargs)

    source = tmp_path / "fast.h"
    source.write_text("int a;\n")
    digest = identity.file_digest(source)
    validator = identity.InputValidator()
    monkeypatch.setattr(identity, "_search_membership_by_raw", slow)
    with ThreadPoolExecutor(2) as workers:
        first = workers.submit(validator.directories, [tmp_path])
        try:
            assert entered.wait(2)
            second = workers.submit(validator.dependencies, {str(source): digest})
            assert second.result(timeout=2)
        finally:
            release.set()
        assert first.result(timeout=2)


def test_shared_validation_only_reads_each_input_once(tmp_path, monkeypatch):
    source = tmp_path / "shared.h"
    source.write_text("int a;\n")
    expected = identity.file_digest(source)
    calls = []

    def digest(path):
        calls.append(path)
        return expected

    monkeypatch.setattr(identity, "file_digest", digest)
    validator = identity.InputValidator()
    with ThreadPoolExecutor(8) as workers:
        assert all(
            workers.map(lambda _: validator.dependencies({str(source): expected}), range(1000))
        )
    assert calls == [source]
    roots = validator.directories([tmp_path])
    with monkeypatch.context() as patch:
        patch.setattr(Path, "resolve", lambda *args: pytest.fail("warm root resolved again"))
        for _ in range(1000):
            assert validator.directories([tmp_path]) == roots
    (tmp_path / "new.h").write_text("int b;\n")
    assert not identity.InputValidator().searches(roots)


def make_importer(tmp_path):
    importer = BatchIndexer.__new__(BatchIndexer)
    importer.root, importer.stats = tmp_path, {}
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE native_identities(usr TEXT,kind TEXT,data TEXT)")
    conn.execute("CREATE INDEX identities ON native_identities(usr,kind)")
    declaration = {"definition_kind": "definition", "location": {"file": str(tmp_path / "a.c")}}
    conn.execute(
        "INSERT INTO native_identities VALUES (?,?,?)", ("g", "global", json.dumps(declaration))
    )
    return importer, SimpleNamespace(_conn=conn)


@pytest.mark.parametrize("budget", [0, 1 << 20])
def test_import_bindings_and_paths_survive_hot_cache_eviction(tmp_path, monkeypatch, budget):
    importer, stage = make_importer(tmp_path)
    try:
        with importer._import_session():
            importer._native_cache.max_bytes = budget
            importer._native_sources.budget = budget
            expected = importer._native_binding(stage, "global", {"usr": "g", "name": "g"}, {})
            assert expected["target_file"] == "a.c"
            for i in range(20):
                importer._native_binding(stage, "global", {"usr": str(i), "name": str(i)}, {})
            with monkeypatch.context() as patch:
                patch.setattr(
                    Path, "resolve", lambda *args: pytest.fail("import resolved a warm path")
                )
                for _ in range(1000):
                    assert importer._relative(str(tmp_path / "a.c")) == "a.c"
                    assert (
                        importer._native_binding(stage, "global", {"usr": "g", "name": "g"}, {})
                        == expected
                    )
            assert importer.stats["identity_queries"] == 21
    finally:
        stage._conn.close()


def test_import_type_layout_and_ambiguity_are_not_cached_by_name(tmp_path):
    importer, stage = make_importer(tmp_path)
    types = {}
    for number, fingerprint in enumerate(("A", "B"), 1):
        file = f"{number}.h"
        types["Item", "struct", file, 1] = {
            "id": number,
            "name": "Item",
            "kind": "struct",
            "file_path": file,
            "start_line": 1,
            "end_line": 2,
        }
        declaration = {
            "target": {"definition_hash": fingerprint},
            "type_kind": "struct",
            "begin": {"file": str(tmp_path / file), "line": 1},
        }
        stage._conn.execute(
            "INSERT INTO native_identities VALUES (?,?,?)",
            ("item", "type", json.dumps(declaration)),
        )
    try:
        with importer._import_session():
            for fingerprint, expected in (("A", 1), ("B", 2), ("", None)):
                result = importer._native_binding(
                    stage,
                    "type",
                    {"usr": "item", "name": "Item", "definition_hash": fingerprint},
                    types,
                )
                assert result["id"] == expected
                assert bool(result["reason"]) == (expected is None)
    finally:
        stage._conn.close()


@pytest.mark.skipif(os.name == "nt", reason="native C++ unit test runs in Linux")
def test_native_function_owner_lookup(tmp_path):
    compiler = shutil.which("g++") or shutil.which("clang++")
    if not compiler:
        pytest.skip("C++ compiler required")
    root = Path(__file__).resolve().parents[1]
    executable = tmp_path / "ownership"
    subprocess.run(
        [
            compiler,
            "-std=c++17",
            "-O2",
            "-I",
            str(root / "native/clang-indexer"),
            str(root / "tests/fixtures/clang_function_ownership.cpp"),
            "-o",
            str(executable),
        ],
        check=True,
        capture_output=True,
        timeout=60,
    )
    result = subprocess.run([str(executable)], capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("include_all_names", [False, True])
def test_search_membership_scandir_matches_os_walk_semantics(tmp_path, include_all_names):
    root = tmp_path / "inc"
    (root / "sub" / "nested").mkdir(parents=True)
    (root / "sub" / "keep.h").write_text("int a;\n")
    (root / "sub" / "nested" / "excluded.h").write_text("int b;\n")
    (root / ".git").mkdir()
    (root / ".git" / "HEAD").write_text("ref: main\n")
    (root / ".zscope_cache").mkdir()
    (root / ".zscope_cache" / "tmp.db").write_text("x\n")
    (root / "skip_dir").mkdir()
    (root / "skip_dir" / "ignored.h").write_text("int c;\n")
    ext = tmp_path / "external_dir"
    ext.mkdir()
    (ext / "ext.h").write_text("int d;\n")
    if os.name != "nt":
        os.symlink(root / "sub" / "keep.h", root / "link_file.h")
        os.symlink(ext, root / "link_dir")
        os.symlink(root / "skip_dir", root / "link_to_skip")
        os.symlink(tmp_path / "does_not_exist.h", root / "broken.h")

    excludes = [root / "skip_dir", root / "sub" / "nested" / "excluded.h"]
    excluded = {p.resolve() for p in excludes}
    excluded_parents = {parent for p in excluded for parent in p.parents}
    ignored = {".git", ".zscope_bc", "clang_batch_cache", "__pycache__"}

    ref_entries = []
    for current, directories, files in os.walk(root.resolve()):
        directories[:] = sorted(
            name
            for name in directories
            if include_all_names
            or (
                name not in ignored
                and not name.startswith(".zscope")
                and (Path(current) / name).resolve() not in excluded
            )
        )
        for name in sorted(directories + files):
            path = Path(current) / name
            if not include_all_names and path in excluded:
                continue
            if (
                not include_all_names
                and name in directories
                and path in excluded_parents
                and not path.is_symlink()
            ):
                continue
            ref_entries.append(
                (path.relative_to(root.resolve()).as_posix(), os.readlink(path) if path.is_symlink() else "")
            )
    expected = {str(root.resolve()): (identity.digest_json(ref_entries), tuple(ref_entries))}
    observed = identity._search_membership(
        [root], exclude_paths=excludes, include_all_names=include_all_names
    )
    assert observed == expected


def test_input_validation_pass_shares_checks_and_detects_post_pass_edits(tmp_path, monkeypatch):
    from zscope.retrieval.build_context import context_input_status, input_validation_pass

    src = tmp_path / "unit.c"
    hdr = tmp_path / "inc" / "common.h"
    hdr.parent.mkdir()
    src.write_text('#include "common.h"\nint f(void) { return 0; }\n')
    hdr.write_text("#define X 1\n")
    cdb = tmp_path / "compile_commands.json"
    cdb.write_text("[]")
    cmd = identity.command_identity(
        {"file": str(src), "directory": str(tmp_path), "arguments": ["clang", "-c", str(src)]},
        tmp_path,
    )
    cmd_id = identity.digest_json(cmd)
    context = {
        "source": str(src),
        "build_context_id": "bc-1",
        "status": "indexed",
        "dependencies_complete": True,
        "dependencies": {
            str(src): identity.file_digest(src),
            str(hdr): identity.file_digest(hdr),
            str(cdb): identity.file_digest(cdb),
        },
        "compilation_database": {"path": str(cdb), "sha256": identity.file_digest(cdb)},
        "command": cmd,
        "command_id": cmd_id,
        "search_directories": identity.search_directories_snapshot([hdr.parent]),
        "search_excludes": [],
        "include_probes": {
            "version": "zscope.include-probes.v1",
            "search_directories": [str(hdr.parent)],
            "queries": [],
        },
    }

    walks = 0
    original_walk = identity._walk_membership_root

    def counted_walk(*args, **kwargs):
        nonlocal walks
        walks += 1
        return original_walk(*args, **kwargs)

    monkeypatch.setattr(identity, "_walk_membership_root", counted_walk)
    with input_validation_pass():
        for _ in range(10):
            assert context_input_status(context) == "current"
    assert walks == 1

    # After exiting the pass, live edits must be caught immediately on the next check.
    (hdr.parent / "shadow.h").write_text("#define X 2\n")
    assert context_input_status(context) == "stale_include_search"
    (hdr.parent / "shadow.h").unlink()
    hdr.write_text("#define X 3\n")
    assert context_input_status(context) == "stale_build_dependencies"


def test_compilation_facts_owner_usr_and_symbol_queries_use_dedicated_indexes(tmp_path):
    from zscope.retrieval.knowledge_db import KnowledgeDB

    db = KnowledgeDB(str(tmp_path / "knowledge.db"))
    try:
        conn = db._conn
        for context in ("bc-1", "bc-2"):
            conn.execute(
                "INSERT INTO compilation_instances(context_id,command_id,source,manifest) "
                "VALUES(?,?,?,?)",
                (context, context, "src.c", "{}"),
            )
            conn.executemany(
                "INSERT INTO compilation_facts "
                "(context_id,sequence,kind,file_path,symbol,owner_usr,data) VALUES(?,?,?,?,?,?,?)",
                (
                    (
                        context,
                        i,
                        "program_function" if i % 2 == 0 else "program_access",
                        "src.c",
                        f"f{i // 2}",
                        f"c:@F@f{i // 2}",
                        json.dumps({"context": context, "sequence": i}),
                    )
                    for i in range(1000)
                ),
            )

        # Exercise the real query on a freshly published database without ANALYZE.
        for symbol, field in (("c:@F@f123", "owner_usr"), ("f123", "symbol")):
            statements = []
            conn.set_trace_callback(statements.append)
            try:
                records = db.get_compilation_facts(
                    "bc-1", symbol=symbol, kinds=("program_access", "program_function")
                )
            finally:
                conn.set_trace_callback(None)
            assert records == [
                {"context": "bc-1", "sequence": 246},
                {"context": "bc-1", "sequence": 247},
            ]
            query = next(sql for sql in statements if "FROM compilation_facts" in sql)
            plan = " ".join(str(row[3]) for row in conn.execute("EXPLAIN QUERY PLAN " + query))
            assert f"{field}=?" in plan, plan
    finally:
        db.close()
