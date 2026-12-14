"""Real native authority must expire when its emitting inputs lose currency.

Only read-only digest/stat views change after the real factory has authorized
the physical host glibc declarations. No shared tool, library or header is edited.
"""

from __future__ import annotations

import json
import os
import stat
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_instance_analysis import _native_config, _native_index
from test_job_bound_completion import binding
from test_job_bound_instance_results import settled_context, settle, queue_status, trusted
from zscope.config.function_entry import FunctionEntry
from zscope.core.analysis.analyzer import Analyzer
from zscope.orchestration.entry_instances import plan_entry_instances
from zscope.orchestration.instance_semantics_context import exact_inputs_current
from zscope.orchestration.parallel_analyzer import ParallelAnalyzer
from zscope.retrieval.clang_backend import ClangBackend
from zscope.retrieval.instance_index import wrap_scoped_code_index
from zscope.retrieval import indexing_identity
from zscope.semantics import instance_semantics
from zscope.semantics.instance_semantics import materialize_effect_semantics


@pytest.fixture(scope="module")
def native_project(tmp_path_factory):
    tmp_path = tmp_path_factory.mktemp("native-currentness-r33")
    executable = os.environ.get("Z_SCOPE_TEST_CLANG_INDEXER")
    assert executable and Path(executable).is_file(), "real native tool required; no skip"
    source = tmp_path / "unit.c"
    source.write_text(
        "#include <stdlib.h>\nvoid f(void){void *p=malloc(4);free(p);}\n", encoding="utf-8"
    )
    cdb = tmp_path / "compile_commands.json"
    cdb.write_text(
        json.dumps(
            [
                dict(
                    directory=str(tmp_path),
                    file=str(source),
                    arguments=["clang", "-c", str(source)],
                )
            ]
        ),
        encoding="utf-8",
    )
    # The semantics authority is an ordinary project file.  It must exist
    # before the native namespace receipt is captured; creating it afterwards
    # is correctly treated as a new include-search member.
    from zscope.config.project_semantics import render_empty_project_semantics

    (tmp_path / "zscope.semantics.yaml").write_text(
        render_empty_project_semantics(), encoding="utf-8"
    )
    protected = pytest.MonkeyPatch()
    protected.setattr(ClangBackend, "_ensure_extractor", lambda self: pytest.fail("LSP"))
    backend = ClangBackend(frontend="batch", clang_indexer_path=executable, max_threads=1)
    assert backend.initialize(str(tmp_path), compile_commands_path=str(cdb))
    index = _native_index(backend, tmp_path, cdb)
    plan = plan_entry_instances(index, [FunctionEntry("f", file_path="unit.c")])
    assert len(plan.instances) == 1
    try:
        yield index, plan, tmp_path, cdb
    finally:
        backend.close()
        protected.undo()


@pytest.fixture
def native_context(native_project):
    index, plan, tmp_path, cdb = native_project
    parallel = ParallelAnalyzer(_native_config(tmp_path, cdb, tmp_path), code_index=index)
    try:
        context = parallel.freeze_instance_semantics(plan)
        assert not context.unavailable, context.unavailable
        (snapshot,) = context.snapshots.values()
        assert context.require(snapshot.scope) is snapshot
        local, overlay = materialize_effect_semantics(snapshot)
        assert "malloc" in local.allocators and "free" in local.deallocators
        assert overlay["symbol_origins"]["malloc"] == instance_semantics.ORIGIN_SYSTEM_RECEIPT
        assert overlay["symbol_origins"]["free"] == instance_semantics.ORIGIN_SYSTEM_RECEIPT
        scoped = wrap_scoped_code_index(index, snapshot.scope)
        (record,) = scoped.get_build_contexts(snapshot.scope.source)
        binary = record["tool"]["binary"]
        assert binary["shared_libraries"], "real dynamically linked indexer required"
        yield SimpleNamespace(
            context=context,
            snapshot=snapshot,
            scoped=scoped,
            record=record,
            parallel=parallel,
            plan=plan,
            binary=binary,
            index=index,
        )
    finally:
        parallel.close()


def digest_view(monkeypatch, path, value):
    original = indexing_identity.file_digest

    def observed(candidate):
        return value if Path(candidate) == path else original(candidate)

    monkeypatch.setattr(indexing_identity, "file_digest", observed)
    # The immutable S01 module imports the same read-only digest operation.
    monkeypatch.setattr(instance_semantics, "file_digest", observed)


def trust_view(monkeypatch, path, change):
    original_lstat = Path.lstat
    original_resolve = Path.resolve

    def observed(candidate):
        info = original_lstat(candidate)
        if candidate != path:
            return info
        if change == "missing":
            raise FileNotFoundError(str(candidate))
        fields = list(info)
        if change == "uid":
            fields[4] = 1000
        elif change == "group_write":
            fields[0] |= stat.S_IWGRP
        elif change == "other_write":
            fields[0] |= stat.S_IWOTH
        elif change == "symlink":
            fields[0] = stat.S_IFLNK | 0o777
        else:
            raise AssertionError(change)
        return os.stat_result(fields)

    def resolved(candidate, *args, **kwargs):
        physical_header = candidate in {
            Path("/usr/include/stdlib.h"),
            Path("/usr/include/features.h"),
        }
        if change == "symlink" and (
            candidate == path or (physical_header and path in candidate.parents)
        ):
            return Path("/controlled-untrusted-installation") / candidate.name
        return original_resolve(candidate, *args, **kwargs)

    monkeypatch.setattr(Path, "lstat", observed)
    monkeypatch.setattr(Path, "resolve", resolved)


def assert_revoked(native):
    assert not exact_inputs_current(native.scoped, native.snapshot.scope)
    assert not native.context.is_current(native.snapshot)
    with pytest.raises(ValueError, match="instance_semantics_not_current"):
        native.context.require(native.snapshot.scope)


def test_real_glibc_authority_stays_current(native_context):
    native = native_context
    assert exact_inputs_current(native.scoped, native.snapshot.scope)
    native.parallel.require_current_instance_inputs()
    assert native.context.require(native.snapshot.scope) is native.snapshot


@pytest.mark.parametrize("input_kind", ["binary", "library"])
@pytest.mark.parametrize("change", ["changed", "missing", "unknown"])
def test_native_bytes_change_revokes_frozen_authority(
    native_context, monkeypatch, input_kind, change
):
    native = native_context
    path = Path(
        native.binary["path"]
        if input_kind == "binary"
        else next(iter(native.binary["shared_libraries"]))
    )
    digest_view(
        monkeypatch, path, {"changed": "0" * 64, "missing": "missing", "unknown": ""}[change]
    )
    assert_revoked(native)


@pytest.mark.parametrize("header", ["stdlib.h", "features.h"])
@pytest.mark.parametrize("change", ["uid", "group_write", "other_write"])
def test_header_ownership_and_modes_do_not_revoke_compiler_evidence(
    native_context, monkeypatch, header, change
):
    trust_view(monkeypatch, Path("/usr/include") / header, change)
    assert native_context.context.require(native_context.snapshot.scope) is native_context.snapshot


@pytest.mark.parametrize("component", ["/usr/include", "/usr", "/"])
@pytest.mark.parametrize("change", ["uid", "group_write"])
def test_parent_ownership_and_modes_do_not_revoke_compiler_evidence(
    native_context, monkeypatch, component, change
):
    trust_view(monkeypatch, Path(component), change)
    assert native_context.context.require(native_context.snapshot.scope) is native_context.snapshot


@pytest.mark.parametrize("observed", ["missing", "0" * 64])
def test_declaration_content_change_revokes_the_model(native_context, monkeypatch, observed):
    digest_view(monkeypatch, Path("/usr/include/stdlib.h"), observed)
    assert not native_context.context.is_current(native_context.snapshot)
    with pytest.raises(ValueError, match="instance_semantics_not_current"):
        native_context.context.require(native_context.snapshot.scope)


@pytest.mark.parametrize(
    "field", ["tool", "binary", "path", "sha256", "shared_libraries", "loader"]
)
def test_missing_native_identity_is_unknown_after_freeze(native_context, monkeypatch, field):
    native = native_context
    original = native.index.get_build_contexts

    def observed(*args, **kwargs):
        records = deepcopy(original(*args, **kwargs))
        for record in records:
            if record["build_context_id"] != native.snapshot.scope.build_context_id:
                continue
            if field == "tool":
                record.pop("tool")
            elif field == "binary":
                record["tool"].pop("binary")
            elif field == "loader":
                record["tool"]["binary"]["unverified_loader_run"] = "unknown"
            else:
                record["tool"]["binary"].pop(field)
        return records

    # Only the subsequent persisted-record read becomes incomplete. The native
    # factory and initial exact context are real and remain unmodified.
    monkeypatch.setattr(native.index, "get_build_contexts", observed)
    assert_revoked(native)


@pytest.mark.parametrize("change", ["binary", "library", "header"])
def test_actual_consumer_guard_and_collection_cannot_keep_old_effects(
    native_context, monkeypatch, change
):
    native = native_context
    batch = native.parallel.open_instance_batch(native.plan)
    try:
        native.parallel.run_instance_batch(batch, [native.snapshot.scope.identity])
        native.parallel.require_instance_collection_closed(
            batch, identity=native.snapshot.scope.identity
        )
        if change == "header":
            digest_view(monkeypatch, Path("/usr/include/stdlib.h"), "0" * 64)
        else:
            path = Path(
                native.binary["path"]
                if change == "binary"
                else next(iter(native.binary["shared_libraries"]))
            )
            digest_view(monkeypatch, path, "0" * 64)
        with pytest.raises(ValueError, match="instance_semantics_not_current"):
            native.parallel.require_current_instance_inputs()
        with pytest.raises(ValueError, match="instance_semantics_not_current"):
            native.parallel.require_instance_collection_closed(
                batch, identity=native.snapshot.scope.identity
            )
        entry, scope = batch.scoped_entries[0]
        with pytest.raises(ValueError, match="instance_semantics_not_current"):
            native.parallel._instance_semantic_snapshot(scope)
    finally:
        native.parallel.abandon_instance_batch(batch)


@pytest.mark.parametrize("change", ["binary", "library", "header"])
def test_actual_analyzer_constructor_and_recovery_identity_recheck(
    native_context, monkeypatch, change
):
    from zscope.orchestration.jobs.scan_work import current_recovery_identity

    native = native_context
    before = current_recovery_identity(
        analyzer=native.parallel,
        job_id="native-currentness",
        input_revision="current-input",
        plan_fingerprint="a" * 64,
    )
    assert before.semantics_digest == native.context.manifest_digest()
    if change == "header":
        digest_view(monkeypatch, Path("/usr/include/stdlib.h"), "0" * 64)
    else:
        path = Path(
            native.binary["path"]
            if change == "binary"
            else next(iter(native.binary["shared_libraries"]))
        )
        digest_view(monkeypatch, path, "0" * 64)
    with pytest.raises(ValueError, match="instance_semantics_not_current"):
        Analyzer(
            native.parallel.base_config,
            code_index=native.scoped,
            instance_scope=native.snapshot.scope,
            instance_semantics_snapshot=native.snapshot,
            instance_semantics_current=native.context.is_current,
        )
    with pytest.raises(ValueError, match="instance_semantics_not_current"):
        current_recovery_identity(
            analyzer=native.parallel,
            job_id="native-currentness",
            input_revision="current-input",
            plan_fingerprint="a" * 64,
        )


@pytest.mark.parametrize("change", ["binary", "library", "header"])
def test_real_store_queue_rejects_revoked_native_guard(
    native_context, settled_context, monkeypatch, change
):
    """Actual SQL/claim consumer with controlled neutral codec data and a real native guard.

    This does not claim native producer closure: that remains the strict collection
    test above and the existing partial-recovery integration suite.
    """
    native = native_context
    native.parallel.require_current_instance_inputs()
    if change == "header":
        digest_view(monkeypatch, Path("/usr/include/stdlib.h"), "0" * 64)
    else:
        path = Path(
            native.binary["path"]
            if change == "binary"
            else next(iter(native.binary["shared_libraries"]))
        )
        digest_view(monkeypatch, path, "0" * 64)
    with pytest.raises(ValueError, match="instance_semantics_not_current"):
        settle(settled_context, input_current_guard=native.parallel.require_current_instance_inputs)
    assert queue_status(settled_context[7], settled_context[8]) == "active"
    assert trusted(settled_context) == ()


def test_real_store_late_native_revocation_cannot_publish_receipt(
    native_context, settled_context, monkeypatch
):
    native = native_context
    queue = settled_context[7]
    original = queue.settle

    def actual_settlement_then_change(*args, **kwargs):
        result = original(*args, **kwargs)
        digest_view(monkeypatch, Path(native.binary["path"]), "0" * 64)
        return result

    monkeypatch.setattr(queue, "settle", actual_settlement_then_change)
    def guard():
        native.parallel.require_current_instance_scope(native.snapshot.scope)

    with pytest.raises(ValueError, match="instance_semantics_not_current"):
        settle(settled_context, input_current_guard=guard)
    # Store and queue are distinct transactions: the committed queue is retained,
    # but no bound receipt or settlement acknowledgement is published.
    assert queue_status(queue, settled_context[8]) == "completed"
    assert trusted(settled_context) == ()


def test_scoped_recovery_reuses_frozen_digests_but_rechecks_native_inputs(native_context, monkeypatch):
    from zscope.orchestration import instance_semantics_context as semantics
    from zscope.orchestration.jobs.scan_work import current_recovery_identity

    native = native_context
    context = native.context
    # The fixture can be shared with earlier tests. Start with a new cache.
    from dataclasses import replace

    fresh = replace(context)
    monkeypatch.setattr(native.parallel, "_instance_semantics_context", fresh)
    original = semantics._digest
    manifest_calls = 0
    dependency_calls = 0

    def count(value):
        nonlocal dependency_calls
        if isinstance(value, dict) and "scopes" in value:
            dependency_calls += 1
        return original(value)

    manifest = semantics.semantics_manifest_digest

    def count_manifest(values):
        nonlocal manifest_calls
        manifest_calls += 1
        return manifest(values)

    monkeypatch.setattr(semantics, "_digest", count)
    monkeypatch.setattr(semantics, "semantics_manifest_digest", count_manifest)
    kwargs = {
        "analyzer": native.parallel,
        "job_id": "native-currentness",
        "input_revision": "current-input",
        "plan_fingerprint": "a" * 64,
    }
    identity = current_recovery_identity(**kwargs)
    for _ in range(3):
        assert current_recovery_identity(**kwargs, scope=native.snapshot.scope) == identity
    assert (manifest_calls, dependency_calls) == (1, 1)
    digest_view(monkeypatch, Path(native.binary["path"]), "0" * 64)
    with pytest.raises(ValueError, match="instance_semantics_not_current"):
        current_recovery_identity(**kwargs, scope=native.snapshot.scope)


@pytest.mark.parametrize("change", ["uid", "group_write"])
@pytest.mark.parametrize("consumer", ["require", "classifier"])
def test_removed_used_header_receipt_cannot_retain_standard_authority(
    native_context, monkeypatch, change, consumer
):
    from zscope.orchestration.parallel_analyzer import _InstanceEntryLookupIndex

    native = native_context
    header = "/usr/include/features.h"
    assert header in native.record["dependencies"]
    assert "/usr/include/stdlib.h" in native.record["dependencies"]
    ((entry, scope),) = native.parallel._current_instance_entries(native.plan)
    assert scope == native.snapshot.scope
    lookup = _InstanceEntryLookupIndex(native.index, scope, entry, semantics_context=native.context)
    assert lookup.call_model_status("malloc", "f") == "standard_model"
    assert lookup.call_model_status("free", "f") == "standard_model"
    original = native.index.get_build_contexts

    def observed(*args, **kwargs):
        records = deepcopy(original(*args, **kwargs))
        for record in records:
            if record["build_context_id"] == scope.build_context_id:
                record["dependencies"].pop(header)
        return records

    # Only the later read loses one actually used dependency receipt. Native
    # facts, source, build identity, complete flag and stdlib receipt stay real.
    monkeypatch.setattr(native.index, "get_build_contexts", observed)
    (current,) = native.scoped.get_build_contexts(scope.source)
    assert current["build_context_id"] == native.record["build_context_id"]
    assert current["source"] == native.record["source"]
    assert current["dependencies_complete"] is True
    assert current["dependencies"] == {
        path: digest for path, digest in native.record["dependencies"].items() if path != header
    }
    trust_view(monkeypatch, Path(header), change)
    with pytest.raises(ValueError, match="instance_semantics_not_current"):
        if consumer == "require":
            native.context.require(scope)
        else:
            lookup.call_model_status("malloc", "f")
    assert not native.context.is_current(native.snapshot)


def test_native_without_standard_authority_does_not_require_unused_glibc_headers(
    tmp_path, monkeypatch
):
    from zscope.orchestration.parallel_analyzer import _InstanceEntryLookupIndex

    executable = os.environ.get("Z_SCOPE_TEST_CLANG_INDEXER")
    assert executable and Path(executable).is_file(), "real native tool required; no skip"
    source = tmp_path / "unit.c"
    source.write_text("void f(void){}\n", encoding="utf-8")
    cdb = tmp_path / "compile_commands.json"
    cdb.write_text(
        json.dumps(
            [
                dict(
                    directory=str(tmp_path),
                    file=str(source),
                    arguments=["clang", "-c", str(source)],
                )
            ]
        ),
        encoding="utf-8",
    )
    from zscope.config.project_semantics import render_empty_project_semantics

    (tmp_path / "zscope.semantics.yaml").write_text(
        render_empty_project_semantics(), encoding="utf-8"
    )
    monkeypatch.setattr(ClangBackend, "_ensure_extractor", lambda self: pytest.fail("LSP"))
    backend = ClangBackend(frontend="batch", clang_indexer_path=executable, max_threads=1)
    assert backend.initialize(str(tmp_path), compile_commands_path=str(cdb))
    index = _native_index(backend, tmp_path, cdb)
    parallel = ParallelAnalyzer(_native_config(tmp_path, cdb, tmp_path), code_index=index)
    try:
        plan = plan_entry_instances(index, [FunctionEntry("f", file_path="unit.c")])
        assert len(plan.instances) == 1
        context = parallel.freeze_instance_semantics(plan)
        assert not context.unavailable, context.unavailable
        (snapshot,) = context.snapshots.values()
        assert context.require(snapshot.scope) is snapshot
        local, overlay = materialize_effect_semantics(snapshot)
        assert "malloc" not in local.allocators and "free" not in local.deallocators
        assert instance_semantics.ORIGIN_SYSTEM_RECEIPT not in overlay["symbol_origins"].values()
        scoped = wrap_scoped_code_index(index, snapshot.scope)
        (record,) = scoped.get_build_contexts(snapshot.scope.source)
        for header in ("/usr/include/stdlib.h", "/usr/include/features.h"):
            assert header not in record["dependencies"]
        ((entry, scope),) = parallel._current_instance_entries(plan)
        lookup = _InstanceEntryLookupIndex(index, scope, entry, semantics_context=context)
        assert lookup.call_model_status("malloc", "f") == "source_unavailable"
        # Unused physical headers cannot become new prerequisites for this
        # actual native snapshot, which grants no standard-library authority.
        for header in ("/usr/include/stdlib.h", "/usr/include/features.h"):
            trust_view(monkeypatch, Path(header), "uid")
        assert context.require(scope) is snapshot
        parallel.require_current_instance_inputs()
        assert lookup.call_model_status("malloc", "f") == "source_unavailable"
    finally:
        parallel.close()
        backend.close()


def test_db_mutation_stamp_stable_across_threads_and_invalidates_on_write(tmp_path):
    """Cross-thread readers share one warm DB stamp without thrashing, yet fail closed on writes."""
    import sqlite3
    import threading
    from zscope.retrieval.code_index import _JobRuntimeOutputs
    from zscope.retrieval.knowledge_db import KnowledgeDB

    db_path = tmp_path / "code_knowledge.db"
    db = KnowledgeDB(str(db_path))
    try:
        # Simulate prior indexing writes on MainThread so conn.total_changes > 0.
        db._conn.execute("CREATE TABLE IF NOT EXISTS _stamp_probe (id INTEGER PRIMARY KEY, v TEXT)")
        db._conn.execute("INSERT INTO _stamp_probe (v) VALUES ('init')")
        db._conn.commit()
        assert db._conn.total_changes > 0

        runtime = object.__new__(_JobRuntimeOutputs)
        runtime._native_db = db
        runtime._lock = threading.RLock()
        runtime._stamp_epoch = 0
        runtime._conn_watermarks = {}

        stamp_main_1 = runtime._db_mutation_stamp()
        assert stamp_main_1 is not None

        worker_stamps: list[object] = []

        def read_in_worker() -> None:
            assert db._conn.total_changes == 0
            worker_stamps.append(runtime._db_mutation_stamp())

        t = threading.Thread(target=read_in_worker)
        t.start()
        t.join()
        assert worker_stamps == [stamp_main_1]
        assert runtime._db_mutation_stamp() == stamp_main_1

        # An external connection committing a write must invalidate the stamp immediately.
        ext = sqlite3.connect(str(db_path))
        try:
            ext.execute("UPDATE _stamp_probe SET v = 'mutated' WHERE id = 1")
            ext.commit()
        finally:
            ext.close()
        stamp_after_ext = runtime._db_mutation_stamp()
        assert stamp_after_ext is not None and stamp_after_ext != stamp_main_1

        # A write on the same connection must also invalidate immediately.
        db._conn.execute("UPDATE _stamp_probe SET v = 'same_conn' WHERE id = 1")
        # Uncommitted transaction must fail closed (None).
        assert runtime._db_mutation_stamp() is None
        db._conn.commit()
        stamp_after_same = runtime._db_mutation_stamp()
        assert stamp_after_same is not None and stamp_after_same != stamp_after_ext
    finally:
        db.close()


def test_runtime_namespace_view_tolerates_declared_temp_rename_and_rejects_undeclared(
    tmp_path, monkeypatch
):
    """Declared transient outputs renamed mid-check do not cause spurious defers; undeclared/symlinks fail closed."""
    from zscope.retrieval import indexing_identity

    src_dir = tmp_path / "src"
    src_dir.mkdir()
    header = src_dir / "a.h"
    header.write_text("int a(void);\n", encoding="utf-8")
    run_dir = tmp_path / "run"
    run_dir.mkdir()

    raw = indexing_identity.search_directories_snapshot([src_dir])
    view = indexing_identity._RuntimeNamespaceView(
        raw,
        (),
        [header],
        [],
        footprint_roots=(run_dir,),
    )
    owner_tmp = run_dir / "owner.json.tmp"
    owner_final = run_dir / "owner.json"
    view.declare(owner_tmp)
    view.declare(owner_final)
    assert view.current(raw) is True

    # Simulate owner.py creating owner.json.tmp, view.current() enumerating it via
    # _search_membership, and owner.py atomically renaming it to owner.json before lstat().
    owner_tmp.write_text('{"pid": 1}', encoding="utf-8")
    real_search = indexing_identity._search_membership

    def race_search(roots, *, exclude_paths=(), include_all_names=False):
        res = real_search(roots, exclude_paths=exclude_paths, include_all_names=include_all_names)
        if include_all_names and owner_tmp.exists():
            os.replace(owner_tmp, owner_final)
        return res

    monkeypatch.setattr(indexing_identity, "_search_membership", race_search)
    assert view.current(raw) is True
    assert not owner_tmp.exists() and owner_final.exists()

    # An undeclared file in run_dir must still fail closed immediately.
    monkeypatch.setattr(indexing_identity, "_search_membership", real_search)
    stray = run_dir / "stray.txt"
    stray.write_text("unexpected", encoding="utf-8")
    assert view.current(raw) is False
    stray.unlink()
    assert view.current(raw) is True

    # A declared file replaced by a symlink must still fail closed immediately.
    owner_tmp.symlink_to(header)
    assert view.current(raw) is False


def test_runtime_input_validator_searches_does_not_starve_heartbeat_under_concurrency(tmp_path):
    """_RuntimeInputValidator.searches() must not hold jobs.db BEGIN IMMEDIATE across view.current()."""
    import threading
    import time
    from concurrent.futures import ThreadPoolExecutor
    from contextlib import contextmanager
    from test_scan_jobs import make_project, start_job, store_for
    from zscope.orchestration.jobs.models import JobError
    from zscope.orchestration.jobs.service import ScanJobService
    from zscope.retrieval import indexing_identity
    from zscope.retrieval.code_index import _JobRuntimeOutputs

    project = make_project(tmp_path)
    service = ScanJobService(project / "zscope.yaml", spawn_owner=False)
    created = start_job(service, request_id="lock-contention-test")
    store = store_for(project)
    job = store.get_job(created["job_id"])
    assert job is not None

    class _SlowView:
        excludes = ()

        def __init__(self) -> None:
            self.allow = True
            self.in_view = threading.Event()

        def current(self, expected):
            self.in_view.set()
            time.sleep(0.05)
            return self.allow

    view = _SlowView()
    owner = object.__new__(_JobRuntimeOutputs)
    owner._lock = threading.RLock()
    owner._all_namespace_views = (view,)
    owner._issued = lambda: None
    owner.native_current = lambda builds=None: True

    @contextmanager
    def _binding():
        with store.bound_attempt(
            job_id=job["job_id"],
            run_id=job["run_id"],
            owner_token=job["owner_token"],
            expected_input_revision=job["input_revision"],
        ):
            yield

    owner.binding = _binding
    validator = indexing_identity._RuntimeInputValidator(view, owner)

    heartbeat_errors = []
    search_errors = []

    def run_search(_idx: int) -> bool:
        try:
            return validator.searches({"dummy": True})
        except Exception as exc:
            search_errors.append(exc)
            return False

    def run_heartbeats() -> int:
        view.in_view.wait(timeout=2.0)
        ok = 0
        for _ in range(10):
            try:
                assert store.heartbeat(
                    job["job_id"], owner_token=job["owner_token"], at="2026-12-11T00:00:00Z"
                )
                ok += 1
            except Exception as exc:
                heartbeat_errors.append(exc)
            time.sleep(0.01)
        return ok

    with ThreadPoolExecutor(max_workers=17) as pool:
        hb_fut = pool.submit(run_heartbeats)
        search_futs = [pool.submit(run_search, i) for i in range(16)]
        results = [f.result(timeout=10) for f in search_futs]
        hb_ok = hb_fut.result(timeout=10)

    assert not search_errors and all(results)
    assert not heartbeat_errors and hb_ok == 10

    # Fail-closed when view rejects or attempt is superseded.
    view.allow = False
    assert validator.searches({"dummy": True}) is False
    view.allow = True
    current = store.get_job(job["job_id"])
    assert current is not None
    store.update_job(
        job["job_id"], expected_revision=int(current["revision"]), updates={"owner_token": "tok-superseded"}
    )
    with pytest.raises(JobError):
        validator.searches({"dummy": True})


def test_search_membership_next_wave_singleflight_is_linearizable_and_coalesced(
    tmp_path: Path, monkeypatch
) -> None:
    """Next-wave singleflight must never reuse a pre-mutation walk for post-mutation callers."""
    import threading
    from concurrent.futures import ThreadPoolExecutor
    from zscope.retrieval import indexing_identity as ii

    root = tmp_path / "src"
    root.mkdir()
    (root / "a.h").write_text("#define A 1\n", encoding="utf-8")

    entered_first = threading.Event()
    release_first = threading.Event()
    walk_calls = 0
    walk_lock = threading.Lock()
    orig_walk = ii._walk_membership_root

    def instrumented_walk(r, r_str, excl, excl_parents, inc_all):
        nonlocal walk_calls
        with walk_lock:
            walk_calls += 1
            call_no = walk_calls
        if call_no == 1:
            entered_first.set()
            assert release_first.wait(timeout=5.0)
        return orig_walk(r, r_str, excl, excl_parents, inc_all)

    monkeypatch.setattr(ii, "_walk_membership_root", instrumented_walk)

    before_digest = orig_walk(root, str(root), set(), set(), False)[0]

    with ThreadPoolExecutor(max_workers=10) as pool:
        # Wave 1 starts while only a.h exists.
        first_fut = pool.submit(ii._search_membership, [root])
        assert entered_first.wait(timeout=5.0)

        # Create shadow header b.h BEFORE wave 2 callers enter _search_membership.
        (root / "b.h").write_text("#define B 2\n", encoding="utf-8")
        wave2_futs = [pool.submit(ii._search_membership, [root]) for _ in range(8)]
        # Give wave 2 callers a brief moment to register on the pending next-wave.
        import time

        time.sleep(0.05)
        release_first.set()

        first_res = first_fut.result(timeout=5.0)[str(root)]
        wave2_res = [f.result(timeout=5.0)[str(root)] for f in wave2_futs]

    after_digest = orig_walk(root, str(root), set(), set(), False)[0]
    assert after_digest != before_digest
    # Wave 2 callers entered strictly after b.h was created; every one of them
    # MUST observe the post-mutation digest (never stale before_digest).
    assert all(res[0] == after_digest for res in wave2_res)
    # Coalescing: 8 concurrent wave-2 callers must run in far fewer than 8 walks.
    assert walk_calls <= 3
    assert first_res[0] in {before_digest, after_digest}


def test_dependencies_and_database_batched_status_and_symlink_linearizability(
    tmp_path: Path,
) -> None:
    """Batched deps+cdb validation and symlink-aware _search_membership stay fail-closed."""
    from zscope.retrieval import indexing_identity as ii

    hdr = tmp_path / "a.h"
    cdb = tmp_path / "compile_commands.json"
    hdr.write_text("#define A 1\n", encoding="utf-8")
    cdb.write_text("[]\n", encoding="utf-8")
    hdr_sha = ii.file_digest(hdr)
    cdb_sha = ii.file_digest(cdb)

    v1 = ii.InputValidator()
    assert v1.dependencies_and_database({str(hdr): hdr_sha}, str(cdb), cdb_sha) is None
    # Second check hits in-pass cache.
    assert v1.dependencies_and_database({str(hdr): hdr_sha}, str(cdb), cdb_sha) is None
    assert v1.stats.get("file_hits", 0) >= 2

    # Mutating compile_commands.json fails with stale_compilation_database.
    cdb.write_text("[{}]\n", encoding="utf-8")
    assert (
        ii.InputValidator().dependencies_and_database({str(hdr): hdr_sha}, str(cdb), cdb_sha)
        == "stale_compilation_database"
    )
    # Mutating header fails with stale_build_dependencies.
    hdr.write_text("#define A 2\n", encoding="utf-8")
    assert (
        ii.InputValidator().dependencies_and_database({str(hdr): hdr_sha}, str(cdb), cdb_sha)
        == "stale_build_dependencies"
    )

    # Rewriting a root symlink must be immediately observed by _search_membership.
    target1 = tmp_path / "inc1"
    target2 = tmp_path / "inc2"
    target1.mkdir()
    target2.mkdir()
    (target1 / "x.h").write_text("// one\n", encoding="utf-8")
    (target2 / "y.h").write_text("// two\n", encoding="utf-8")
    link = tmp_path / "inc_link"
    link.symlink_to(target1, target_is_directory=True)
    snap1 = ii.search_directories_snapshot([link])
    assert str(target1.resolve()) in snap1
    link.unlink()
    link.symlink_to(target2, target_is_directory=True)
    snap2 = ii.search_directories_snapshot([link])
    assert str(target2.resolve()) in snap2 and snap2 != snap1
