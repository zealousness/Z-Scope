"""Spawn isolation, ordered recovery, and native fast-static equivalence."""

import json
import multiprocessing
import os
import sqlite3
import time
from contextlib import closing
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace

import pytest

from test_instance_analysis import _native_config
from zscope.common.cancellation import CancellationError, CancellationToken
from zscope.config.function_entry import FunctionEntry
from zscope.config.support import _parse_concurrency
from zscope.core.analysis.analyzer import Analyzer
from zscope.orchestration import fast_static_worker as worker
from zscope.orchestration import parallel_analyzer as parallel
from zscope.orchestration.entry_instances import plan_entry_instances
from zscope.orchestration.fast_static_routes import OrderedBuildRoutes
from zscope.retrieval.clang_backend import ClangBackend
from zscope.retrieval.code_index import CodeIndex
from zscope.retrieval.indexing_identity import atomic_json
from zscope.retrieval.indexing_runtime import admitted_fast_static_workers
from zscope.retrieval.instance_index import instance_scope_from_entry_instance
from zscope.retrieval.knowledge_db import KnowledgeDB
from zscope.retrieval.svf_analyzer import SvfAnalyzer
from zscope.retrieval.unified_backend import UnifiedBackend
from zscope.semantics.instance_semantics import FrozenJSON

MIB = 1024**2


def test_default_reservation_uses_memory_after_headroom():
    limits = {"cpu_count": 32, "available_memory_bytes": 6144 * MIB}
    assert admitted_fast_static_workers(80, limits=limits) == 6


@pytest.mark.parametrize(
    ("builds", "requested", "cpus", "memory_mb", "reservation_mb", "expected"),
    [
        (7, None, 24, 32000, 1024, 1),
        (8, None, 2, 32000, 1024, 1),
        (80, None, 32, 32000, 1024, 16),
        (80, 12, 32, 32000, 1024, 12),
        (80, 12, 5, 32000, 1024, 4),
        (80, 8, 32, 6144, 1024, 3),
        (80, 8, 32, 6144, 2048, 1),
        (80, 8, 32, 2047, 1024, 1),
        (80, None, 32, None, 1024, 1),
    ],
)
def test_resource_admission(builds, requested, cpus, memory_mb, reservation_mb, expected):
    assert (
        admitted_fast_static_workers(
            builds,
            requested,
            reservation_mb,
            limits={
                "cpu_count": cpus,
                "available_memory_bytes": memory_mb * MIB if memory_mb is not None else None,
            },
        )
        == expected
    )


def test_public_config_and_non_disk_index_fallback():
    assert _parse_concurrency({}, language="c_cpp").fast_static_workers is None
    config = _parse_concurrency({"fast_static_workers": 2}, language="c_cpp")
    assert config.fast_static_workers == 2
    for value in (0, -1, True, "2"):
        with pytest.raises(ValueError):
            _parse_concurrency({"fast_static_workers": value}, language="c_cpp")
    with pytest.raises(ValueError):
        _parse_concurrency({"fast_static_workers": 2}, language="java")
    assert worker.WorkerInitConfig.from_scan(config, object(), None) is None


def test_effect_transfer_compresses_and_reuses_verified_bytes():
    payload = FrozenJSON(b'{"long_common_catalog":' + b"[" + b"123," * 5000 + b"0]}")
    task = worker.BuildTask({}, (), payload, (), ())
    send, receive = worker._EffectTransfer(), worker._EffectTransfer()
    first = send.pack(task)
    assert 0 < len(first.effect_payload) < len(payload) // 10
    assert receive.unpack(first) == payload
    second = send.pack(task)
    assert second.effect_digest == first.effect_digest
    assert not second.effect_payload
    assert receive.unpack(second) == payload


def test_route_preview_is_ordered_and_discards_uncommitted_rows():
    rows, names, unclosed = {}, set(), []
    staged = OrderedBuildRoutes(rows, names, unclosed)
    first = {"entry_identity": "entry1", "call_path": ["entry1", "shared"]}
    second = {"entry_identity": "entry2", "call_path": ["entry2", "shared"]}
    assert staged.stage("first", {"shared"}, {"shared": [first]}, []) == {"shared": [first]}
    snapshot = staged.stage("second", {"shared"}, {"shared": [first, second]}, [])
    assert snapshot == {"shared": [first, second]}
    assert not rows
    staged.commit("first")
    staged.reset()
    assert rows == {"shared": [first]}
    assert staged.stage("third", {"shared"}, {}, []) == {"shared": [first]}


def _queue_worker(channel, init):
    with channel:
        channel.send("ready")
        while True:
            try:
                build = channel.recv()
            except EOFError:
                return
            init.started.mkdir(exist_ok=True)
            (init.started / f"{build}.{os.getpid()}").touch()
            if build == "00":
                time.sleep(0.2)
            if build == "04" and init.kill_marker is not None:
                try:
                    init.kill_marker.touch(exist_ok=False)
                except FileExistsError:
                    pass
                else:
                    os._exit(137)
            if init.block_later and build != "00":
                time.sleep(30)
            if init.route_requests:
                channel.send(worker.RouteRequest({build}))
                channel.send((build, channel.recv()))
            else:
                channel.send(build)


def _queue_fixture(monkeypatch, tmp_path, *, crash=False, block_later=False, route_requests=False):
    monkeypatch.setattr(worker, "_worker_main", _queue_worker)
    monkeypatch.setattr(worker, "resource_limits", lambda: {"available_memory_bytes": 20_000 * MIB})
    init = SimpleNamespace(
        started=tmp_path / "started",
        kill_marker=tmp_path / "crash" if crash else None,
        block_later=block_later,
        route_requests=route_requests,
    )
    return init, [f"{i:02}" for i in range(10)]


def test_receive_drains_ready_workers_while_preserving_route_order(monkeypatch, tmp_path):
    init, builds = _queue_fixture(monkeypatch, tmp_path, route_requests=True)
    requested = []

    def plan(build, functions):
        assert functions == {build}
        requested.append(build)
        return {"seen": list(requested)}

    with closing(
        worker.ordered_build_results(
            builds, lambda build: build, init, 2, CancellationToken(), plan_routes=plan
        )
    ) as results:
        merged = list(results)
    assert requested == builds
    assert [
        (build, (build, {"seen": builds[: position + 1]}), 2)
        for position, build in enumerate(builds)
    ] == merged


def test_worker_exit_retries_uncommitted_builds_in_order(monkeypatch, tmp_path):
    init, builds = _queue_fixture(monkeypatch, tmp_path, crash=True)
    with closing(
        worker.ordered_build_results(builds, lambda build: build, init, 2, CancellationToken())
    ) as results:
        merged = list(results)
    assert init.kill_marker.exists()
    assert [build for build, _, _ in merged] == builds
    assert merged[0] == ("00", "00", 2)
    assert merged[-1] == ("09", None, 1)
    assert not any(
        child.name == "zscope-fast-static" for child in multiprocessing.active_children()
    )


def test_cancel_closes_live_spawn_workers(monkeypatch, tmp_path):
    init, builds = _queue_fixture(monkeypatch, tmp_path, block_later=True)
    token = CancellationToken()
    with closing(
        worker.ordered_build_results(builds, lambda build: build, init, 2, token)
    ) as results:
        assert next(results) == ("00", "00", 2)
        children = [
            child
            for child in multiprocessing.active_children()
            if child.name == "zscope-fast-static"
        ]
        assert children
        token.cancel("test_stop")
        with pytest.raises(CancellationError):
            next(results)
    assert not any(
        child.name == "zscope-fast-static" for child in multiprocessing.active_children()
    )


def _stalled_pipe_worker(channel, init):
    import struct

    with channel:
        channel.send("ready")
        if init.partial_result:
            channel.recv()
            os.write(channel.fileno(), struct.pack("!i", 16))
        init.stalled.touch(exist_ok=True)
        time.sleep(20)


@pytest.mark.parametrize("partial_result", [True, False], ids=["receive", "send"])
def test_fast_static_deadline_can_stop_incomplete_transfer(monkeypatch, tmp_path, partial_result):
    import threading

    monkeypatch.setattr(worker, "_worker_main", _stalled_pipe_worker)
    monkeypatch.setattr(worker, "resource_limits", lambda: {"available_memory_bytes": 20_000 * MIB})
    init = SimpleNamespace(partial_result=partial_result, stalled=tmp_path / "stalled")
    token = CancellationToken()
    # A large task cannot fit into a pipe when the worker refuses to read.
    task = "small" if partial_result else b"x" * (4 * MIB)

    def impose_deadline():
        limit = time.monotonic() + 6
        while not init.stalled.exists() and time.monotonic() < limit:
            time.sleep(0.01)
        token.tighten_deadline(time.monotonic() + 0.1)

    timer = threading.Thread(target=impose_deadline)
    timer.start()
    start = time.monotonic()
    try:
        with pytest.raises(CancellationError, match="deadline_exceeded"):
            list(worker.ordered_build_results(["a", "b"], lambda _: task, init, 2, token))
        assert init.stalled.is_file()
        assert time.monotonic() - start < 10
    finally:
        timer.join()
    assert not any(
        child.name == "zscope-fast-static" for child in multiprocessing.active_children()
    )


def test_low_memory_pauses_spawn_until_capacity_recovers(monkeypatch, tmp_path):
    init, builds = _queue_fixture(monkeypatch, tmp_path)
    clock = iter(range(1000))
    available = iter([1000 * MIB])
    monkeypatch.setattr(worker, "time", SimpleNamespace(monotonic=lambda: next(clock)))
    monkeypatch.setattr(
        worker,
        "resource_limits",
        lambda: {"available_memory_bytes": next(available, 20_000 * MIB)},
    )
    with closing(
        worker.ordered_build_results(builds, lambda build: build, init, 2, CancellationToken())
    ) as results:
        merged = list(results)
    assert merged[0] == ("00", None, 1)
    assert merged[1:] == [(build, build, 2) for build in builds[1:]]


def _write_shared_cache(path, writer):
    for _ in range(12):
        atomic_json(path, {"writer": writer, "items": [writer] * 2000})


def test_readonly_database_and_atomic_writes(tmp_path):
    db_path = tmp_path / "facts.db"
    writer = KnowledgeDB(str(db_path))
    readonly = KnowledgeDB(str(db_path), read_only=True)
    try:
        assert readonly.get_build_contexts() == []
        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            readonly._conn.execute("CREATE TABLE forbidden (id INTEGER)")
    finally:
        readonly.close()
        writer.close()

    context = multiprocessing.get_context("spawn")
    cache = tmp_path / "same-key.json"
    writers = [
        context.Process(target=_write_shared_cache, args=(cache, number)) for number in range(4)
    ]
    for process in writers:
        process.start()
    try:
        while any(process.is_alive() for process in writers):
            if cache.exists():
                payload = json.loads(cache.read_text())
                assert payload["items"] == [payload["writer"]] * 2000
            time.sleep(0.01)
        for process in writers:
            process.join(5)
            assert process.exitcode == 0
        assert cache.is_file()
        assert not list(tmp_path.glob("*.tmp"))
    finally:
        for process in writers:
            if process.is_alive():
                process.kill()
            process.join()
            process.close()


def test_spawn_and_serial_match_full_native_candidate_payloads(monkeypatch, tmp_path):
    executable = os.environ.get("Z_SCOPE_TEST_CLANG_INDEXER")
    if not executable:
        pytest.skip("requires Z_SCOPE_TEST_CLANG_INDEXER")
    monkeypatch.setenv("Z_SCOPE_CLANG_BATCH_MEMORY_MB", "512")
    monkeypatch.setattr(worker, "resource_limits", lambda: {"available_memory_bytes": 20_000 * MIB})
    monkeypatch.setattr(
        parallel, "admitted_fast_static_workers", lambda _builds, configured: configured
    )
    root = tmp_path / "sources"
    root.mkdir()
    # An observed unusable link receipt selects the unlinked streaming path
    # without requiring 65 compilations to bypass the small-project fallback.
    link_records = root / ".zscope-link-targets"
    link_records.mkdir()
    (link_records / "unusable.json").write_text("{}")
    entries = []
    for number in range(6):
        source = root / f"unit{number}.c"
        source.write_text(
            "#include <pthread.h>\n"
            "#include <stdlib.h>\n"
            "static void *slot;\n"
            "static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;\n"
            "static void shared_bug(void) {\n"
            "  char *p = malloc(8);\n"
            "  if (!p) return;\n"
            "  free(p);\n"
            "  free(p);\n"
            "}\n"
            f"void entry{number}(void *next) {{\n"
            "  if (slot != NULL) {\n"
            "    pthread_mutex_lock(&lock);\n"
            "    slot = next;\n"
            "    pthread_mutex_unlock(&lock);\n"
            "  }\n"
            "  shared_bug();\n"
            "}\n"
        )
        entries.append((source, "clang", f"entry{number}"))
    (root / "options.h").write_text(
        "#include <stddef.h>\n"
        "struct Cache { int items; };\n"
        "struct Options { Cache *block_cache; Cache *info_log; };\n"
        "Options SanitizeOptions(const Options& src);\n"
    )
    factory = root / "factory.cc"
    factory.write_text(
        '#include "options.h"\n'
        "Options SanitizeOptions(const Options& src) {\n"
        "  Options result = src;\n"
        "  if (result.block_cache == NULL) {\n"
        "    result.block_cache = new Cache();\n"
        "  }\n"
        "  return result;\n"
        "}\n"
    )
    cleanup = root / "cleanup.cc"
    cleanup.write_text(
        '#include "options.h"\n'
        "struct Repairer {\n"
        "  Options options_;\n"
        "  bool owns_info_log_;\n"
        "  Repairer(const Options& options);\n"
        "  ~Repairer();\n"
        "};\n"
        "Repairer::Repairer(const Options& options)\n"
        "    : options_(SanitizeOptions(options)),\n"
        "      owns_info_log_(options_.info_log != options.info_log) {}\n"
        "Repairer::~Repairer() {\n"
        "  if (owns_info_log_) { delete options_.info_log; }\n"
        "}\n"
    )
    entries.extend([(factory, "clang++", ""), (cleanup, "clang++", "")])
    cdb = root / "compile_commands.json"
    cdb.write_text(
        json.dumps(
            [
                {
                    "directory": str(root),
                    "file": str(source),
                    "arguments": [compiler, "-c", str(source)],
                }
                for source, compiler, _ in entries
            ]
        )
    )
    config = _native_config(root, cdb)
    config.indexing.backend = "unified"
    config.analysis.snapshot_dir = str(tmp_path / "snapshots")
    config.analysis.user_config_db = str(tmp_path / "user-config")
    config.rules.enabled_ids.append("paired_free_wrapper_omits_dynamic_member")
    backend = ClangBackend(
        frontend="batch",
        clang_indexer_path=executable,
        max_threads=2,
        db_path=str(tmp_path / "native.db"),
    )
    assert backend.initialize(str(root), compile_commands_path=str(cdb))
    database = backend.db
    assert database is not None
    unified = UnifiedBackend.attach_readonly(
        database, source_root=root, project_root=root, svf_available=True
    )
    index = CodeIndex(root, cdb, backend=unified, indexing_config=config.indexing)
    try:
        plan = plan_entry_instances(
            index,
            [FunctionEntry(name, file_path=str(source)) for source, _, name in entries if name],
        )
        assert len(plan.instances) == 6
        scoped_entries = [
            (instance.planned_entry, instance_scope_from_entry_instance(instance))
            for instance in plan.instances
        ]
        assert all(entry is not None for entry, _ in scoped_entries)
        signal_build = scoped_entries[0][1].build_context_id

        signal_context = index.get_build_context(signal_build)
        assert signal_context is not None
        signal_source = scoped_entries[0][1].source
        database.insert_taint_signature(
            "shared_bug",
            "shared_bug",
            "null_dereference",
            signal_source,
            5,
            command_id=signal_context["command_id"],
            attribution="exact",
        )
        database.set_metadata(
            SvfAnalyzer.MATERIALIZATION_STATE_KEY,
            json.dumps(
                {
                    "schema_version": SvfAnalyzer.MATERIALIZATION_SCHEMA_VERSION,
                    "db_generation": database.get_svf_db_generation(),
                    "groups": [],
                }
            ),
        )
        actual_worker_results = []
        original_ordered = parallel.ordered_build_results

        def track_workers(*args, **kwargs):
            with closing(original_ordered(*args, **kwargs)) as results:
                for build, result, capacity in results:
                    if result is not None:
                        actual_worker_results.append(result)
                    yield build, result, capacity

        monkeypatch.setattr(parallel, "ordered_build_results", track_workers)
        context = None
        outcomes = []
        for count in (1, 2, 4, 8):
            config.concurrency.fast_static_workers = count
            cache = tmp_path / f"cache-{count}"
            cache.mkdir()
            monkeypatch.setattr(parallel, "fast_static_cache_root", lambda _: (cache, ""))
            emitted = []
            monkeypatch.setattr(
                Analyzer,
                "_register_candidate_issues",
                lambda self, state, candidates, *, source: emitted.extend(deepcopy(candidates)),
            )
            with_owner = parallel.ParallelAnalyzer(config, code_index=index, llm_clients={})
            with_owner._candidate_ledger.revision = "fixture-revision"
            try:
                if context is None:
                    context = with_owner.freeze_instance_semantics(plan)
                else:
                    with_owner._instance_semantics_context = context
                with_owner.require_current_instance_inputs()
                with_owner._run_scoped_fast_static_pass(scoped_entries)
                state = deepcopy(with_owner._fast_static_scan_state)
                state.pop("timings_seconds")
                assert len(state["completed_build_contexts"]) == 8
                assert not state["failures"]
                outcomes.append((state, emitted, deepcopy(with_owner._instance_scopes_by_build)))
            finally:
                with_owner.close()
        assert all(outcome == outcomes[0] for outcome in outcomes[1:])
        assert len(actual_worker_results) == 24
        assert any(result.unlinked_factory_hit for result in actual_worker_results)
        assert any(candidate["candidate_kind"] == "backend_signal" for candidate in outcomes[0][1])
        assert any(candidate["reachability_attribution"]["entries"] for candidate in outcomes[0][1])
        assert any(
            candidate.get("rule") == "paired_free_wrapper_omits_dynamic_member"
            for candidate in outcomes[0][1]
        )
    finally:
        index.close()
        backend.close()


def test_build_fast_static_cache_bundles_functions_and_graph_in_one_file(tmp_path: Path) -> None:
    from zscope.orchestration.fast_static_build import (
        _BuildFastStaticCache,
        _write_fast_static_cache,
    )

    cache_root = tmp_path / "cache"
    cache_root.mkdir()
    bc_id = "0160bdc5cadd0dcc41dd2a4afde8308cdc7890938c7f114e6f2eb46b489e2ebc"

    bundle = _BuildFastStaticCache.open(cache_root, bc_id)
    assert not bundle.loaded_from_bundle and not bundle.corrupt_bundle
    for i in range(500):
        bundle.put_function(f"c:hdr.h@F@fn_{i}", f"k_{i}", [])
    bundle.put_function("c:src.c@F@buggy", "k_buggy", [{"rule": "r1", "line": 42}])
    bundle.put_graph("graph_u1", "k_graph", [{"rule": "g1", "line": 7}])
    bundle.save()

    files = [p for p in cache_root.rglob("*") if p.is_file()]
    assert len(files) == 1
    assert files[0].name == f"{bc_id}.json.gz"
    assert files[0].stat().st_size < 32 * 1024

    reloaded = _BuildFastStaticCache.open(cache_root, bc_id)
    assert reloaded.loaded_from_bundle and not reloaded.corrupt_bundle
    hit, invalid = reloaded.get_function("c:src.c@F@buggy", "k_buggy")
    assert hit == [{"rule": "r1", "line": 42}] and not invalid
    miss, invalid = reloaded.get_function("c:src.c@F@buggy", "k_buggy_changed")
    assert miss is None and not invalid
    g_hit, g_invalid = reloaded.get_graph("graph_u1", "k_graph")
    assert g_hit == [{"rule": "g1", "line": 7}] and not g_invalid
    assert not reloaded.dirty

    # Corrupt bundle is detected and ignored safely.
    files[0].write_bytes(b"not-valid-gzip")
    corrupt = _BuildFastStaticCache.open(cache_root, bc_id)
    assert corrupt.corrupt_bundle and not corrupt.loaded_from_bundle

    # Legacy per-unit JSON file still reads cleanly when no bundle exists yet.
    legacy_root = tmp_path / "legacy"
    legacy_root.mkdir()
    _write_fast_static_cache(
        legacy_root / "k_legacy.json",
        cache_key="k_legacy",
        build_context_id=bc_id,
        unit_kind="function",
        unit_identity="c:a.c@F@legacy_fn",
        candidates=[{"rule": "legacy"}],
    )
    migrated = _BuildFastStaticCache.open(legacy_root, bc_id)
    legacy_hit, legacy_invalid = migrated.get_function("c:a.c@F@legacy_fn", "k_legacy")
    assert legacy_hit == [{"rule": "legacy"}] and not legacy_invalid
    assert migrated.dirty
