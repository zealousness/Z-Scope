"""Permanent regression tests for R01-R16 review fixes.

Covers legacy upgrade/shadowing, moved-project resume & report binding,
WAL-safe pack & atomic staged unpack, FIFO-safe fingerprinting, custom
semantics export, repeated compile_commands relocation, relative response
files, owner stop-window enforcement under DB lock, atomic batch enqueue,
ordinary JSON reading without optional ijson, non-polluting default pack,
portable Clang cache preservation & cross-directory fact path remapping,
benchmark archive layout, and WebUI workbench poll rescheduling.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import threading
import time
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

import pytest
from test_benchmark_runner import _usage_event
from test_cross_machine_reuse import _write_java_project
from test_scan_jobs import (
    create_row,
    make_build_project,
    make_project,
    make_service,
    start_job,
    store_for,
)
from test_snapshot_store import _snapshot

from zscope.common.bundle_pack import pack_project, unpack_project
from zscope.common.layout import conversations_dir, semantics_dir, snapshots_dir
from zscope.common.layout_migrate import migrate_legacy_layout
from zscope.config.config import ConfigLoader
from zscope.orchestration.jobs.fingerprint import compute_input_fingerprint
from zscope.orchestration.jobs.models import JobError
from zscope.orchestration.jobs.owner import Owner
from zscope.orchestration.jobs.session_scheduler import SessionWorkScheduler
from zscope.orchestration.jobs.store import JobStore
from zscope.orchestration.jobs.work_queue import _MAX_ENQUEUE_ITEMS
from zscope.snapshots.store import SnapshotStore


@pytest.fixture(autouse=True)
def _isolated_user_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("Z_SCOPE_STATE_HOME", str(home / ".zscope"))


def _bound(path: Path) -> dict[str, object]:
    return {
        "available": True,
        "path": str(path),
        "report_id": hashlib.sha256(path.read_bytes()).hexdigest(),
    }


def _closed_job(project: Path, old: Path | None = None) -> dict[str, object]:
    service = make_service(project, store_root=old)
    job_id = start_job(service, request_id="fixture")["job_id"]
    store = JobStore(old / "jobs.db") if old else store_for(project)
    row = store.get_job(job_id)
    assert row is not None
    return store.update_job(
        job_id, expected_revision=row["revision"], updates={"status": "failed"}
    )


def test_r01_web_open_preserves_legacy_jobs_and_snapshots(tmp_path: Path) -> None:
    from zscope.web.projects import ProjectContext

    project = make_project(tmp_path)
    cfg = project / "zscope.yaml"
    old = project / ".zscope_jobs"
    _closed_job(project, old)
    snapshots = SnapshotStore(project / ".zscope_snapshots")
    data = _snapshot()
    key = data["index_name"]
    gen = snapshots.save_snapshot(key, data, "int handle_request(void){return 0;}")
    assert snapshots.save_final_report(key, {"issues": []}, expected_generation=gen)

    http = ProjectContext(cfg)._scan_jobs_http_service
    status, payload = http.get("/api/jobs", "view=summary")
    assert status == 200 and len(payload["jobs"]) == 1

    current = ConfigLoader.load(str(cfg))
    status_after, payload_after = http.get("/api/jobs", "view=summary")
    assert status_after == 200 and len(payload_after["jobs"]) == 1
    assert SnapshotStore.from_config(current).load_final_report(key) is not None


def test_r01_migrate_recovers_when_empty_new_db_already_exists(tmp_path: Path) -> None:
    project = make_project(tmp_path)
    old = project / ".zscope_jobs"
    _closed_job(project, old)
    # Simulate an empty new DB created before migration.
    empty_new = JobStore(project / ".zscope" / "jobs" / "jobs.db")
    empty_new.initialize()
    assert empty_new.list_jobs() == []

    migrate_legacy_layout(project, config_path=project / "zscope.yaml")
    migrated = JobStore(project / ".zscope" / "jobs" / "jobs.db")
    assert len(migrated.list_jobs()) == 1


def test_r02_migration_and_move_keep_bound_report_readable(tmp_path: Path) -> None:
    project = make_project(tmp_path)
    old = project / ".zscope_jobs"
    service = make_service(project, store_root=old)
    jid = start_job(service, request_id="legacy")["job_id"]
    store = JobStore(old / "jobs.db")
    row = store.get_job(jid)
    assert row is not None
    report = Path(row["run_dir"]) / "report.json"
    report.write_text(
        '{"issues":[],"completeness":"complete","metadata":{}}', encoding="utf-8"
    )
    store.update_job(
        jid,
        expected_revision=row["revision"],
        updates={"status": "completed", "report_json": _bound(report)},
    )
    assert service.result(jid).payload["report_available"]

    ConfigLoader.load(str(project / "zscope.yaml"))
    migrated_res = make_service(project).result(jid).payload
    assert migrated_res["report_available"], migrated_res.get("reason")

    moved = tmp_path / "moved_project"
    project.rename(moved)
    moved_res = make_service(moved).result(jid).payload
    assert moved_res["report_available"], moved_res.get("reason")


def test_r03_moved_job_rebinds_config_and_project_root_on_resume(tmp_path: Path) -> None:
    project = make_project(tmp_path)
    row = _closed_job(project)
    target = tmp_path / "relocated"
    project.rename(target)
    response = make_service(target).resume(
        str(row["job_id"]), base_revision=int(row["revision"]), request_id="after-move"
    )
    assert response.status_code == 202, response.payload
    current = store_for(target).get_job(str(row["job_id"]))
    assert current is not None
    assert Path(current["config_path"]).resolve() == (target / "zscope.yaml").resolve()
    assert Path(current["project_root"]).resolve() == target.resolve()


def test_r04_pack_snapshots_committed_wal_rows(tmp_path: Path) -> None:
    cfg = _write_java_project(tmp_path / "original")
    relative = Path(".zscope/jobs/jobs.db")
    store = JobStore(cfg.parent / relative)
    store.initialize()
    create_row(store, job_id="job1", run_id="run_1", status="completed")
    with closing(sqlite3.connect(store.db_path)) as keeper:
        assert keeper.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        keeper.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        create_row(store, job_id="job2", run_id="run_2", status="completed")
        bundle = pack_project(cfg, tmp_path / "state.tar.gz")
        target = tmp_path / "restored"
        unpack_project(Path(bundle["archive"]), target)
        restored = JobStore(target / relative)
        restored.initialize()
        assert sorted(r["job_id"] for r in restored.list_jobs()) == ["job1", "job2"]


def test_r05_unpack_checksum_failure_preserves_existing_destination(tmp_path: Path) -> None:
    cfg = _write_java_project(tmp_path / "src")
    dest = tmp_path / "dest"
    dest.mkdir()
    target = dest / cfg.name
    original = b"original project configuration"
    target.write_bytes(original)
    archive = Path(pack_project(cfg, tmp_path / "good.tar.gz")["archive"])
    broken = tmp_path / "bad.tar.gz"
    with (
        tarfile.open(archive, "r:gz") as source,
        tarfile.open(broken, "w:gz") as output,
    ):
        for member in source.getmembers():
            if not member.isfile():
                output.addfile(member)
                continue
            stream = source.extractfile(member)
            assert stream is not None
            data = stream.read()
            if member.name == cfg.name:
                data = data.replace(b"demo-java", b"demo-edit")
            output.addfile(member, io.BytesIO(data))
    with pytest.raises(ValueError):
        unpack_project(broken, dest)
    assert target.read_bytes() == original


def test_r06_source_fingerprint_skips_fifo_and_fifo_symlink(tmp_path: Path) -> None:
    cfg = _write_java_project(tmp_path / "p")
    fifo = cfg.parent / "build.status"
    os.mkfifo(fifo)
    (cfg.parent / "status.link").symlink_to(fifo)
    script = (
        "import sys; from pathlib import Path; "
        "from zscope.orchestration.jobs.fingerprint import compute_input_fingerprint; "
        "fp = compute_input_fingerprint(Path(sys.argv[1]), scan_depth=None); "
        "assert fp['sha256']"
    )
    subprocess.run([sys.executable, "-c", script, str(cfg)], timeout=8, check=True)


def test_r07_pack_includes_configured_semantics_file(tmp_path: Path) -> None:
    project = make_project(tmp_path)
    cfg = project / "zscope.yaml"
    relative = Path("model/api.yaml")
    source = project / relative
    source.parent.mkdir()
    (project / "zscope.semantics.yaml").rename(source)
    cfg.write_text(
        cfg.read_text(encoding="utf-8").replace("zscope.semantics.yaml", str(relative)),
        encoding="utf-8",
    )
    result = pack_project(cfg, tmp_path / "custom.tar.gz")
    target = tmp_path / "restored"
    unpack_project(Path(result["archive"]), target)
    assert (target / relative).is_file()
    assert (target / relative).read_bytes() == source.read_bytes()


def _open_database(project: Path) -> dict[str, object]:
    cfg = ConfigLoader.load(str(project / "zscope.yaml"))
    assert cfg.project.compile_commands_path is not None
    return json.loads(cfg.project.compile_commands_path.read_text(encoding="utf-8"))[0]


def _moved_build_project(tmp_path: Path, *, rsp: bool) -> Path:
    project = make_build_project(tmp_path)
    source = project / "src/main.c"
    arguments = ["clang", "-fsyntax-only", str(source)]
    build = project / "build"
    if rsp:
        (project / "include").mkdir()
        (project / "include/custom.h").write_text("#define NUMBER 1\n", encoding="utf-8")
        source.write_text(
            '#include "custom.h"\nint main(void){return NUMBER;}\n', encoding="utf-8"
        )
        (build / "flags.rsp").write_text(f'-I"{project}/include"\n', encoding="utf-8")
        arguments.insert(1, "@flags.rsp")
    else:
        (project / "main.c").write_text("int another(void){return 0;}\n", encoding="utf-8")
    entry = {"directory": str(build), "file": str(source), "arguments": arguments}
    (build / "compile_commands.json").write_text(json.dumps([entry]), encoding="utf-8")
    _open_database(project)
    target = tmp_path / "relocated"
    project.rename(target)
    return target


def test_r08_second_open_retains_relocated_compile_commands(tmp_path: Path) -> None:
    target = _moved_build_project(tmp_path, rsp=False)
    first = _open_database(target)
    assert Path(str(first["file"])) == target / "src/main.c"
    second = _open_database(target)
    assert Path(str(second["file"])) == target / "src/main.c"
    assert Path(str(second["directory"])) == target / "build"


@pytest.mark.skipif(not shutil.which("clang"), reason="requires clang")
def test_r09_relative_response_file_relocates_include_paths(tmp_path: Path) -> None:
    target = _moved_build_project(tmp_path, rsp=True)
    row = _open_database(target)
    result = subprocess.run(
        list(row["arguments"]),  # type: ignore[arg-type]
        cwd=str(row["directory"]),
        check=False,
        timeout=15,
        text=True,
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr


def test_r10_stop_window_enforced_during_pid_publication_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = make_project(tmp_path)
    store = store_for(project)

    def command(_config: Path, _depth: str | None, python: str) -> list[str]:
        return [python, "-c", "import time; time.sleep(10)"]

    deadline = time.time() + 2.5
    stop_at = datetime.fromtimestamp(deadline, tz=UTC).isoformat()
    service = make_service(project, scan_command_builder=command)
    jid = start_job(service, request_id="window", stop_at=stop_at)["job_id"]
    job = store.get_job(jid)
    assert job is not None
    run = Path(job["run_dir"])
    owner = Owner(
        store=store,
        job_id=jid,
        run_id=job["run_id"],
        token=job["owner_token"],
        run_dir=run,
        launch_path=run / "launch.json",
        window_finalize_grace=0.1,
        terminate_grace=0.5,
    )
    owner._MONITOR_BUSY_TIMEOUT_MS = 50
    owner._STORE_RETRY_BASE_SLEEP = 0.05
    ready = threading.Event()
    observed: dict[str, bool] = {}

    def concurrent_writer() -> None:
        with closing(sqlite3.connect(store.db_path)) as connection:
            connection.execute("BEGIN IMMEDIATE")
            observed["started_before_deadline"] = time.time() < deadline
            ready.set()
            time.sleep(max(0.0, deadline + 1.5 - time.time()))
            observed["alive"] = owner._scanner is not None and owner._scanner.poll() is None

    original = owner._update
    thread = threading.Thread(target=concurrent_writer, daemon=True)

    def update(updates: dict[str, object], *args: object, **kwargs: object) -> dict[str, object]:
        if "scanner_pid" in updates and not ready.is_set():
            thread.start()
            assert ready.wait(5)
        return original(updates, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(owner, "_update", update)
    owner.run()
    assert ready.is_set()
    thread.join(timeout=6)
    assert observed["started_before_deadline"]
    assert not observed["alive"]


def test_r11_large_submit_is_atomic_on_tail_validation_error(tmp_path: Path) -> None:
    store = JobStore(tmp_path / "jobs.db")
    store.initialize()
    row = create_row(store, status="running")
    run = tmp_path / "run"
    run.mkdir()
    scheduler = SessionWorkScheduler(
        store_path=store.db_path,
        job_id=row["job_id"],
        run_id=row["run_id"],
        owner_token=row["owner_token"],
        run_dir=run,
        worker_count=1,
    )
    items = [
        {
            "kind": "entry_analysis",
            "scope_key": f"item-{n}",
            "build": "a",
            "payload": {},
        }
        for n in range(_MAX_ENQUEUE_ITEMS)
    ]
    with pytest.raises(JobError):
        scheduler.submit(items + [{}])
    assert scheduler._queue.counts_snapshot()["counts"]["pending"] == 0


def test_r12_plain_json_under_16mib_reads_without_ijson(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from zscope.reporting import json_io

    def unavailable() -> None:
        raise RuntimeError("default installation without optional ijson")

    monkeypatch.setattr(json_io, "require_streaming_json", unavailable)
    path = tmp_path / "report.json"
    path.write_text(
        json.dumps({"issues": [], "padding": "x" * (513 * 1024)}), encoding="utf-8"
    )
    assert json_io.read_report(path, indexed=True)["issues"] == []
    verified, reason = make_service(tmp_path)._read_bound_report(
        {"report_json": _bound(path)}
    )
    assert verified is not None, reason


def test_r13_default_pack_does_not_change_input_fingerprint(tmp_path: Path) -> None:
    project = make_project(tmp_path)
    cfg = project / "zscope.yaml"
    revision = compute_input_fingerprint(cfg, scan_depth=None)["sha256"]
    packed = pack_project(cfg)
    assert Path(packed["archive"]).is_relative_to(project / ".zscope" / "exports")
    response = make_service(project).start(
        request_id="after-pack", expected_input_revision=revision
    )
    assert response.status_code == 202, response.payload


@pytest.mark.skipif(
    not os.getenv("Z_SCOPE_TEST_CLANG_INDEXER"), reason="requires the native indexer"
)
def test_r14_portable_clang_reuse_survives_pruning_and_remaps_fact_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from zscope.retrieval.clang_backend import ClangBackend
    from zscope.retrieval.portable_identity import relocate_compile_commands

    executable = os.environ["Z_SCOPE_TEST_CLANG_INDEXER"]
    monkeypatch.setenv("Z_SCOPE_CLANG_BATCH_MEMORY_MB", "512")

    def index(root: Path, commands: Path) -> tuple[dict[str, object], list[tuple[str, str]]]:
        backend = ClangBackend(
            frontend="batch", clang_indexer_path=executable, max_threads=1
        )
        try:
            assert backend.initialize(str(root), compile_commands_path=str(commands))
            assert backend.db is not None
            stats = json.loads(backend.db.get_metadata("clang_batch_stats"))
            funcs = [
                (str(r[0]), str(r[1]))
                for r in backend.db._conn.execute(
                    "SELECT name, file_path FROM functions"
                ).fetchall()
            ]
            return stats, funcs
        finally:
            backend.close()

    original = tmp_path / "original"
    (original / "src").mkdir(parents=True)
    source = original / "src/foo.c"
    source.write_text("int foo(void) {return 42;}\n", encoding="utf-8")
    db = original / "compile_commands.json"
    row = {
        "directory": str(original),
        "file": str(source),
        "arguments": ["clang", "-c", str(source)],
    }
    db.write_text(json.dumps([row]), encoding="utf-8")
    cold_stats, cold_funcs = index(original, db)
    assert cold_stats["compiled_tus"] == 1
    assert ("foo", "src/foo.c") in cold_funcs

    target = tmp_path / "moved"
    original.rename(target)
    effective, report = relocate_compile_commands(
        target / db.name, target, origin_root=original
    )
    assert report["relocated_entries"] == 1
    warm_stats, warm_funcs = index(target, effective)
    assert (warm_stats["reused_tus"], warm_stats["compiled_tus"]) == (1, 0)
    assert ("foo", "src/foo.c") in warm_funcs
    assert all(str(original) not in fp for _, fp in warm_funcs)


def test_r15_benchmark_archives_read_unified_layout(tmp_path: Path) -> None:
    from zscope.benchmarking.protocol import copy_conversation_trajectory
    from zscope.benchmarking.runner import _archive_scan_extras
    from zscope.benchmarking.semantic_runner import archive_semantic_state

    project = tmp_path / "project"
    out = tmp_path / "out"
    conversation = conversations_dir(project) / "session1"
    for directory in (snapshots_dir(project), semantics_dir(project), conversation, out):
        directory.mkdir(parents=True)
    (snapshots_dir(project) / "llm_usage_events_1.jsonl").write_text(
        json.dumps(_usage_event()) + "\n", encoding="utf-8"
    )
    (semantics_dir(project) / "summary.json").write_text("{}", encoding="utf-8")
    (conversation / "session.json").write_text("{}", encoding="utf-8")

    usage = archive_semantic_state(project, out)
    extra = _archive_scan_extras(execution_root=project, run_dir=out, input_manifest={})
    copied = copy_conversation_trajectory(project, out)
    assert (
        usage["calls"],
        usage["total_tokens"],
        (out / "evidence/summary.json").is_file(),
        extra["conversation_present"],
        bool(copied),
    ) == (1, 15, True, True, True)


@pytest.mark.skipif(not shutil.which("node"), reason="requires node")
def test_r16_workbench_shortens_idle_poll_when_jobs_or_partial_findings_load() -> None:
    wb_js = Path(__file__).resolve().parents[1] / "zscope/web/static/dashboard_workbench.js"
    script = f"""
    const fs = require('fs');
    const vm = require('vm');
    const delays = [];
    let nextId = 1;
    const sandbox = {{
      window: {{}},
      document: {{ hidden: false }},
      setTimeout: (fn, ms) => {{ const id = nextId++; delays.push(ms); return id; }},
      clearTimeout: () => {{}},
      clearInterval: () => {{}},
      sessionStorage: {{ getItem: () => null, setItem: () => {{}}, removeItem: () => {{}} }},
    }};
    vm.runInNewContext(fs.readFileSync({json.dumps(str(wb_js))}, 'utf8'), sandbox);
    const app = Object.assign({{}}, sandbox.window.ZScopeWorkbench, {{
      activeTab: 'findings',
      findingsPartial: false,
      navigationRestoring: false,
      workbenchFetch: async () => ({{
        schema: 'zscope.scan-jobs.v1',
        jobs: [{{ job_id: 'job_1', run_id: 'run_1', revision: 1, status: 'running' }}],
        capabilities: {{ create: false }},
      }}),
    }});
    app.initWorkbench();
    if (delays[0] !== 20000) throw new Error('expected initial idle delay 20000, got ' + delays[0]);
    (async () => {{
      await app.loadJobs({{ quiet: false }});
      if (delays[delays.length - 1] !== 5000) {{
        throw new Error('expected active job poll delay 5000, got ' + delays[delays.length - 1]);
      }}
      const countBefore = delays.length;
      app.rescheduleJobPollIfFaster();
      if (delays.length !== countBefore) {{
        throw new Error('should not reset an already-fast 5000ms timer');
      }}
    }})().catch(e => {{ console.error(e); process.exit(1); }});
    """
    proc = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr or proc.stdout
