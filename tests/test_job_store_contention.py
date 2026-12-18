"""Owner liveness under WAL writer contention and a revoked scan attempt."""

import os
import signal
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from test_scan_job_execution import wait_for, wait_terminal
from test_scan_jobs import (
    create_row,
    force_status,
    make_project,
    make_service,
    start_job,
    store_for,
)
from zscope.common.cancellation import CancellationToken
from zscope.orchestration.jobs import identity, owner
from zscope.orchestration.jobs.models import JobError, utc_now_iso
from zscope.orchestration.jobs.scheduler_hook import (
    JobWindowHook,
    bind_active_job_hook,
    check_job_binding,
)
from zscope.orchestration.jobs.store import JobStore
from zscope.orchestration.scan_session import ScanSessionRunner


@pytest.fixture
def running(tmp_path):
    store = JobStore(tmp_path / "jobs.db")
    store.initialize()
    row = create_row(store, status="running")
    binding = dict(
        job_id=row["job_id"], run_id=row["run_id"], owner_token=row["owner_token"], run_dir=tmp_path
    )
    return store, binding


def test_monitor_grace_requires_a_successful_write_to_reset(running, monkeypatch):
    store, binding = running
    now = [1000.0]
    monkeypatch.setattr(owner, "time", SimpleNamespace(monotonic=lambda: now[0]))
    monitor = owner.Owner(
        store=store,
        job_id=binding["job_id"],
        run_id=binding["run_id"],
        token=binding["owner_token"],
        run_dir=binding["run_dir"],
        launch_path=binding["run_dir"] / "launch.json",
    )
    monitor._scanner = Mock(spec=subprocess.Popen)
    monitor._MONITOR_BUSY_TIMEOUT_MS = 5
    assert monitor._STORE_TRANSIENT_GRACE_SECONDS == 600
    assert monitor._monitor_job()
    now[0] += 2
    with sqlite3.connect(store.db_path) as blocker:
        blocker.execute("BEGIN IMMEDIATE")
        assert monitor._monitor_job() is None
        # WAL reads still work. A skipped heartbeat must not restart grace.
        now[0] += 0.2
        assert monitor._monitor_job() is None
        now[0] += 599
        assert monitor._monitor_job() is None
    assert monitor._monitor_job()
    assert monitor._transient_store_since is None
    now[0] += 2
    with sqlite3.connect(store.db_path) as blocker:
        blocker.execute("BEGIN IMMEDIATE")
        assert monitor._monitor_job() is None
        now[0] += 600
        with pytest.raises(owner._OwnerFailure, match="database is locked") as failure:
            monitor._monitor_job()
        assert failure.value.code == "store_unavailable"


def test_control_queries_preserve_binding_without_parsing_manifests(running, monkeypatch):
    from zscope.orchestration.jobs import store as module

    store, binding = running
    job = store.get_job(binding["job_id"])
    monkeypatch.setattr(module, "_row_to_job", Mock(side_effect=AssertionError("full row")))
    control = store.get_job_control(binding["job_id"])
    assert "input_components_json" not in control and "report_json" not in control
    assert all(job[key] == value for key, value in control.items())
    with store.bound_attempt(
        job_id=binding["job_id"],
        run_id=binding["run_id"],
        owner_token=binding["owner_token"],
        expected_input_revision=job["input_revision"],
    ) as row:
        assert row == control
    assert not store.heartbeat(
        job["job_id"], run_id="other-run", owner_token=job["owner_token"], at=utc_now_iso()
    )


def test_pid_publication_tolerates_a_real_writer_and_rechecks_ownership(running, monkeypatch):
    store, binding = running
    monitor = owner.Owner(
        store=store,
        job_id=binding["job_id"],
        run_id=binding["run_id"],
        token=binding["owner_token"],
        run_dir=binding["run_dir"],
        launch_path=binding["run_dir"] / "launch.json",
    )
    monitor._scanner = Mock(spec=subprocess.Popen)
    monitor._MONITOR_BUSY_TIMEOUT_MS = 5
    for takeover in (False, True):
        with sqlite3.connect(store.db_path) as blocker:
            blocker.execute("BEGIN IMMEDIATE")
            if takeover:
                blocker.execute("UPDATE jobs SET owner_token='next', revision=revision+1")
            released = []

            def release(_delay):
                released.append(True)
                assert len(released) == 1
                blocker.commit()

            with monkeypatch.context() as patch:
                patch.setattr(
                    owner, "time", SimpleNamespace(monotonic=time.monotonic, sleep=release)
                )
                if takeover:
                    with pytest.raises(owner._OwnerFailure) as error:
                        monitor._update({"scanner_pid": 456})
                    assert error.value.code == "owner_token_mismatch"
                else:
                    monitor._update({"scanner_pid": 123})
                assert released == [True]
        assert store.get_job(binding["job_id"])["scanner_pid"] == 123


@pytest.mark.skipif(not identity.proc_available(), reason="Linux process identity required")
def test_preflight_owner_loss_interrupts_before_sql_admission(running, monkeypatch):
    store, binding = running
    hook = JobWindowHook(store.db_path, **binding)
    hook._owner_identity = (os.getpid(), identity.self_start_ticks() + 1)
    hook.begin_native_preflight()
    reader = Mock(side_effect=AssertionError("no SQL before native admission"))
    monkeypatch.setattr(hook._store, "_connect", reader)
    token = CancellationToken()
    watcher = ScanSessionRunner._start_job_window_monitor(hook, token, threading.Event())
    try:
        wait_for(token.is_cancelled, timeout=3, description="recycled owner PID")
        assert token.reason == "owner_lost"
        with bind_active_job_hook(hook), pytest.raises(JobError) as error:
            check_job_binding()
        assert error.value.code == "owner_lost"
        reader.assert_not_called()
    finally:
        ScanSessionRunner._stop_job_window_monitor(watcher)


def test_progress_event_rechecks_owner_if_replaced_after_read(running, monkeypatch):
    store, binding = running
    hook = JobWindowHook(store.db_path, **binding)
    original = hook._store.append_event
    called = []

    def replace_owner(*args, **kwargs):
        job = store.get_job(binding["job_id"])
        store.update_job(
            binding["job_id"], expected_revision=job["revision"], updates={"owner_token": "next"}
        )
        called.append(True)
        return original(*args, **kwargs)

    monkeypatch.setattr(hook._store, "append_event", replace_owner)
    hook.note_event("late_progress", "wrong attempt")
    assert called == [True]
    assert not store.latest_event(binding["job_id"], run_id=binding["run_id"], kind="late_progress")


@pytest.mark.parametrize(
    "change,reason",
    [
        ({"status": "failed"}, "job_terminal"),
        ({"status": "completed"}, "job_terminal"),
        ({"status": "lost"}, "job_terminal"),
        ({"run_id": "next-run"}, "run_superseded"),
        ({"owner_token": "next-owner"}, "owner_token_mismatch"),
        ({"input_revision": "next-input"}, "input_revision_changed"),
    ],
)
def test_scanner_observes_binding_loss_before_queue_start(running, change, reason, monkeypatch):
    store, binding = running
    hook = JobWindowHook(store.db_path, **binding, input_revision="fp0")
    token = CancellationToken()
    queue_active = threading.Event()
    watcher = ScanSessionRunner._start_job_window_monitor(hook, token, queue_active)
    try:
        # No background SQLite sidecar creation before the first authorized read.
        with monkeypatch.context() as patch:
            reader = Mock(side_effect=AssertionError("premature SQL"))
            patch.setattr(hook._store, "get_job_control", reader)
            assert hook.monitor_binding_loss() is None
            reader.assert_not_called()
        hook.note_phase("freezing_semantics")
        with monkeypatch.context() as patch:
            patch.setattr(
                hook._store, "get_job_control", Mock(side_effect=sqlite3.OperationalError("busy"))
            )
            assert hook.monitor_binding_loss() is None
            assert not token.is_cancelled()
        current = store.get_job(binding["job_id"])
        store.update_job(binding["job_id"], expected_revision=current["revision"], updates=change)
        wait_for(token.is_cancelled, timeout=5, description="lost binding outside scheduler")
        assert token.reason == reason
        assert hook.stop_new_work()
        assert not hook.cancel_requested()
        with bind_active_job_hook(hook), pytest.raises(JobError) as exc:
            check_job_binding()
        assert exc.value.code == reason
        # A stale reporter must not advance phase, revision, events or progress.
        before = store.get_job(binding["job_id"])
        hook.note_phase("wrong")
        hook.note_progress(completed=111)
        hook.note_event("stale_progress", "wrong")
        after = store.get_job(binding["job_id"])
        assert before == after
        assert not store.latest_event(
            binding["job_id"], run_id=binding["run_id"], kind="stale_progress"
        )
    finally:
        ScanSessionRunner._stop_job_window_monitor(watcher)


@pytest.mark.skipif(not identity.proc_available(), reason="Linux process identity required")
def test_failed_job_reaps_only_a_verified_orphan(tmp_path):
    project = make_project(tmp_path)
    service = make_service(project, terminate_grace=0.5)
    store = store_for(project)
    job_id = start_job(service, request_id="failed-orphan")["job_id"]
    with subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"], start_new_session=True
    ) as scanner:
        try:
            ticks = identity.read_process_start_ticks(scanner.pid)
            assert ticks
            for expected in (ticks + 1, ticks):
                job = store.get_job(job_id)
                store.update_job(
                    job_id,
                    expected_revision=job["revision"],
                    updates={
                        "status": "failed",
                        "error_code": "store_unavailable",
                        "owner_pid": 2**30,
                        "owner_start_ticks": 1,
                        "owner_boot_id": identity.system_boot_id(),
                        "scanner_pid": scanner.pid,
                        "scanner_start_ticks": expected,
                    },
                )
                detail = service.detail(job_id).payload["job"]
                assert detail["status"] == "failed"
                assert detail["error"]["code"] == "store_unavailable"
                if expected != ticks:
                    assert scanner.poll() is None
            assert scanner.wait(timeout=3) == -signal.SIGTERM
        finally:
            if scanner.poll() is None:
                scanner.kill()


@pytest.mark.skipif(not identity.proc_available(), reason="Linux process identity required")
def test_preflight_reports_live_progress_without_a_scanner_sqlite_connection(tmp_path):
    project = make_project(tmp_path)
    release = tmp_path / "release"
    child_code = """
from pathlib import Path
import sqlite3, sys, time
from zscope.orchestration.jobs.scheduler_hook import (
    bind_active_job_hook, job_window_hook_from_environment, report_job_phase, report_job_progress,
)
def forbidden(*args, **kwargs):
    raise AssertionError("SQL before native path admission")
sqlite3.connect = forbidden
hook = job_window_hook_from_environment()
hook.begin_native_preflight()
with bind_active_job_hook(hook):
    report_job_phase("indexing_svf", total=480, unit="modules")
    report_job_progress(completed=417, total=480, unit="modules", force=True)
    deadline = time.monotonic() + 30
    while not Path(sys.argv[1]).exists() and time.monotonic() < deadline:
        assert hook.monitor_binding_loss() is None
        time.sleep(0.05)
    report_job_progress(completed=480, total=480, unit="modules", force=True)
"""

    def builder(config, depth, python_executable):
        return [python_executable, "-c", child_code, str(release)]

    service = make_service(project, scan_command_builder=builder, spawn_owner=True)
    job = start_job(service, request_id="preflight-progress")
    store = store_for(project)
    job_id = job["job_id"]
    try:
        wait_for(
            lambda: store.get_job(job_id)["progress_json"].get("completed") == 417,
            timeout=15,
            description="live progress before opening the store",
        )
        row = store.get_job(job_id)
        assert row["phase"] == "indexing_svf" and row["status"] == "running"
        assert row["progress_json"]["total"] == 480
        assert store.latest_event(job_id, run_id=row["run_id"], kind="phase_changed")
        # A late datagram cannot roll back progress after scheduler admission.
        store.update_job(
            job_id,
            expected_revision=row["revision"],
            updates={"phase": "analyzing_instances", "progress_json": {"completed": 1}},
        )
    finally:
        release.touch()
        wait_terminal(service, job_id, timeout=20)
    assert store.get_job(job_id)["progress_json"]["completed"] == 1


@pytest.mark.skipif(not identity.proc_available(), reason="Linux process identity required")
@pytest.mark.parametrize("orphan", [False, True])
def test_group_teardown_reaches_worker_ignoring_sigterm(tmp_path, orphan):
    from zscope.orchestration.jobs.runner import terminate_process_group

    worker_file = tmp_path / "worker.pid"
    worker_code = (
        "import os, signal, sys, time; from pathlib import Path; "
        "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
        "Path(sys.argv[1]).write_text(str(os.getpid())); time.sleep(30)"
    )
    command = [
        sys.executable,
        "-c",
        "import subprocess,sys,time; subprocess.Popen([sys.executable, '-c', *sys.argv[1:]]); "
        "time.sleep(30)",
        worker_code,
        str(worker_file),
    ]
    service = make_service(make_project(tmp_path), terminate_grace=0.3)
    ticks = None
    with subprocess.Popen(command, start_new_session=True) as scanner:
        try:
            wait_for(
                lambda: worker_file.exists() and worker_file.stat().st_size,
                timeout=5,
                description="SIGTERM-resistant child",
            )
            pid = int(worker_file.read_text())
            ticks = identity.read_process_start_ticks(pid)
            assert ticks and os.getpgid(pid) == scanner.pid
            if orphan:
                assert (
                    service._reap_orphan_scanner(
                        {
                            "scanner_pid": scanner.pid,
                            "scanner_start_ticks": identity.read_process_start_ticks(scanner.pid),
                            "owner_boot_id": identity.system_boot_id(),
                        }
                    )
                    == "reaped"
                )
            else:
                assert terminate_process_group(scanner, grace_seconds=0.3) == "killed"
            assert scanner.wait(timeout=3) == -signal.SIGTERM
            wait_for(
                lambda: identity.probe_process(pid, expected_start_ticks=ticks) is False,
                timeout=3,
                description="SIGKILL after group leader exit",
            )
        finally:
            if scanner.poll() is None:
                scanner.kill()
            if worker_file.exists() and worker_file.stat().st_size:
                pid = int(worker_file.read_text())
                if identity.probe_process(pid, expected_start_ticks=ticks) is True:
                    os.kill(pid, signal.SIGKILL)


@pytest.mark.skipif(not identity.proc_available(), reason="Linux process identity required")
@pytest.mark.parametrize("stop", ["expiry", "signal", "terminal"])
def test_live_owner_stops_scanner_even_while_writer_is_locked(tmp_path, stop):
    """Use a real detached process, shortening only test clocks, never faking a store error."""
    project = make_project(tmp_path)
    ready = tmp_path / "scanner-ready"
    child_code = (
        "import os,sys,time; from pathlib import Path; "
        "Path(sys.argv[1]).write_text(str(os.getpid())); time.sleep(60)"
    )

    def builder(config, depth, python_executable):
        return [python_executable, "-c", child_code, str(ready)]

    service = make_service(project, scan_command_builder=builder)
    job_id = start_job(service, request_id="locked-test")["job_id"]
    store = store_for(project)
    row = store.get_job(job_id)
    run = Path(row["run_dir"])
    log = run / "owner.log"
    grace = 0.3 if stop == "expiry" else 600.0
    command = [
        sys.executable,
        "-c",
        "from zscope.orchestration.jobs.owner import Owner, main; "
        f"Owner._STORE_TRANSIENT_GRACE_SECONDS={grace}; Owner._MONITOR_BUSY_TIMEOUT_MS=25; "
        "raise SystemExit(main())",
        "--store",
        str(store.db_path),
        "--job-id",
        job_id,
        "--run-id",
        row["run_id"],
        "--run-dir",
        str(run),
        "--launch",
        str(run / "launch.json"),
        "--heartbeat-interval",
        "0.2",
        "--terminate-grace",
        "0.5",
    ]
    with (
        log.open("wb") as output,
        subprocess.Popen(
            command,
            stdout=output,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            env={**os.environ, "ZSCOPE_JOB_OWNER_TOKEN": row["owner_token"]},
        ) as process,
    ):
        try:
            wait_for(
                lambda: ready.exists()
                and store.latest_event(job_id, run_id=row["run_id"], kind="scan_launched"),
                description="scanner launch",
            )
            launched = store.get_job(job_id)
            pid = int(ready.read_text())
            ticks = launched["scanner_start_ticks"]
            assert identity.probe_process(pid, expected_start_ticks=ticks) is True
            if stop == "terminal":
                force_status(store, job_id, "failed")
            else:
                with sqlite3.connect(store.db_path) as blocker:
                    blocker.execute("BEGIN IMMEDIATE")
                    wait_for(
                        lambda: "heartbeat failed: database is locked" in log.read_text(),
                        timeout=6,
                        description="real WAL heartbeat contention",
                    )
                    if stop == "signal":
                        process.terminate()
                    wait_for(
                        lambda: identity.probe_process(pid, expected_start_ticks=ticks) is False,
                        timeout=6,
                        description="scanner teardown before DB unlock",
                    )
                    assert store.get_job(job_id)["status"] == "running"
            assert process.wait(timeout=10) == {"expiry": 3, "signal": 0, "terminal": 2}[stop]
            assert identity.probe_process(pid, expected_start_ticks=ticks) is False
            final = store.get_job(job_id)
            if stop == "expiry":
                assert final["status"] == store.list_attempts(job_id)[-1]["status"] == "failed"
                assert final["error_code"] == "store_unavailable"
            elif stop == "signal":
                assert final["status"] == "cancelled"
            else:
                assert final["status"] == "failed"
                assert not store.heartbeat(job_id, owner_token=row["owner_token"], at=utc_now_iso())
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
            current = store.get_job(job_id)
            if (
                identity.probe_process(
                    current["scanner_pid"], expected_start_ticks=current["scanner_start_ticks"]
                )
                is True
            ):
                os.killpg(current["scanner_pid"], signal.SIGKILL)
