"""Detached owner process for one scan job attempt.

The owner is spawned by :class:`zscope.orchestration.jobs.service.ScanJobService`
and outlives the UI/service that started it.  It owns the scanner child
process group, persists every meaningful state change to the job store (the
single source of truth), enforces cancel requests and the ``stop_at`` window
with bounded group termination, and binds the report produced by *this*
attempt — an unchanged pre-existing report in the project root is never
reused as this attempt's result.

Window enforcement is cooperative first: the owner passes the attempt
identifiers to the scanner through the ``ZSCOPE_JOB_*`` environment (see
:mod:`zscope.orchestration.jobs.scheduler_hook`), a session scheduler bound
to the same store observes the window/cancel flags and stops claiming new
work on its own, and only a scanner that keeps running past
``window_grace`` past the deadline is terminated at process granularity.
The watchdog is the bounded backstop of cooperative finalization, not the
primary stop mechanism.

Run as ``python -m zscope.orchestration.jobs`` (see ``__main__.py``).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import time
import traceback
from pathlib import Path
from typing import Any, Dict, List, Optional

from ...reporting.indexed_report import SnapshotReader
from ..validation_store import mark_validation_interrupted
from .fingerprint import compute_input_fingerprint, diff_components
from .identity import self_start_ticks, system_boot_id
from .models import (
    LAUNCH_SCHEMA_VERSION,
    OWNER_HEARTBEAT_SCHEMA,
    PHASE_FINALIZING,
    PHASE_LAUNCHING,
    PHASE_SCANNING,
    PHASE_STOPPING,
    TERMINAL_STATUSES,
    epoch_to_iso,
    merge_coverage,
    extract_questions,
    report_completeness_is_partial,
    utc_now_iso,
)
from .runner import scanner_group_present, terminate_process_group
from .scheduler_hook import (
    JOB_ENV_JOB_ID,
    JOB_ENV_OWNER_PID,
    JOB_ENV_OWNER_START_TICKS,
    JOB_ENV_PROGRESS_FD,
    JOB_ENV_OWNER_TOKEN,
    JOB_ENV_RUN_DIR,
    JOB_ENV_RUN_ID,
    JOB_ENV_STORE,
)
from .store import JobStore
from .work_queue import read_bound_queue_counts

_REPORT_MARKDOWN_CANDIDATES = ("zscope_batch_report.md", "report.md")
_TRANSIENT_STORE_TOKENS = (
    "locked",
    "busy",
    "disk i/o error",
    "i/o error",
    "unable to open database file",
    "protocol error",
)


def _is_transient_store_error(exc: BaseException) -> bool:
    """Return True for transient SQLite I/O or lock errors worth bounded retry."""
    seen: set[int] = set()
    current: Optional[BaseException] = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        message = str(current).lower()
        if isinstance(current, sqlite3.OperationalError) and any(
            token in message for token in _TRANSIENT_STORE_TOKENS
        ):
            return True
        if any(token in message for token in _TRANSIENT_STORE_TOKENS):
            return True
        current = current.__cause__ or current.__context__
    return False


class _OwnerFailure(Exception):
    def __init__(self, code: str, message: str, *, transient: bool = False) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.transient = transient


class Owner:
    _STORE_RETRY_ATTEMPTS = 5
    _STORE_RETRY_BASE_SLEEP = 0.5
    _STORE_TRANSIENT_GRACE_SECONDS = 600.0
    # While the scanner is live the outer loop owns retry and the watchdog.
    # Never spend five full SQLite timeouts inside a single heartbeat.
    _MONITOR_BUSY_TIMEOUT_MS = 500

    def __init__(
        self,
        *,
        store: JobStore,
        job_id: str,
        run_id: str,
        run_dir: Path,
        launch_path: Path,
        token: str,
        heartbeat_interval: float = 1.0,
        terminate_grace: float = 10.0,
        window_finalize_grace: float = 10.0,
        cancel_finalize_grace: float = 2.0,
    ) -> None:
        self.store = store
        self.job_id = job_id
        self.run_id = run_id
        self.run_dir = Path(run_dir)
        self.launch_path = Path(launch_path)
        self.token = token
        self.heartbeat_interval = max(0.2, heartbeat_interval)
        self.terminate_grace = max(0.5, terminate_grace)
        # Cooperative bounds: how long the session gets to stop itself at the
        # deadline / after a cancel before the process-group watchdog fires.
        self.window_finalize_grace = max(0.0, window_finalize_grace)
        self.cancel_finalize_grace = max(0.0, cancel_finalize_grace)
        self.launch: Dict[str, Any] = {}
        self.job: Dict[str, Any] = {}
        self.artifacts: List[Dict[str, Any]] = []
        self._stop_signal: Optional[int] = None
        self._scanner: Optional[subprocess.Popen[bytes]] = None
        self._scanner_ticks: Optional[int] = None
        self._offline_stop_outcome: Optional[tuple[str, str]] = None
        self._last_heartbeat = 0.0
        self._transient_store_since: Optional[float] = None
        self._progress_reader: Optional[socket.socket] = None
        self._progress_phase = PHASE_SCANNING

    # -- helpers -------------------------------------------------------------

    def _log(self, message: str) -> None:
        print(f"[owner {self.job_id}/{self.run_id}] {message}", file=sys.stderr, flush=True)

    def _event(self, kind: str, message: str, data: Optional[Dict[str, Any]] = None) -> None:
        try:
            self.store.append_event(
                self.job_id,
                run_id=self.run_id,
                kind=kind,
                message=message,
                data=data,
                busy_timeout_ms=(
                    self._MONITOR_BUSY_TIMEOUT_MS if self._scanner is not None else None
                ),
            )
        except Exception as exc:  # events must not kill the owner
            self._log(f"failed to append event {kind}: {exc}")

    def _reload_job(self, *, monitoring: bool = False) -> Dict[str, Any]:
        last_exc: Optional[Exception] = None
        job: Optional[Dict[str, Any]] = None
        attempts = 1 if monitoring else self._STORE_RETRY_ATTEMPTS
        for attempt in range(attempts):
            try:
                job = (
                    self.store.get_job_control(self.job_id)
                    if monitoring
                    else self.store.get_job(self.job_id)
                )
                last_exc = None
                break
            except Exception as exc:
                last_exc = exc
                if attempt + 1 < attempts and _is_transient_store_error(exc):
                    time.sleep(min(2.0, self._STORE_RETRY_BASE_SLEEP * (attempt + 1)))
                    continue
                raise _OwnerFailure(
                    "store_unavailable",
                    f"cannot reload job: {exc}",
                    transient=_is_transient_store_error(exc),
                ) from exc
        if last_exc is not None:
            raise _OwnerFailure(
                "store_unavailable",
                f"cannot reload job: {last_exc}",
                transient=_is_transient_store_error(last_exc),
            ) from last_exc
        if job is None:
            raise _OwnerFailure("job_missing", "job row disappeared from the store")
        if job.get("run_id") != self.run_id:
            raise _OwnerFailure(
                "attempt_superseded",
                "job now belongs to a different run; this owner stands down",
            )
        if job.get("owner_token") != self.token:
            raise _OwnerFailure("owner_token_mismatch", "job now belongs to another owner")
        if job.get("status") in TERMINAL_STATUSES:
            raise _OwnerFailure("attempt_superseded", f"job already terminal ({job['status']})")
        if (
            self._scanner is not None
            and self.job.get("input_revision")
            and job.get("input_revision") != self.job["input_revision"]
        ):
            raise _OwnerFailure("attempt_superseded", "scanner input revision changed")
        self.job = job
        return job

    def _update(
        self,
        updates: Dict[str, Any],
        *,
        attempts: int = 5,
        attempt_fields: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        from .models import JobError

        last_error: Optional[Exception] = None
        monitoring = self._scanner is not None
        while attempts > 0:
            try:
                job = self._reload_job(monitoring=monitoring)
                updated = self.store.update_job(
                    self.job_id,
                    expected_revision=int(job["revision"]),
                    updates=updates,
                    attempt_fields=attempt_fields,
                    busy_timeout_ms=self._MONITOR_BUSY_TIMEOUT_MS if monitoring else None,
                )
                self.job = updated
                return updated
            except (JobError, sqlite3.Error, _OwnerFailure) as exc:
                if isinstance(exc, JobError) and exc.code == "revision_conflict":
                    last_error = exc
                    attempts -= 1
                    time.sleep(0.1)
                    continue
                if not monitoring or not _is_transient_store_error(exc):
                    if isinstance(exc, JobError):
                        raise _OwnerFailure(exc.code, exc.message) from exc
                    raise
                # The same lock can race scanner PID publication, the stopping
                # transition, or the final commit after a successful heartbeat.
                self._note_transient_store_error(str(exc))
                if updates.get("phase") == PHASE_STOPPING:
                    # The watchdog must not wait to advertise that it is stopping.
                    return self.job
                if self._scanner is not None and self._scanner.poll() is None:
                    raw_stop = self.launch.get("stop_at_epoch")
                    if raw_stop is None:
                        raw_stop = self.job.get("stop_at_epoch")
                    stop_at = float(raw_stop) if raw_stop is not None else None
                    if self._stop_signal:
                        self._stop_scanner_offline(f"signal:{self._stop_signal}")
                    elif self.job.get("cancel_requested_at"):
                        self._await_scanner_exit(
                            self.cancel_finalize_grace, interrupt_on_cancel=False
                        )
                        self._stop_scanner_offline("cancel during store outage")
                    elif stop_at is not None and time.time() >= stop_at:
                        self._await_scanner_exit(
                            self.window_finalize_grace, interrupt_on_cancel=True
                        )
                        self._stop_scanner_offline("stop window during store outage")
                time.sleep(self._STORE_RETRY_BASE_SLEEP)
        raise _OwnerFailure("store_conflict", f"failed to update job after retries: {last_error}")

    def _heartbeat(self, *, force: bool = False) -> None:
        now = time.monotonic()
        if not force and now - self._last_heartbeat < self.heartbeat_interval:
            return
        at = utc_now_iso()
        accepted = False
        last_exc: Optional[Exception] = None
        monitoring = self._scanner is not None
        attempts = 1 if monitoring else self._STORE_RETRY_ATTEMPTS
        for attempt in range(attempts):
            try:
                if monitoring:
                    accepted = self.store.heartbeat(
                        self.job_id,
                        run_id=self.run_id,
                        owner_token=self.token,
                        at=at,
                        busy_timeout_ms=self._MONITOR_BUSY_TIMEOUT_MS,
                    )
                else:
                    accepted = self.store.heartbeat(
                        self.job_id, run_id=self.run_id, owner_token=self.token, at=at
                    )
                last_exc = None
                break
            except Exception as exc:
                last_exc = exc
                if attempt + 1 < attempts and _is_transient_store_error(exc):
                    time.sleep(min(2.0, self._STORE_RETRY_BASE_SLEEP * (attempt + 1)))
                    continue
                raise _OwnerFailure(
                    "store_unavailable",
                    f"heartbeat failed: {exc}",
                    transient=_is_transient_store_error(exc),
                ) from exc
        if last_exc is not None:
            raise _OwnerFailure(
                "store_unavailable",
                f"heartbeat failed: {last_exc}",
                transient=_is_transient_store_error(last_exc),
            ) from last_exc
        if not accepted:
            raise _OwnerFailure(
                "attempt_superseded",
                "heartbeat rejected: the job row no longer belongs to this owner",
            )
        # Only a committed heartbeat may suppress the next attempt. Otherwise
        # a skipped beat followed by a successful WAL read resets the grace.
        self._last_heartbeat = time.monotonic()
        receipt = {
            "schema": OWNER_HEARTBEAT_SCHEMA,
            "job_id": self.job_id,
            "run_id": self.run_id,
            "token": self.token,
            "pid": os.getpid(),
            "start_ticks": self.job.get("owner_start_ticks"),
            "boot_id": self.job.get("owner_boot_id"),
            "at": at,
            "status": self.job.get("status"),
        }
        try:
            tmp = self.run_dir / "owner.json.tmp"
            tmp.write_text(json.dumps(receipt, indent=2), encoding="utf-8")
            os.replace(tmp, self.run_dir / "owner.json")
        except OSError as exc:
            self._log(f"cannot write owner receipt: {exc}")

    def _note_transient_store_error(self, message: str) -> None:
        now = time.monotonic()
        if self._transient_store_since is None:
            self._transient_store_since = now
            self._log(f"transient job store error while monitoring scanner; retrying: {message}")
        if now >= self._transient_store_since + self._STORE_TRANSIENT_GRACE_SECONDS:
            raise _OwnerFailure("store_unavailable", message, transient=True)

    def _monitor_job(self) -> Optional[Dict[str, Any]]:
        """Keep observing control state even when a competing writer owns jobs.db."""
        try:
            job = self._reload_job(monitoring=True)
            self._heartbeat(force=self._transient_store_since is not None)
        except _OwnerFailure as exc:
            if not exc.transient:
                raise
            self._note_transient_store_error(exc.message)
            return None
        if self._transient_store_since is not None:
            elapsed = time.monotonic() - self._transient_store_since
            self._log(f"job store recovered after {elapsed:.1f}s")
            self._transient_store_since = None
        return job

    def _add_artifact(self, kind: str, path: Path, *, status: Optional[str] = None) -> None:
        if status is None:
            status = "available" if path.exists() else "missing"
        for artifact in self.artifacts:
            if artifact["kind"] == kind and artifact["path"] == str(path):
                artifact["status"] = status
                return
        self.artifacts.append({"kind": kind, "path": str(path), "status": status})

    # -- launch / verification -------------------------------------------------

    def _load_launch(self) -> None:
        try:
            payload = json.loads(self.launch_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise _OwnerFailure("launch_invalid", f"cannot read launch file: {exc}") from exc
        if payload.get("schema") != LAUNCH_SCHEMA_VERSION:
            raise _OwnerFailure("launch_invalid", "launch file schema mismatch")
        if payload.get("job_id") != self.job_id or payload.get("run_id") != self.run_id:
            raise _OwnerFailure("launch_invalid", "launch file does not match this attempt")
        if payload.get("owner_token") != self.token:
            raise _OwnerFailure("launch_invalid", "launch file token mismatch")
        argv = payload.get("argv")
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
            raise _OwnerFailure("launch_invalid", "launch argv is missing or malformed")
        self.launch = payload

    def _verify_row_ownership(self) -> None:
        job = self.store.get_job(self.job_id)
        if job is None:
            raise _OwnerFailure("job_missing", "job row disappeared from the store")
        if job.get("run_id") != self.run_id:
            raise _OwnerFailure("attempt_superseded", "job belongs to a newer run")
        if job.get("owner_token") != self.token:
            raise _OwnerFailure("owner_token_mismatch", "owner token mismatch; refusing to act")
        if job.get("status") in TERMINAL_STATUSES:
            raise _OwnerFailure("attempt_superseded", f"job already terminal ({job.get('status')})")
        self.job = job

    def _publish_identity(self) -> None:
        ticks = self_start_ticks()
        boot_id = system_boot_id()
        self._update(
            {
                "owner_pid": os.getpid(),
                "owner_start_ticks": ticks,
                "owner_boot_id": boot_id,
            }
        )
        self._event(
            "owner_started",
            f"owner process started (pid={os.getpid()})",
            {"pid": os.getpid(), "start_ticks": ticks, "boot_id": boot_id},
        )

    # -- input fingerprint -------------------------------------------------------

    def _bind_inputs(self) -> None:
        config_path = str(self.job.get("config_path") or "")
        scan_depth = self.job.get("scan_depth")
        fingerprint = compute_input_fingerprint(
            Path(config_path), scan_depth=scan_depth if scan_depth else None
        )
        previous = str(self.job.get("input_revision") or "")
        current = fingerprint["sha256"]
        expected = self.launch.get("expected_input_revision")
        if expected is not None and (expected != previous or expected != current):
            raise _OwnerFailure(
                "schedule_input_changed",
                "Scheduled inputs changed before scanner launch; refusing to rebind this window.",
            )
        if previous and previous != current:
            old_components = self.job.get("input_components_json") or {}
            if not isinstance(old_components, dict):
                old_components = {}
            changed = diff_components(old_components, fingerprint["components"])
            self._event(
                "input_changed",
                "bound inputs changed since the job was created; previous attempt "
                "results stay revoked and this attempt re-verifies",
                {"components": changed, "previous": previous, "current": current},
            )
        self._update(
            {
                "input_revision": current,
                "input_components_json": fingerprint["components"],
            }
        )
        self._event(
            "input_fingerprint",
            f"attempt input fingerprint {current[:16]}…",
            {"sha256": current},
        )

    # -- report binding ---------------------------------------------------------

    @staticmethod
    def _signature(path: Path) -> Optional[tuple[int, int]]:
        try:
            stat = path.stat()
        except OSError:
            return None
        return (stat.st_mtime_ns, stat.st_size)

    def _bind_report(self, baseline: Dict[str, Optional[tuple[int, int]]]) -> Dict[str, Any]:
        report_info: Dict[str, Any] = {
            "available": False,
            "report_id": None,
            "path": None,
            "source_path": None,
            "reason": None,
        }
        candidates = self.launch.get("report_candidates") or []
        saw_stale = False
        for candidate in candidates:
            path = Path(candidate)
            now_sig = self._signature(path)
            if now_sig is None:
                continue
            if baseline.get(str(path)) == now_sig:
                saw_stale = True
                continue
            # Signature changed during this attempt: bind the new report.
            target = self.run_dir / "report.json"
            try:
                tmp = self.run_dir / "report.json.tmp"
                shutil.copyfile(path, tmp)
                os.replace(tmp, target)
            except OSError as exc:
                self._event("report_missing", f"report copy failed: {exc}", {"path": str(path)})
                continue
            # Decode through the formal reader so the shared-json object graph
            # (write_report_atomic's only product format) is validated — a
            # missing reference or a wrong object digest rejects the binding —
            # and the logical report, not the storage envelope, is what feeds
            # coverage/questions extraction.
            parsed: Optional[Dict[str, Any]] = None
            try:
                loaded, digest = SnapshotReader().read_with_digest(target)
                if isinstance(loaded, dict):
                    parsed = loaded
            except (OSError, ValueError, RuntimeError) as exc:
                self._event(
                    "report_unreadable",
                    f"report produced by this attempt is not decodable: {exc}",
                    {"path": str(path), "bound": str(target)},
                )
                continue
            if parsed is None:
                self._event(
                    "report_unreadable",
                    "report produced by this attempt did not decode to a report object",
                    {"path": str(path), "bound": str(target)},
                )
                continue
            report_info.update(
                {
                    "available": True,
                    "report_id": digest,
                    "path": str(target),
                    "source_path": str(path),
                    "size_bytes": target.stat().st_size,
                    "bound_at": utc_now_iso(),
                }
            )
            self._add_artifact("report", target)
            self._event(
                "report_bound",
                f"bound report {path.name} produced by this attempt",
                {
                    "source_path": str(path),
                    "path": str(target),
                    "sha256": digest,
                    "size_bytes": report_info["size_bytes"],
                },
            )
            self._bind_markdown(path)
            report_info["_parsed"] = parsed  # internal; stripped before persist
            return report_info
        report_info["reason"] = "report_not_updated" if saw_stale else "report_not_produced"
        self._event(
            "report_missing",
            (
                "no report produced by this attempt"
                if not saw_stale
                else "only a pre-existing report is present; not binding it"
            ),
            {"reason": report_info["reason"]},
        )
        return report_info

    def _bind_markdown(self, source_report: Path) -> None:
        for name in _REPORT_MARKDOWN_CANDIDATES:
            candidate = source_report.parent / name
            if candidate.suffix != ".md":
                continue
            try:
                stat = candidate.stat()
            except OSError:
                continue
            if time.time() - stat.st_mtime > 3600:
                continue
            target = self.run_dir / name
            try:
                shutil.copyfile(candidate, target)
            except OSError:
                continue
            self._add_artifact("report_markdown", target)
            return

    # -- scanner lifecycle ------------------------------------------------------

    def _read_preflight_progress(self) -> None:
        """Only the owner opens jobs.db during native output-path admission."""
        if self._progress_reader is None:
            return
        for _ in range(32):
            try:
                data = self._progress_reader.recv(8192)
                if not data:
                    return
                phase, progress, message = json.loads(data)
                if not isinstance(phase, str) or not isinstance(progress, dict):
                    continue
                if self.store.record_preflight_progress(
                    self.job_id,
                    run_id=self.run_id,
                    owner_token=self.token,
                    previous_phase=self._progress_phase,
                    phase=phase,
                    progress=progress,
                    message=str(message),
                ):
                    self._progress_phase = phase
            except (OSError, sqlite3.Error, ValueError, TypeError):
                # Telemetry must not turn a transient lock into a failed scan.
                return

    def _spawn_scanner(self) -> None:
        argv = [str(part) for part in self.launch["argv"]]
        cwd = str(self.launch.get("cwd") or "") or None
        if cwd and not Path(cwd).is_dir():
            raise _OwnerFailure(
                "working_directory_missing", f"recorded working directory is gone: {cwd}"
            )
        log_path = self.run_dir / "scanner.log"
        self._add_artifact("scanner_log", log_path, status="available")
        # The session inside the scanner binds to this attempt through the
        # ZSCOPE_JOB_* environment (window/cancel state stays in the job
        # store). A session without these identifiers keeps its
        # current unwired behaviour.
        scanner_env = dict(os.environ)
        scanner_env.pop(JOB_ENV_PROGRESS_FD, None)
        # Stage 1 live Linux profiling showed 157 glibc 64 MiB arenas under high
        # validator thread counts when MALLOC_ARENA_MAX is unset. Converge to a
        # small arena count by default while honoring explicit caller overrides.
        if sys.platform.startswith("linux"):
            scanner_env.setdefault("MALLOC_ARENA_MAX", "4")
        if self.launch.get("static_only"):
            scanner_env["ZSCOPE_STATIC_JOB"] = "1"
        scanner_env[JOB_ENV_STORE] = str(self.store.db_path)
        scanner_env[JOB_ENV_JOB_ID] = self.job_id
        scanner_env[JOB_ENV_RUN_ID] = self.run_id
        scanner_env[JOB_ENV_OWNER_TOKEN] = self.token
        scanner_env[JOB_ENV_OWNER_PID] = str(os.getpid())
        scanner_env[JOB_ENV_OWNER_START_TICKS] = str(self_start_ticks() or "")
        scanner_env[JOB_ENV_RUN_DIR] = str(self.run_dir)
        log_handle = open(log_path, "ab", buffering=0)
        sender: Optional[socket.socket] = None
        try:
            if os.name == "posix":
                self._progress_reader, sender = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
                self._progress_reader.setblocking(False)
                sender.setblocking(False)
                scanner_env[JOB_ENV_PROGRESS_FD] = str(sender.fileno())
            self._scanner = subprocess.Popen(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=log_handle,
                stderr=subprocess.STDOUT,
                cwd=cwd,
                env=scanner_env,
                pass_fds=(sender.fileno(),) if sender is not None else (),
                start_new_session=(os.name == "posix"),
            )
        except OSError as exc:
            log_handle.close()
            raise _OwnerFailure("scanner_spawn_failed", f"cannot start scanner: {exc}") from exc
        finally:
            if sender is not None:
                sender.close()
            # The child holds its own dup of the fd; the parent's copy may go.
            try:
                log_handle.close()
            except Exception:
                pass
        process = self._scanner
        from .identity import read_process_start_ticks

        self._scanner_ticks = read_process_start_ticks(process.pid)
        self._update(
            {
                "scanner_pid": process.pid,
                "scanner_start_ticks": self._scanner_ticks,
                "phase": PHASE_SCANNING,
            }
        )
        self._event(
            "scan_launched",
            f"scanner process started (pid={process.pid})",
            {"pid": process.pid, "argv": argv, "cwd": cwd},
        )

    def _terminate_scanner(self, *, reason: str) -> str:
        assert self._scanner is not None
        outcome = self._stop_scanner_offline(reason)
        exit_code = self._scanner.poll()
        self._event(
            "scan_terminated",
            f"scanner group {outcome} after {reason}",
            {
                "outcome": outcome,
                "reason": reason,
                "exit_code": exit_code,
                "signal": -exit_code if isinstance(exit_code, int) and exit_code < 0 else None,
            },
        )
        return outcome

    # -- finalization -------------------------------------------------------------

    def _persist_window_pending(self) -> None:
        target = self.run_dir / "pending.json"
        if target.exists():
            # A session scheduler bound to this attempt already persisted the
            # real remaining queue before it exited; the owner's
            # process-granularity placeholder must never overwrite it.
            count: Optional[int] = None
            try:
                payload = json.loads(target.read_text(encoding="utf-8"))
                if isinstance(payload, dict):
                    raw_count = payload.get("count")
                    if isinstance(raw_count, int):
                        count = raw_count
            except (OSError, ValueError):
                count = None
            self._add_artifact("pending", target)
            self._event(
                "pending_preserved",
                "real pending queue persisted by the session was kept",
                {"path": str(target), "count": count},
            )
            return
        payload = {
            "schema": "zscope.scan-job-pending.v1",
            "job_id": self.job_id,
            "run_id": self.run_id,
            "source": "owner_window_stop",
            "capped": False,
            "count": 0,
            "items": [],
            "note": (
                "window stop was enforced by the owner at process granularity; "
                "the scanner-internal queue is only introspected once the "
                "session scheduler hook (zscope.orchestration.jobs.scheduler_hook) "
                "is wired into ScanSessionRunner"
            ),
        }
        try:
            tmp = self.run_dir / "pending.json.tmp"
            tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, target)
            self._add_artifact("pending", target)
        except OSError as exc:
            self._log(f"cannot persist pending.json: {exc}")

    def _await_scanner_exit(self, grace_seconds: float, *, interrupt_on_cancel: bool) -> str:
        """Cooperative stop: give the session a bounded chance to exit itself.

        The session scheduler inside the scanner observes the window/cancel
        flags through the job store, stops claiming new work, finishes the
        claimed work bounded, persists the real remaining queue and exits.
        The owner heartbeats while waiting and honours an owner signal
        immediately (bounded teardown wins over the wait).  When entered
        from the cancel branch, ``interrupt_on_cancel`` is False: the cancel
        request itself is why we are waiting, not a reason to stop waiting.
        Returns ``"exited"``, ``"timeout"``, ``"cancel"`` or ``"signal"``.
        """

        assert self._scanner is not None
        deadline = time.monotonic() + max(0.0, grace_seconds)
        while True:
            if self._scanner.poll() is not None:
                return "exited"
            if self._stop_signal is not None:
                return "signal"
            if time.monotonic() >= deadline:
                return "timeout"
            self._monitor_job()
            if interrupt_on_cancel and self.job.get("cancel_requested_at"):
                return "cancel"
            time.sleep(0.2)

    def _attempt_work_queue_path(self) -> Optional[Path]:
        """Use the actual scheduler receipt, never glob or a report-supplied path."""
        job_dir = (self.store.db_path.parent / self.job_id).resolve()
        receipt = self.store.latest_event(
            self.job_id, run_id=self.run_id, kind="session_scheduler_started"
        )
        if receipt is None:
            canonical = (job_dir / "work-queue.db").resolve()
            return canonical if canonical.parent == job_dir else None
        data = receipt["data"]
        if data.get("input_revision") != self.job.get("input_revision"):
            return None
        raw = data.get("work_queue")
        if not isinstance(raw, str) or not Path(raw).is_absolute():
            return None
        path = Path(raw).resolve()
        if path.parent not in {job_dir, self.run_dir.resolve()}:
            return None
        if path.name != "work-queue.db" and not path.name.startswith("work-queue.db."):
            return None
        return path

    def _finalize(
        self,
        *,
        status: str,
        exit_code: Optional[int],
        baseline: Dict[str, Optional[tuple[int, int]]],
        error_code: Optional[str] = None,
        error_message: Optional[str] = None,
        report_info: Optional[Dict[str, Any]] = None,
    ) -> None:
        if report_info is None:
            report_info = self._bind_report(baseline)
        parsed = report_info.pop("_parsed", None)
        coverage = merge_coverage(parsed)
        questions = extract_questions(parsed)
        # The queue is per job/input and survives attempts. Read only its real
        # SQL counts, never the number of business questions or a capped JSON
        # sample. An unwired scanner has no measured remaining denominator.
        self._verify_row_ownership()
        queue_path = self._attempt_work_queue_path()
        counts = (
            read_bound_queue_counts(
                queue_path,
                job_id=self.job_id,
                input_revision=str(self.job.get("input_revision") or ""),
            )
            if queue_path is not None
            else None
        )
        pending_count = (
            sum(counts[key] for key in ("pending", "active", "deferred"))
            if counts is not None
            else None
        )
        if status == "completed" and counts is not None and (pending_count or counts["failed"]):
            status = "partial"
            error_code = "scan_incomplete"
            error_message = "measured work queue has remaining or failed work"
        updates: Dict[str, Any] = {
            "status": status,
            "phase": None,
            "report_json": {k: v for k, v in report_info.items() if not k.startswith("_")},
            "coverage_json": coverage,
            "questions_json": questions,
            "pending_count": pending_count,
            "artifacts_json": self.artifacts,
            "error_code": error_code,
            "error_message": (error_message or "")[:2000] or None,
        }
        self._update(
            updates,
            attempt_fields={
                "status": status,
                "input_revision": self.job.get("input_revision"),
                "started_at": self.job.get("started_at"),
                "ended_at": utc_now_iso(),
                "exit_code": exit_code,
                "exit_signal": -exit_code if isinstance(exit_code, int) and exit_code < 0 else None,
                "report_path": report_info.get("path"),
                "report_id": report_info.get("report_id"),
                "error_code": error_code,
                "error_message": (error_message or "")[:2000] or None,
            },
        )
        self._event(
            "job_terminal",
            f"job reached terminal state {status}",
            {"status": status, "exit_code": exit_code, "error_code": error_code},
        )
        mark_validation_interrupted(self.store.db_path.parent, self.job)

    # -- main loop ---------------------------------------------------------------

    def run(self) -> int:
        try:
            return self._run()
        finally:
            # Popen is our own child even if the row has since been replaced.
            # Reap it before main() tries to write anything to a locked store.
            # This also covers failures between Popen and scanner_pid publication.
            try:
                if self._scanner is not None and (
                    self._scanner.poll() is None
                    or scanner_group_present(self._scanner.pid, self._scanner_ticks)
                ):
                    self._stop_scanner_offline("owner exiting")
            finally:
                if self._progress_reader is not None:
                    self._progress_reader.close()

    def _stop_scanner_offline(self, reason: str) -> str:
        assert self._scanner is not None
        outcome = terminate_process_group(
            self._scanner, grace_seconds=self.terminate_grace, start_ticks=self._scanner_ticks
        )
        # Do not repeatedly signal an already-terminated group whose last
        # worker is waiting to be reaped by its new parent.
        self._scanner_ticks = None
        if outcome in {"terminated", "killed"} and self._offline_stop_outcome is None:
            self._offline_stop_outcome = (reason, outcome)
        self._log(f"scanner group {outcome}: {reason}")
        return outcome

    def _run(self) -> int:
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self._add_artifact("launch", self.launch_path)
        self._add_artifact("owner_log", self.run_dir / "owner.log")
        self._load_launch()
        self._verify_row_ownership()
        self._publish_identity()
        self._heartbeat(force=True)

        cancel_seen_early = bool(self.job.get("cancel_requested_at"))
        self._update({"status": "running", "started_at": utc_now_iso(), "phase": PHASE_LAUNCHING})
        self.store.record_attempt(
            {
                "job_id": self.job_id,
                "run_id": self.run_id,
                "attempt_no": self.store.next_attempt_no(self.job_id),
                "status": "running",
                "input_revision": self.job.get("input_revision"),
                "started_at": utc_now_iso(),
            }
        )
        self._bind_inputs()
        baseline = {
            str(path): self._signature(Path(path))
            for path in (self.launch.get("report_candidates") or [])
        }

        if cancel_seen_early:
            self._event("cancel_observed", "cancel was requested before the scanner started")
            self._finalize(
                status="cancelled",
                exit_code=None,
                baseline=baseline,
                error_code="cancelled",
                error_message="cancelled before the scanner process started",
            )
            return 0

        stop_at_epoch = self.launch.get("stop_at_epoch")
        stop_at_epoch = float(stop_at_epoch) if stop_at_epoch is not None else None
        if stop_at_epoch is not None and time.time() >= stop_at_epoch:
            self._event("stop_window_reached", "stop window closed before scanner launch")
            self._finalize(
                status="partial",
                exit_code=None,
                baseline=baseline,
                error_code="stop_window_closed",
                error_message="window closed before scanner launch",
            )
            return 0
        self._spawn_scanner()
        assert self._scanner is not None

        terminal_status: Optional[str] = None
        terminal_error: Optional[tuple[str, str]] = None
        report_info: Optional[Dict[str, Any]] = None
        while True:
            exit_code = self._scanner.poll()
            job = self._monitor_job()
            if job is None:
                # A stop request must not wait for the store to become writable.
                # After teardown keep retrying the binding before finalization.
                if exit_code is None and self._stop_signal is not None:
                    self._stop_scanner_offline(f"signal:{self._stop_signal}")
                elif exit_code is None and self.job.get("cancel_requested_at"):
                    self._await_scanner_exit(self.cancel_finalize_grace, interrupt_on_cancel=False)
                    self._stop_scanner_offline("cancel during store outage")
                elif (
                    exit_code is None and stop_at_epoch is not None and time.time() >= stop_at_epoch
                ):
                    self._await_scanner_exit(self.window_finalize_grace, interrupt_on_cancel=True)
                    self._stop_scanner_offline("stop window during store outage")
                time.sleep(min(1.0, self._STORE_RETRY_BASE_SLEEP))
                continue
            self._read_preflight_progress()
            if self._stop_signal is not None:
                self._terminate_scanner(reason=f"signal:{self._stop_signal}")
                self._update({"phase": PHASE_STOPPING})
                self._event("cancel_observed", f"owner received signal {self._stop_signal}")
                terminal_status = "cancelled"
                terminal_error = ("owner_signal", f"owner received signal {self._stop_signal}")
                break
            if job.get("cancel_requested_at"):
                self._update({"status": "stopping", "phase": PHASE_STOPPING})
                self._event("cancel_observed", "cancel requested via the job store")
                outcome = "already_exited"
                if self._scanner.poll() is None:
                    # Cooperative first: a session scheduler bound to this
                    # attempt interrupts its work and persists the real
                    # remaining queue bounded; the watchdog only fires when
                    # the scanner ignores the request for cancel_finalize_grace.
                    outcome = self._await_scanner_exit(
                        self.cancel_finalize_grace, interrupt_on_cancel=False
                    )
                    if outcome == "signal":
                        self._event("cancel_observed", f"owner received signal {self._stop_signal}")
                    if self._scanner.poll() is None:
                        self._event(
                            "cancel_watchdog",
                            "session did not stop within the cooperative cancel grace; "
                            "watchdog teardown",
                            {"outcome": outcome},
                        )
                self._terminate_scanner(reason="cancel")
                terminal_status = "cancelled"
                terminal_error = ("cancelled", "cancel requested")
                break
            if stop_at_epoch is not None and time.time() >= stop_at_epoch:
                resolved = self.job.get("resolved_stop_time") or epoch_to_iso(stop_at_epoch)
                self._update({"status": "stopping", "phase": PHASE_STOPPING})
                self._event(
                    "stop_window_reached",
                    f"stop window reached at {resolved}; bounded finish, job will be partial",
                    {"resolved_stop_time": resolved},
                )
                # Cooperative deadline first: the session scheduler stops
                # claiming on its own and finalizes bounded (finish claimed
                # work, persist the real remaining queue, exit).  The
                # process-group termination below is only the bounded
                # backstop for a session that keeps running past the grace.
                outcome = self._await_scanner_exit(
                    self.window_finalize_grace, interrupt_on_cancel=True
                )
                if outcome == "cancel":
                    self._event("cancel_observed", "cancel requested via the job store")
                    self._terminate_scanner(reason="cancel")
                    terminal_status = "cancelled"
                    terminal_error = ("cancelled", "cancel requested")
                    break
                if outcome == "signal":
                    self._event("cancel_observed", f"owner received signal {self._stop_signal}")
                    self._terminate_scanner(reason=f"signal:{self._stop_signal}")
                    terminal_status = "cancelled"
                    terminal_error = ("owner_signal", f"owner received signal {self._stop_signal}")
                    break
                if self._scanner.poll() is None:
                    self._event(
                        "window_watchdog",
                        "session did not finish within the cooperative window; "
                        "watchdog teardown",
                        {"outcome": outcome},
                    )
                    self._terminate_scanner(reason="stop_window")
                elif self._offline_stop_outcome is not None:
                    _, offline_outcome = self._offline_stop_outcome
                    self._event(
                        "window_watchdog",
                        "session did not finish within the cooperative window; "
                        "watchdog teardown during store contention",
                        {"outcome": outcome},
                    )
                    exit_code = self._scanner.poll()
                    self._event(
                        "scan_terminated",
                        f"scanner group {offline_outcome} after stop_window",
                        {
                            "outcome": offline_outcome,
                            "reason": "stop_window",
                            "exit_code": exit_code,
                            "signal": (
                                -exit_code
                                if isinstance(exit_code, int) and exit_code < 0
                                else None
                            ),
                        },
                    )
                else:
                    self._event(
                        "window_cooperative_exit",
                        "session exited after cooperative window finalization",
                        {"outcome": outcome},
                    )
                self._persist_window_pending()
                terminal_status = "partial"
                terminal_error = ("stop_window_reached", "stop window reached before completion")
                break
            if exit_code is not None:
                # Bind first so a bare exit-2 (exception without a report) is
                # not misreported as a partial scan.
                report_info = self._bind_report(baseline)
                terminal_status = self._status_from_exit(
                    exit_code, report_bound=bool(report_info.get("available"))
                )
                if terminal_status == "failed":
                    terminal_error = ("scan_failed", f"scanner exited with code {exit_code}")
                elif terminal_status == "partial":
                    terminal_error = ("scan_incomplete", "scan finished incomplete")
                break
            time.sleep(0.2)

        final_exit = self._scanner.poll()
        self._finalize(
            status=terminal_status or "failed",
            exit_code=final_exit,
            baseline=baseline,
            error_code=terminal_error[0] if terminal_error else None,
            error_message=terminal_error[1] if terminal_error else None,
            report_info=report_info,
        )
        return 0

    @staticmethod
    def _status_from_exit(exit_code: int, *, report_bound: bool) -> str:
        if exit_code in (0, 1):
            return "completed"
        if exit_code == 2 and report_bound:
            # CLI exit 2 means either an incomplete scan (report persisted) or
            # an unhandled exception (no report); the binding distinguishes.
            return "partial"
        return "failed"

    def install_signal_handlers(self) -> None:
        def _handler(signum: int, _frame: Any) -> None:
            self._stop_signal = signum

        if os.name == "posix":
            signal.signal(signal.SIGTERM, _handler)
            signal.signal(signal.SIGINT, _handler)


def _parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="zscope.orchestration.jobs")
    parser.add_argument("--job-id", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--store", required=True)
    parser.add_argument("--run-dir", required=True)
    parser.add_argument("--launch", required=True)
    parser.add_argument("--heartbeat-interval", type=float, default=1.0)
    parser.add_argument("--terminate-grace", type=float, default=10.0)
    parser.add_argument("--window-finalize-grace", type=float, default=10.0)
    parser.add_argument("--cancel-finalize-grace", type=float, default=2.0)
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = _parse_args(argv)
    token = os.environ.get("ZSCOPE_JOB_OWNER_TOKEN", "")
    store = JobStore(args.store)
    owner = Owner(
        store=store,
        job_id=args.job_id,
        run_id=args.run_id,
        run_dir=Path(args.run_dir),
        launch_path=Path(args.launch),
        token=token,
        heartbeat_interval=args.heartbeat_interval,
        terminate_grace=args.terminate_grace,
        window_finalize_grace=args.window_finalize_grace,
        cancel_finalize_grace=args.cancel_finalize_grace,
    )
    owner.install_signal_handlers()
    try:
        return owner.run()
    except _OwnerFailure as exc:
        owner._log(f"owner aborted: {exc.code}: {exc.message}")
        if exc.code in {"attempt_superseded", "owner_token_mismatch", "job_missing"}:
            return 2
        _mark_failed(store, owner, exc.code, exc.message)
        return 3
    except Exception as exc:  # crash must never fake a terminal success
        owner._log(f"owner crashed: {traceback.format_exc()}")
        _mark_failed(store, owner, "owner_crashed", f"{type(exc).__name__}: {exc}")
        return 3


def _mark_failed(store: JobStore, owner: Owner, code: str, message: str) -> None:
    try:
        job = store.get_job(owner.job_id)
        if (
            job is None
            or job.get("run_id") != owner.run_id
            or job.get("owner_token") != owner.token
        ):
            return
        if job.get("status") in TERMINAL_STATUSES:
            return
        store.update_job(
            owner.job_id,
            expected_revision=int(job["revision"]),
            updates={
                "status": "failed",
                "error_code": code,
                "error_message": message[:2000],
            },
            attempt_fields={
                "status": "failed",
                "input_revision": job.get("input_revision"),
                "started_at": job.get("started_at"),
                "ended_at": utc_now_iso(),
                "error_code": code,
                "error_message": message[:2000],
            },
        )
        store.append_event(
            owner.job_id,
            run_id=owner.run_id,
            kind="job_terminal",
            message=f"job failed: {code}",
            data={"status": "failed", "error_code": code},
        )
        mark_validation_interrupted(store.db_path.parent, job)
    except Exception as exc:
        owner._log(f"could not persist owner failure ({code}): {exc}")


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
