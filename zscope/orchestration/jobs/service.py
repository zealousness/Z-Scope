"""ScanJobService: persistent job control plane matching the 2026-10-14 API contract.

Each method returns a :class:`ServiceResponse` whose ``payload`` is exactly the
contract envelope (``zscope.scan-jobs.v1``) and whose ``status_code`` the HTTP
layer forwards unchanged.  The service never executes the scan itself: it
spawns a detached owner process (``python -m zscope.orchestration.jobs``) and
reconciles the store against real process identity on every read.
"""

from __future__ import annotations

import functools
import hashlib
import json
import logging
import os
import secrets
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple, cast

from ...reporting.indexed_report import SnapshotMismatch, SnapshotReader, VerifiedReport
from ..execution_profile import (
    PersistedStopWindow,
    closed_persisted_window_message,
    persisted_window_closed,
    resolve_saved_config_stop_window,
)
from ..validation_store import (
    UNIT as VALIDATION_PROGRESS_UNIT,
    ValidationProjectionCache,
    mark_validation_interrupted,
    read_validation_snapshot,
)
from .fingerprint import compute_input_fingerprint, diff_components
from .identity import probe_process, read_process_start_ticks, system_boot_id
from .models import (
    ACTIVE_STATUSES,
    EVENT_PAGE_SIZE,
    RESUMABLE_STATUSES,
    SCHEMA_VERSION,
    TERMINAL_STATUSES,
    JobError,
    build_error_field,
    deduce_owner_state,
    error_envelope,
    job_capabilities,
    null_coverage,
    null_progress,
    resolve_stop_time,
    utc_now_iso,
    validate_after_seq,
    validate_base_revision,
    validate_request_id,
    validate_scan_depth,
)
from .runner import ScanCommandBuilder, build_cli_command, scanner_group_present, write_launch_file
from .store import JobStore

logger = logging.getLogger(__name__)

STORE_DIR_NAME = ".zscope/jobs"
STORE_DB_NAME = "jobs.db"
_REPORT_CANDIDATE_NAMES = ("zscope_batch_report.json", "report.json")


@dataclass
class ServiceResponse:
    """HTTP-ready response: forward ``status_code`` and serialize ``payload``."""

    status_code: int
    payload: Dict[str, Any]
    verified_report: VerifiedReport | None = field(default=None, repr=False, compare=False)


def _envelope_errors(func: Any) -> Any:
    """Map JobError onto its contract envelope; unexpected errors stay generic."""

    @functools.wraps(func)
    def wrapper(*args: Any, **kwargs: Any) -> ServiceResponse:
        try:
            return cast(ServiceResponse, func(*args, **kwargs))
        except JobError as exc:
            return ServiceResponse(exc.status_code, error_envelope(exc))
        except Exception as exc:  # pragma: no cover - defensive
            logger.exception("scan job service failure in %s", func.__name__)
            return ServiceResponse(
                500,
                {
                    "error": f"internal job service error ({type(exc).__name__})",
                    "code": "internal_error",
                },
            )

    return wrapper


class ScanJobService:
    """Control plane for persistent scan jobs of one saved config."""

    def require_semantics(self) -> None:
        from ...config.config import ConfigLoader
        from ...config.semantics_workflow import (
            ProjectActivityBusy,
            project_activity,
            require_workflow,
        )

        try:
            with project_activity(self.config_path.parent, wait_seconds=0.5):
                require_workflow(ConfigLoader.load(str(self.config_path), read_only=True))
        except ProjectActivityBusy as exc:
            # Preserve the public gate error while distinguishing retryable lock contention.
            raise JobError(
                "project_semantics_not_ready",
                str(exc),
                status_code=409,
                details={"reason": "project_activity_busy"},
            ) from exc
        except (ValueError, OSError) as exc:
            raise JobError("project_semantics_not_ready", str(exc), status_code=409) from exc

    def __init__(
        self,
        config_path: str | Path,
        *,
        python_executable: Optional[str] = None,
        scan_command_builder: Optional[ScanCommandBuilder] = None,
        static_only: bool = False,
        store_root: Optional[str | Path] = None,
        terminate_grace: float = 10.0,
        spawn_owner: bool = True,
    ) -> None:
        self.config_path = Path(config_path)
        self.python_executable = python_executable or sys.executable
        self.static_only = static_only
        self.scan_command_builder = scan_command_builder or build_cli_command
        self.store_root_override = Path(store_root) if store_root is not None else None
        self.terminate_grace = max(0.5, float(terminate_grace))
        self.spawn_owner = spawn_owner
        self._locate_cache: Optional[Dict[str, Any]] = None
        self._locate_cache_key: Optional[Tuple[int, int]] = None
        self.snapshot_reader = SnapshotReader()
        self._validation_cache = ValidationProjectionCache()

    def release_report_caches(self) -> None:
        """Retire read caches only. In-flight readers keep their own references."""
        if self.snapshot_reader.progress.current is None:
            self.snapshot_reader = SnapshotReader()
        self._validation_cache = ValidationProjectionCache()

    # ------------------------------------------------------------------ config

    def _config_signature(self) -> Tuple[int, int]:
        try:
            stat = self.config_path.stat()
        except OSError as exc:
            raise JobError(
                "config_unavailable",
                f"saved config does not exist: {self.config_path}",
                status_code=503,
            ) from exc
        return (stat.st_mtime_ns, stat.st_size)

    def _fingerprint(self, *, scan_depth: Optional[str]) -> Dict[str, Any]:
        """Fresh input-binding fingerprint; never served from any cache.

        Every start/resume must re-verify the real source, header, build and
        tool inputs of this moment.  Only locating the project's store may use
        a cache keyed on the config file stat (see :meth:`_locate_fingerprint`);
        a config-stat hit never authorizes binding a new attempt to stale
        inputs.
        """

        return compute_input_fingerprint(self.config_path, scan_depth=scan_depth)

    def _locate_fingerprint(self) -> Dict[str, Any]:
        """Cacheable fingerprint used only to locate the project's store.

        The project root cannot move while the config bytes are unchanged, so
        the store location is safe to cache; the returned fingerprint must
        never be used as an attempt's input binding.
        """

        key = self._config_signature()
        if self._locate_cache is not None and key == self._locate_cache_key:
            return self._locate_cache
        fingerprint = compute_input_fingerprint(self.config_path, scan_depth=None)
        self._locate_cache = fingerprint
        self._locate_cache_key = self._config_signature()
        return fingerprint

    def _resolve_store_dir(self, project_root: Path) -> Path:
        if self.store_root_override is not None:
            return self.store_root_override
        new_dir = project_root / STORE_DIR_NAME
        legacy_dir = project_root / ".zscope_jobs"
        if not (new_dir / STORE_DB_NAME).is_file() and (legacy_dir / STORE_DB_NAME).is_file():
            return legacy_dir
        return new_dir

    def _store(self, fingerprint: Optional[Dict[str, Any]] = None) -> JobStore:
        if self.store_root_override is not None:
            root = self.store_root_override
        else:
            fp = fingerprint or self._locate_fingerprint()
            root = self._resolve_store_dir(Path(fp["project_root"]))
        return JobStore(root / STORE_DB_NAME)

    def _store_and_fingerprint(
        self, *, scan_depth: Optional[str] = None
    ) -> Tuple[JobStore, Dict[str, Any]]:
        fingerprint = self._fingerprint(scan_depth=scan_depth)
        return self._store(fingerprint), fingerprint

    def _config_stop_window(self) -> Optional[PersistedStopWindow]:
        """Resolve the saved config's stop window once for this start.

        The fingerprint above already loaded the saved config; this single
        additional read resolves the boundary whose instant this start
        persists (v3 documents with ``execution.stop_at`` only — v2 and
        window-less documents return ``None`` and keep the current
        behaviour).  The window is resolved once per job creation; the owner
        and request replays only ever read the persisted row.

        A boundary whose instant already passed is refused here: the job
        would be accepted (202) and then stop before any work, which is the
        same silent, useless run the CLI refuses for the same config.  An
        explicit request window is untouched — it is the caller's own
        statement, not the saved config's default.
        """

        try:
            window = resolve_saved_config_stop_window(self.config_path)
        except ValueError as exc:
            raise JobError(
                "stop_window_unresolvable",
                "the saved config's execution.stop_at boundary cannot be "
                f"resolved for this start: {exc}",
                status_code=400,
            ) from exc
        if window is not None and persisted_window_closed(window):
            raise JobError(
                "stop_window_closed",
                closed_persisted_window_message(window),
                status_code=400,
                details={
                    "requested_stop_at": window.requested_stop_at,
                    "resolved_stop_time_local": window.resolved_local,
                    "stop_at_epoch": window.stop_at_epoch,
                },
            )
        return window

    def _locate_store(self) -> JobStore:
        """Read/cancel scope stays the YAML directory, even during invalid edits.

        Public roots are fixed to this directory. Parsing changed configuration
        must not prevent cancelling an already-owned paid scanner. Starts and
        resumes still recompute and validate the full input fingerprint.
        """
        root = self._resolve_store_dir(self.config_path.resolve().parent)
        return JobStore(root / STORE_DB_NAME)

    def validation_snapshot(
        self,
        job: Dict[str, Any],
        *,
        include_issues: bool = False,
        project_issue: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
        cache_key: tuple[str, ...] = (),
        detail_keys: frozenset[str] | None = None,
    ) -> tuple[Dict[str, Any] | None, list[tuple[str, Dict[str, Any]]]]:
        return read_validation_snapshot(
            self._locate_store().db_path.parent,
            job,
            include_issues=include_issues,
            project_issue=project_issue,
            cache=self._validation_cache,
            cache_key=cache_key,
            detail_keys=detail_keys,
        )

    # ------------------------------------------------------------------ serialize

    @staticmethod
    def _owner_state(job: Dict[str, Any]) -> Dict[str, Any]:
        pid = job.get("owner_pid")
        probe = probe_process(
            int(pid) if isinstance(pid, int) else None,
            expected_start_ticks=job.get("owner_start_ticks"),
        )
        state = deduce_owner_state(probe_result=probe, job_status=str(job.get("status") or ""))
        return {"state": state, "process_id": pid if isinstance(pid, int) else None}

    @staticmethod
    def _job_summary(job: Dict[str, Any]) -> Dict[str, Any]:
        """Fields available from the job row alone, without per-run I/O."""
        options = job.get("scan_options_json") or {}
        report = dict(job.get("report_json") or {})
        return {
            "job_id": job["job_id"],
            "run_id": job["run_id"],
            "revision": int(job["revision"]),
            "scan_mode": (
                "diff"
                if options.get("diff_base")
                else "maintain" if options.get("maintain") else "full"
            ),
            **options,
            "input_revision": job.get("input_revision"),
            "status": job["status"],
            "phase": job.get("phase"),
            "created_at": job.get("created_at"),
            "started_at": job.get("started_at"),
            "updated_at": job.get("updated_at"),
            "resolved_stop_time": job.get("resolved_stop_time"),
            "report": {
                "available": bool(report.get("available")),
                "report_id": report.get("report_id"),
                "path": report.get("path"),
            },
            "error": build_error_field(job.get("error_code"), job.get("error_message")),
        }

    def _serialize_job(self, job: Dict[str, Any]) -> Dict[str, Any]:
        artifacts: List[Dict[str, Any]] = []
        for artifact in job.get("artifacts_json") or []:
            if not isinstance(artifact, dict):
                continue
            path = artifact.get("path")
            status = artifact.get("status")
            if isinstance(path, str) and path:
                status = "available" if Path(path).is_file() else "missing"
            artifacts.append(
                {
                    "kind": artifact.get("kind"),
                    "path": path,
                    "status": status or "missing",
                }
            )
        progress = dict(null_progress())
        stored_progress = job.get("progress_json") or {}
        for key in progress:
            if key in stored_progress:
                progress[key] = stored_progress[key]
        validation_progress, _ = self.validation_snapshot(job)
        if validation_progress is not None:
            progress.update(validation_progress, unit=VALIDATION_PROGRESS_UNIT)
        coverage = dict(null_coverage())
        stored_coverage = job.get("coverage_json") or {}
        for key in coverage:
            if key in stored_coverage and stored_coverage[key] is not None:
                coverage[key] = stored_coverage[key]
        return {
            **self._job_summary(job),
            "owner": self._owner_state(job),
            "progress": progress,
            "validation_progress": validation_progress,
            "coverage": coverage,
            "pending_count": job.get("pending_count"),
            "questions": list(job.get("questions_json") or []),
            "artifacts": artifacts,
            "capabilities": job_capabilities(str(job["status"])),
        }

    # ------------------------------------------------------------------ reconcile

    def _reconcile(self, store: JobStore, job: Dict[str, Any]) -> Dict[str, Any]:
        """Mark owners that verifiably died mid-flight as lost; reap orphans."""

        # A previous owner may have committed failure without stopping its
        # scanner. Preserve the verdict, but still reconcile the old child.
        if job["status"] not in ACTIVE_STATUSES and job["status"] != "failed":
            return job
        pid = job.get("owner_pid")
        probe = probe_process(
            int(pid) if isinstance(pid, int) else None,
            expected_start_ticks=job.get("owner_start_ticks"),
        )
        if probe is not False:
            return job
        if job["status"] == "failed":
            self._reap_orphan_scanner(job)
            return job
        # The owner is verifiably gone (dead or PID recycled) while the job is
        # active: it can never legitimately complete from here.
        scanner_state = self._reap_orphan_scanner(job)
        try:
            updated = store.update_job(
                job["job_id"],
                expected_revision=int(job["revision"]),
                updates={
                    "status": "lost",
                    "phase": None,
                    "error_code": "owner_lost",
                    "error_message": (
                        "owner process is gone without a terminal record; "
                        f"orphan scanner: {scanner_state}"
                    ),
                },
                attempt_fields={
                    "status": "lost",
                    "input_revision": job.get("input_revision"),
                    "started_at": job.get("started_at"),
                    "ended_at": utc_now_iso(),
                    "error_code": "owner_lost",
                    "error_message": "owner process is gone without a terminal record",
                },
            )
        except JobError as exc:
            if exc.code == "revision_conflict":
                refreshed = store.get_job(job["job_id"])
                return refreshed if refreshed is not None else job
            raise
        mark_validation_interrupted(store.db_path.parent, updated)
        store.append_event(
            job["job_id"],
            run_id=job["run_id"],
            kind="owner_lost",
            message="owner process vanished; job marked lost (never completed)",
            data={"owner_pid": job.get("owner_pid"), "scanner": scanner_state},
        )
        return updated

    def _reap_orphan_scanner(self, job: Dict[str, Any]) -> str:
        """Bounded-kill an orphaned scanner group, only with verified identity."""

        pid = job.get("scanner_pid")
        if not isinstance(pid, int) or pid <= 1:
            return "none_recorded"
        if job.get("owner_boot_id") and job["owner_boot_id"] != system_boot_id():
            return "unverifiable"
        probe = probe_process(pid, expected_start_ticks=job.get("scanner_start_ticks"))
        if probe is not True:
            return "not_running" if probe is False else "unverifiable"
        if os.name != "posix":
            return "unverifiable"
        import signal
        import time

        try:
            os.killpg(pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError, OSError):
            return "not_running"
        deadline = time.monotonic() + self.terminate_grace
        while time.monotonic() < deadline:
            if not scanner_group_present(pid, job.get("scanner_start_ticks")):
                return "reaped"
            time.sleep(0.1)
        if not scanner_group_present(pid, job.get("scanner_start_ticks")):
            return "reaped"
        try:
            os.killpg(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass
        time.sleep(0.2)
        if probe_process(pid, expected_start_ticks=job.get("scanner_start_ticks")) is not True:
            return "reaped"
        return "kill_failed"

    def _load_job_or_404(self, store: JobStore, job_id: str) -> Dict[str, Any]:
        if not isinstance(job_id, str) or not job_id.strip():
            raise JobError("invalid_request", "job_id is required", status_code=400)
        job = store.get_job(job_id.strip())
        if job is None:
            raise JobError(
                "job_not_found",
                f"unknown job_id {job_id!r}",
                status_code=404,
                details={"job_id": job_id},
            )
        return job

    # ------------------------------------------------------------------ idempotency

    @staticmethod
    def _payload_hash(endpoint: str, payload: Dict[str, Any]) -> str:
        canonical = json.dumps(
            {"endpoint": endpoint, "payload": payload}, sort_keys=True, default=str
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def _registered_replay(
        self,
        store: JobStore,
        job_id: str,
        *,
        request_id: str,
        endpoint: str,
    ) -> Dict[str, Any]:
        """Serve an already-registered marker: the same job, no new attempt.

        A replay never re-authorizes inputs and never starts work; it
        re-reads the bound job's current state and records the replay in the
        event log so replays stay distinguishable from new attempts.
        """

        job = store.get_job(job_id)
        if job is None:
            raise JobError(
                "job_not_found",
                f"request {request_id!r} is bound to unknown job {job_id!r}",
                status_code=404,
                details={"job_id": job_id},
            )
        store.append_event(
            job_id,
            run_id=str(job["run_id"]),
            kind="request_replayed",
            message=f"duplicate {endpoint} request replayed its registered job",
            data={"request_id": request_id, "endpoint": endpoint},
        )
        return job

    def _fast_replay_or_none(
        self,
        store: JobStore,
        *,
        request_id: str,
        endpoint: str,
        payload_hash: str,
    ) -> Optional[Dict[str, Any]]:
        """Serve a registered marker before any action-side effect.

        This is a plain-read fast path for the common replay/conflict case;
        the transactional reservation methods remain the authority when a
        marker appears concurrently.
        """

        existing = store.get_request(request_id)
        if existing is None:
            return None
        if existing["endpoint"] != endpoint or existing["payload_hash"] != payload_hash:
            raise JobError(
                "request_id_conflict",
                "request_id was already used with a different request",
                status_code=409,
                details={"request_id": request_id},
            )
        return self._registered_replay(
            store, str(existing["job_id"]), request_id=request_id, endpoint=endpoint
        )

    # ------------------------------------------------------------------ spawning

    def _spawn_owner(
        self,
        *,
        store: JobStore,
        job: Dict[str, Any],
        run_dir: Path,
        launch_path: Path,
    ) -> None:
        owner_log = run_dir / "owner.log"
        argv = [
            self.python_executable,
            "-m",
            "zscope.orchestration.jobs",
            "--job-id",
            job["job_id"],
            "--run-id",
            job["run_id"],
            "--store",
            str(store.db_path),
            "--run-dir",
            str(run_dir),
            "--launch",
            str(launch_path),
            "--terminate-grace",
            str(self.terminate_grace),
        ]
        env = dict(os.environ)
        env["ZSCOPE_JOB_OWNER_TOKEN"] = str(job["owner_token"])
        try:
            log_handle = open(owner_log, "ab", buffering=0)
        except OSError as exc:
            raise JobError(
                "owner_spawn_failed",
                f"cannot open owner log {owner_log}: {exc}",
                status_code=503,
            ) from exc
        try:
            popen_kwargs: Dict[str, Any] = {
                "stdin": subprocess.DEVNULL,
                "stdout": log_handle,
                "stderr": subprocess.STDOUT,
            }
            if os.name == "posix":
                popen_kwargs["start_new_session"] = True
            else:  # pragma: no cover - windows fallback
                popen_kwargs["creationflags"] = getattr(
                    subprocess, "CREATE_NO_WINDOW", 0
                ) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            process = subprocess.Popen(argv, env=env, **popen_kwargs)
        except OSError as exc:
            raise JobError(
                "owner_spawn_failed",
                f"cannot start the detached owner process: {exc}",
                status_code=503,
            ) from exc
        finally:
            try:
                log_handle.close()
            except Exception:
                pass
        # Record the precise startup identity at spawn time.  An owner that
        # dies — or whose PID gets recycled — before publishing its own
        # identity stays verifiable by reconcile; a bare PID never is.  A
        # concurrent terminal transition (e.g. cancel of a never-launched
        # queued job) skips the recording: the owner itself stands down at
        # row verification.
        for _ in range(5):
            try:
                store.update_job(
                    job["job_id"],
                    expected_revision=int(job["revision"]),
                    updates={
                        "owner_pid": process.pid,
                        "owner_start_ticks": read_process_start_ticks(process.pid),
                        "owner_boot_id": system_boot_id(),
                    },
                )
                break
            except JobError as exc:
                if exc.code != "revision_conflict":
                    raise
                current = store.get_job(str(job["job_id"]))
                if current is None:
                    break
                if (
                    current.get("run_id") != job["run_id"]
                    or current.get("status") in TERMINAL_STATUSES
                ):
                    break
                job = current
        else:
            raise JobError(
                "store_conflict",
                "could not record the spawned owner identity after retries",
                status_code=503,
            )
        store.append_event(
            job["job_id"],
            run_id=job["run_id"],
            kind="owner_spawned",
            message=f"owner process spawned (pid={process.pid})",
            data={"pid": process.pid},
        )

    def _new_job_fields(
        self,
        fingerprint: Dict[str, Any],
        *,
        job_id: str,
        run_id: str,
        owner_token: str,
        scan_depth: Optional[str],
        stop_at_epoch: Optional[float],
        resolved_stop_time: Optional[str],
        requested_stop_at: Optional[str],
        run_dir: str,
    ) -> Dict[str, Any]:
        now = utc_now_iso()
        return {
            "job_id": job_id,
            "run_id": run_id,
            "revision": 1,
            "input_revision": fingerprint["sha256"],
            "status": "queued",
            "phase": "queued",
            "created_at": now,
            "updated_at": now,
            "requested_stop_at": requested_stop_at,
            "resolved_stop_time": resolved_stop_time,
            "stop_at_epoch": stop_at_epoch,
            "scan_depth": scan_depth,
            "config_path": str(self.config_path.resolve()),
            "config_sha256": fingerprint["config_sha256"],
            "project_root": fingerprint["project_root"],
            "project_id": fingerprint["project_id"],
            "working_directory": str(Path.cwd()),
            "run_dir": run_dir,
            "owner_token": owner_token,
            "input_components_json": fingerprint["components"],
            "progress_json": null_progress(),
            "coverage_json": null_coverage(),
            "report_json": {"available": False, "report_id": None, "path": None},
        }

    def _rearm_updates(
        self,
        fingerprint: Dict[str, Any],
        *,
        run_id: str,
        owner_token: str,
        scan_depth: Optional[str],
        run_dir: str,
    ) -> Dict[str, Any]:
        return {
            "run_id": run_id,
            "input_revision": fingerprint["sha256"],
            "input_components_json": fingerprint["components"],
            "status": "queued",
            "phase": "queued",
            "owner_token": owner_token,
            "owner_pid": None,
            "owner_start_ticks": None,
            "owner_boot_id": None,
            "owner_heartbeat_at": None,
            "scanner_pid": None,
            "scanner_start_ticks": None,
            "cancel_requested_at": None,
            "started_at": None,
            # Windows are per-attempt; the old window is not carried over.
            "requested_stop_at": None,
            "resolved_stop_time": None,
            "stop_at_epoch": None,
            "scan_depth": scan_depth,
            "config_path": str(self.config_path.resolve()),
            "config_sha256": fingerprint["config_sha256"],
            "project_root": fingerprint["project_root"],
            "working_directory": str(Path.cwd()),
            "run_dir": run_dir,
            "progress_json": null_progress(),
            "coverage_json": null_coverage(),
            "questions_json": [],
            "pending_count": None,
            "report_json": {"available": False, "report_id": None, "path": None},
            "artifacts_json": [],
            "error_code": None,
            "error_message": None,
        }

    def _launch_attempt(
        self,
        *,
        store: JobStore,
        job: Dict[str, Any],
        fingerprint: Dict[str, Any],
        expected_input_revision: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Launch-side effects for an already-reserved job row.

        The durable reservation (job row + request marker) committed before
        this runs, so a duplicate request can only replay — never
        double-launch.  A real spawn failure persists the honest failed
        terminal state and surfaces its 503.
        """

        run_dir = Path(job["run_dir"])
        run_dir.mkdir(parents=True, exist_ok=True)
        argv = self.scan_command_builder(
            self.config_path, job.get("scan_depth"), self.python_executable
        )
        from .runner import scan_argv

        options = job.get("scan_options_json") or {}
        argv = [*argv, *scan_argv(options)]
        report_candidates = [
            str(Path(fingerprint["project_root"]) / name) for name in _REPORT_CANDIDATE_NAMES
        ]
        launch_path = run_dir / "launch.json"
        write_launch_file(
            launch_path,
            job_id=str(job["job_id"]),
            run_id=str(job["run_id"]),
            owner_token=str(job["owner_token"]),
            argv=argv,
            static_only=bool(options.get("static_only") or self.static_only),
            cwd=str(Path.cwd()),
            report_candidates=report_candidates,
            stop_at_epoch=job.get("stop_at_epoch"),
            resolved_stop_time=job.get("resolved_stop_time"),
            expected_input_revision=expected_input_revision,
        )
        if not self.spawn_owner:
            return job
        try:
            self._spawn_owner(store=store, job=job, run_dir=run_dir, launch_path=launch_path)
        except JobError as exc:
            self._mark_spawn_failure(store, job, exc)
            raise JobError(exc.code, exc.message, status_code=exc.status_code) from exc
        return store.get_job(str(job["job_id"])) or job

    def _mark_spawn_failure(self, store: JobStore, job: Dict[str, Any], exc: JobError) -> None:
        """Persist the honest failed terminal state when the owner cannot spawn."""

        last_conflict: Optional[JobError] = None
        for _ in range(5):
            current = store.get_job(str(job["job_id"]))
            if current is None or current.get("run_id") != job["run_id"]:
                return
            if current.get("status") in TERMINAL_STATUSES:
                # Someone else already resolved this job (e.g. cancel of the
                # never-launched attempt); their outcome stands.
                return
            try:
                store.update_job(
                    str(job["job_id"]),
                    expected_revision=int(current["revision"]),
                    updates={
                        "status": "failed",
                        "phase": None,
                        "error_code": exc.code,
                        "error_message": exc.message,
                    },
                )
            except JobError as conflict:
                if conflict.code != "revision_conflict":
                    raise
                last_conflict = conflict
                time.sleep(0.1)
                continue
            store.finish_attempt(
                str(job["job_id"]),
                str(job["run_id"]),
                {
                    "status": "failed",
                    "ended_at": utc_now_iso(),
                    "error_code": exc.code,
                    "error_message": exc.message,
                },
            )
            store.append_event(
                str(job["job_id"]),
                run_id=str(job["run_id"]),
                kind="job_terminal",
                message=f"job failed: {exc.code}",
                data={"status": "failed", "error_code": exc.code},
            )
            return
        if last_conflict is not None:
            raise last_conflict

    # ------------------------------------------------------------------ API: start

    @_envelope_errors
    def start(
        self,
        *,
        scan_depth: Optional[str] = None,
        stop_at: Optional[str] = None,
        request_id: str,
        ignore_config_window: bool = False,
        diff_base: str | None = None,
        diff_head: str | None = None,
        diff_paths: list[str] | None = None,
        maintain: bool = False,
        static_only: bool = False,
        expected_input_revision: Optional[str] = None,
    ) -> ServiceResponse:
        """POST /api/jobs — create a job and spawn its detached owner.

        The request marker and the job row commit atomically *before* any
        launch side effect, so a duplicate request (same endpoint and
        payload) replays the same job across service instances, processes
        and restarts instead of starting a second owner — even after the
        first job reached a terminal state.

        When the request carries no explicit ``stop_at`` and the saved
        config is a v3 document with ``execution.stop_at``, that boundary is
        resolved once and persisted as this job's stop window (the existing
        owner/scheduler chain enforces it); an explicit, non-empty request
        ``stop_at`` wins.  v2 and window-less documents keep the current
        window-less behaviour.
        """

        from .runner import scan_options

        options = scan_options(
            self.config_path.parent,
            diff_base=diff_base,
            diff_head=diff_head,
            diff_paths=diff_paths,
            maintain=maintain,
        )
        if self.static_only or static_only:
            options["static_only"] = True
        depth = validate_scan_depth(scan_depth)
        request_id = validate_request_id(request_id)
        resolved_stop_time, stop_at_epoch = resolve_stop_time(stop_at)
        store, fingerprint = self._store_and_fingerprint(scan_depth=depth)
        if expected_input_revision is not None and fingerprint["sha256"] != expected_input_revision:
            raise JobError(
                "schedule_input_changed",
                "Scheduled inputs changed; review and create a new schedule.",
                status_code=409,
            )
        store.initialize()
        start_payload: Dict[str, Any] = {"scan_depth": depth, "stop_at": stop_at}
        # The request ledger tracks caller inputs, including across upgrades of the owner policy.
        start_payload.update({k: v for k, v in options.items() if k != "static_only"})
        if ignore_config_window or expected_input_revision is not None:
            start_payload.update(
                ignore_config_window=ignore_config_window,
                expected_input_revision=expected_input_revision,
            )
        payload_hash = self._payload_hash("start", start_payload)
        # Serve a registered marker before resolving any config stop window:
        # a retry of an accepted request replays the original job with its
        # original window even when the saved config boundary would now
        # resolve to a different day (or fail to resolve at all).
        fast = self._fast_replay_or_none(
            store, request_id=request_id, endpoint="start", payload_hash=payload_hash
        )
        if fast is not None:
            return ServiceResponse(
                202, {"schema": SCHEMA_VERSION, "job": self._serialize_job(fast)}
            )
        if (
            expected_input_revision is not None
            and stop_at_epoch is not None
            and stop_at_epoch <= time.time()
        ):
            raise JobError(
                "stop_window_closed", "The scheduled window has already closed.", status_code=409
            )
        stop_at_source = "request"
        self.require_semantics()
        config_window = (
            self._config_stop_window() if stop_at is None and not ignore_config_window else None
        )
        if config_window is not None:
            resolved_stop_time = config_window.resolved_stop_time
            stop_at_epoch = config_window.stop_at_epoch
            stop_at = config_window.requested_stop_at
            stop_at_source = config_window.source
        for existing in store.list_jobs(active_only=True):
            self._reconcile(store, existing)
        job_id = f"job_{uuid.uuid4().hex}"
        run_id = f"run_{uuid.uuid4().hex}"
        owner_token = secrets.token_hex(16)
        reservation = store.create_job_with_request(
            fields={
                **self._new_job_fields(
                    fingerprint,
                    job_id=job_id,
                    run_id=run_id,
                    owner_token=owner_token,
                    scan_depth=depth,
                    stop_at_epoch=stop_at_epoch,
                    resolved_stop_time=resolved_stop_time,
                    requested_stop_at=stop_at,
                    run_dir=str(store.db_path.parent / job_id / run_id),
                ),
                "scan_options_json": options,
            },
            request_id=request_id,
            endpoint="start",
            payload_hash=payload_hash,
        )
        if not reservation.created:
            replayed = self._registered_replay(
                store, reservation.job_id, request_id=request_id, endpoint="start"
            )
            return ServiceResponse(
                202, {"schema": SCHEMA_VERSION, "job": self._serialize_job(replayed)}
            )
        job = reservation.job
        assert job is not None
        store.append_event(
            job_id,
            run_id=run_id,
            kind="job_created",
            message="job created from the saved config",
            data={
                "job_id": job_id,
                "scan_depth": depth,
                "resolved_stop_time": resolved_stop_time,
                "input_revision": fingerprint["sha256"],
                "request_id": request_id,
                "stop_at_source": stop_at_source,
                **(
                    {
                        "stop_at_local": config_window.stop_at,
                        "stop_at_timezone": config_window.timezone,
                        "resolved_stop_time_local": config_window.resolved_local,
                    }
                    if config_window is not None
                    else {}
                ),
            },
        )
        job = self._launch_attempt(
            store=store,
            job=job,
            fingerprint=fingerprint,
            expected_input_revision=expected_input_revision,
        )
        return ServiceResponse(202, {"schema": SCHEMA_VERSION, "job": self._serialize_job(job)})

    # ------------------------------------------------------------------ API: list

    def registered_job(self, request_id: str) -> Optional[Dict[str, Any]]:
        """Read a previously reserved schedule action without launching anything."""
        store = self._locate_store()
        store.initialize()
        marker = store.get_request(validate_request_id(request_id))
        if marker is None:
            return None
        job = self._load_job_or_404(store, marker["job_id"])
        return self._serialize_job(self._reconcile(store, job))

    @_envelope_errors
    def list(self, *, compact: bool = False, dashboard: bool = False) -> ServiceResponse:
        """Keep the dashboard's live progress without opening every past run."""

        store = self._locate_store()
        store.initialize()
        jobs: List[Dict[str, Any]] = []
        latest_job_id: Optional[str] = None
        create_blocked: Optional[Dict[str, Any]] = None
        for job in store.list_jobs(summarize_history=dashboard or compact):
            if job["status"] in ACTIVE_STATUSES:
                job = self._reconcile(store, job)
            if job["status"] in ACTIVE_STATUSES and create_blocked is None:
                create_blocked = {"job_id": job["job_id"], "status": job["status"]}
            latest_job_id = job["job_id"]
            if compact or (dashboard and job["status"] not in ACTIVE_STATUSES):
                jobs.append(self._job_summary(job))
            else:
                jobs.append(self._serialize_job(job))
        reasons: List[Dict[str, str]] = []
        if create_blocked is not None:
            reasons.append(
                {
                    "code": "project_scan_active",
                    "message": "another scan job is already active for this project",
                }
            )
        return ServiceResponse(
            200,
            {
                "schema": SCHEMA_VERSION,
                "jobs": jobs,
                "latest_job_id": latest_job_id,
                "capabilities": {"create": create_blocked is None, "reasons": reasons},
            },
        )

    @_envelope_errors
    def list_page(
        self,
        *,
        status: Optional[str] = None,
        limit: int = 20,
        offset: int = 0,
    ) -> ServiceResponse:
        """Return one descending page of compact job summaries using SQLite indexes."""

        store = self._locate_store()
        store.initialize()
        create_blocked: Optional[Dict[str, Any]] = None
        for active_job in store.list_jobs(active_only=True):
            reconciled = self._reconcile(store, active_job)
            if reconciled["status"] in ACTIVE_STATUSES and create_blocked is None:
                create_blocked = {"job_id": reconciled["job_id"], "status": reconciled["status"]}
        total, filtered_total, latest_job_id = store.job_list_meta(status=status)
        page_rows = store.list_jobs(
            summarize_history=True,
            status=status,
            limit=limit,
            offset=offset,
            descending=True,
        )
        jobs = [self._job_summary(job) for job in page_rows]
        reasons: List[Dict[str, str]] = []
        if create_blocked is not None:
            reasons.append(
                {
                    "code": "project_scan_active",
                    "message": "another scan job is already active for this project",
                }
            )
        return ServiceResponse(
            200,
            {
                "schema": SCHEMA_VERSION,
                "jobs": jobs,
                "latest_job_id": latest_job_id,
                "total": total,
                "filtered_total": filtered_total,
                "capabilities": {"create": create_blocked is None, "reasons": reasons},
            },
        )

    # ------------------------------------------------------------------ API: detail

    @_envelope_errors
    def detail(self, job_id: str) -> ServiceResponse:
        """GET /api/jobs/detail."""

        from .prevalidation_plan import PREVALIDATION_SKIPPED_EVENT_KIND

        store = self._locate_store()
        store.initialize()
        job = self._load_job_or_404(store, job_id)
        job = self._reconcile(store, job)
        serialized = self._serialize_job(job)
        skipped = store.latest_event(
            job_id, run_id=job["run_id"], kind=PREVALIDATION_SKIPPED_EVENT_KIND
        )
        if skipped is not None:
            serialized["prevalidation_plan"] = {**skipped["data"], "message": skipped["message"]}
        return ServiceResponse(200, {
            "schema": SCHEMA_VERSION, "job": serialized,
            "validation_progress": serialized["validation_progress"],
        })

    # ------------------------------------------------------------------ API: events

    @_envelope_errors
    def events(self, job_id: str, after_seq: int) -> ServiceResponse:
        """GET /api/jobs/events?job_id&after_seq."""

        after_seq = validate_after_seq(after_seq)
        store = self._locate_store()
        store.initialize()
        job = self._load_job_or_404(store, job_id)
        job = self._reconcile(store, job)
        items, has_more = store.list_events(
            job["job_id"], after_seq=after_seq, limit=EVENT_PAGE_SIZE
        )
        next_seq = items[-1]["seq"] if items else after_seq
        return ServiceResponse(
            200,
            {
                "schema": SCHEMA_VERSION,
                "job_id": job["job_id"],
                "events": items,
                "next_seq": next_seq,
                "has_more": has_more,
            },
        )

    # ------------------------------------------------------------------ API: cancel

    @_envelope_errors
    def cancel(self, job_id: str, *, base_revision: int, request_id: str) -> ServiceResponse:
        """POST /api/jobs/cancel — flag the job; the owner stops its own group.

        The marker and the cancel action commit in one transaction: a
        duplicate cancels nothing (it replays the recorded outcome), and a
        conflicting key cancels nothing at all.  A queued job whose owner was
        never spawned is finalized to ``cancelled`` — nothing else would
        ever observe the flag.
        """

        request_id = validate_request_id(request_id)
        base_revision = validate_base_revision(base_revision)
        store = self._locate_store()
        store.initialize()
        payload_hash = self._payload_hash(
            "cancel", {"job_id": job_id, "base_revision": base_revision}
        )
        fast = self._fast_replay_or_none(
            store, request_id=request_id, endpoint="cancel", payload_hash=payload_hash
        )
        if fast is not None:
            return ServiceResponse(
                200, {"schema": SCHEMA_VERSION, "job": self._serialize_job(fast)}
            )
        reservation = store.cancel_with_request(
            job_id=job_id,
            expected_revision=base_revision,
            request_id=request_id,
            endpoint="cancel",
            payload_hash=payload_hash,
        )
        job = reservation.job
        assert job is not None
        return ServiceResponse(200, {"schema": SCHEMA_VERSION, "job": self._serialize_job(job)})

    # ------------------------------------------------------------------ API: resume

    def _cleanup_previous_attempt(self, job: Dict[str, Any]) -> None:
        if self._reap_orphan_scanner(job) == "kill_failed":
            raise JobError(
                "scanner_still_running",
                "a previous scanner process is still alive and could not be "
                "stopped; refusing to start a duplicate attempt",
                status_code=409,
                details={"scanner_pid": job.get("scanner_pid")},
            )

    def _check_resume_batch_indexer(self, *, scan_depth: Optional[str]) -> None:
        """Reject resume before re-arming when a batch-indexed DB cannot probe its indexer."""
        import sqlite3
        from contextlib import closing
        from ...config.config import ConfigLoader
        from ...retrieval.clang_batch import probe_indexer

        config = ConfigLoader.load(str(self.config_path), scan_depth=scan_depth, read_only=True)
        if config.project.language == "java":
            return
        indexing = config.indexing
        if indexing.backend not in {"clang", "unified"} or indexing.clang_frontend == "lsp":
            return
        db_frontend = ""
        db_path = Path(config.project.project_root) / indexing.knowledge_db_path
        if db_path.is_file():
            try:
                uri = db_path.absolute().as_uri() + "?mode=ro"
                with closing(sqlite3.connect(uri, uri=True, timeout=2)) as connection:
                    row = connection.execute(
                        "SELECT value FROM metadata WHERE key = 'clang_fact_frontend'"
                    ).fetchone()
                    if row and row[0]:
                        db_frontend = str(row[0])
            except (sqlite3.Error, OSError, ValueError):
                db_frontend = ""
        if db_frontend != "batch" and indexing.clang_frontend != "batch":
            return
        indexer_path = str(getattr(indexing, "clang_indexer_path", "zscope-clang-indexer"))
        native, reason = probe_indexer(indexer_path)
        if native is not None:
            return
        bundle_root_set = bool(os.environ.get("Z_SCOPE_BUNDLE_ROOT"))
        raise JobError(
            "batch_indexer_unavailable",
            "refusing to resume because a compatible batch indexer is unavailable "
            f"(indexer={indexer_path!r}, reason={reason}, db_frontend={db_frontend or 'none'}, "
            f"Z_SCOPE_BUNDLE_ROOT_set={bundle_root_set}); for portable releases run via "
            "<bundle>/bin/zscope or export both Z_SCOPE_BUNDLE_ROOT and PATH=<bundle>/bin:$PATH, "
            "or set indexing.clang.frontend: lsp explicitly",
            status_code=409,
            details={
                "indexer": indexer_path,
                "reason": reason,
                "db_frontend": db_frontend or None,
                "configured_frontend": indexing.clang_frontend,
                "bundle_root_set": bundle_root_set,
            },
        )

    @_envelope_errors
    def resume(
        self,
        job_id: str,
        *,
        base_revision: int,
        request_id: str,
        stop_at: Optional[str] = None,
        expected_input_revision: Optional[str] = None,
    ) -> ServiceResponse:
        """POST /api/jobs/resume — new run_id; old attempt results stay bound.

        The marker, the status/revision guard and the attempt re-arm commit
        in one transaction before any launch side effect: duplicates replay
        the armed attempt, conflicting keys start nothing, and a stale
        base_revision can never arm a second attempt. Ordinary resumes clear
        expired windows. The internal calendar scheduler may explicitly pass
        a fresh future ``stop_at`` bound to the same expected input revision.
        """

        request_id = validate_request_id(request_id)
        base_revision = validate_base_revision(base_revision)
        store = self._locate_store()
        store.initialize()
        resume_payload: Dict[str, Any] = {"job_id": job_id, "base_revision": base_revision}
        if stop_at is not None or expected_input_revision is not None:
            resume_payload.update(stop_at=stop_at, expected_input_revision=expected_input_revision)
        payload_hash = self._payload_hash("resume", resume_payload)
        fast = self._fast_replay_or_none(
            store, request_id=request_id, endpoint="resume", payload_hash=payload_hash
        )
        if fast is not None:
            return ServiceResponse(
                202, {"schema": SCHEMA_VERSION, "job": self._serialize_job(fast)}
            )
        job = self._load_job_or_404(store, job_id)
        # Reconciliation can reap a scanner. Only clean up the attempt accepted
        # by the transactional revision, status and project occupancy checks.
        depth = job.get("scan_depth") or None
        self.require_semantics()
        fingerprint = self._fingerprint(scan_depth=depth)
        self._check_resume_batch_indexer(scan_depth=depth)
        if expected_input_revision is not None and fingerprint["sha256"] != expected_input_revision:
            raise JobError(
                "schedule_input_changed",
                "Scheduled inputs changed; refusing cross-input continuation.",
                status_code=409,
            )
        resolved_stop_time, stop_at_epoch = resolve_stop_time(stop_at)
        if stop_at_epoch is not None and stop_at_epoch <= time.time():
            raise JobError(
                "stop_window_closed",
                "The new continuation window has already closed.",
                status_code=409,
            )
        previous_revision = str(job.get("input_revision") or "")
        changed: List[str] = []
        if previous_revision and previous_revision != fingerprint["sha256"]:
            old_components = job.get("input_components_json") or {}
            if not isinstance(old_components, dict):
                old_components = {}
            changed = diff_components(old_components, fingerprint["components"])
        run_id = f"run_{uuid.uuid4().hex}"
        owner_token = secrets.token_hex(16)
        updates = self._rearm_updates(
            fingerprint,
            run_id=run_id,
            owner_token=owner_token,
            scan_depth=depth,
            run_dir=str(store.db_path.parent / job["job_id"] / run_id),
        )
        if self.static_only:
            updates["scan_options_json"] = {
                **(job.get("scan_options_json") or {}),
                "static_only": True,
            }
        if stop_at is not None:
            updates.update(
                requested_stop_at=stop_at,
                resolved_stop_time=resolved_stop_time,
                stop_at_epoch=stop_at_epoch,
            )
        reservation = store.arm_attempt_with_request(
            job_id=str(job["job_id"]),
            expected_revision=base_revision,
            from_statuses=tuple(RESUMABLE_STATUSES),
            updates=updates,
            request_id=request_id,
            endpoint="resume",
            payload_hash=payload_hash,
            before_rearm=self._cleanup_previous_attempt,
        )
        if not reservation.created:
            replayed = self._registered_replay(
                store, reservation.job_id, request_id=request_id, endpoint="resume"
            )
            return ServiceResponse(
                202, {"schema": SCHEMA_VERSION, "job": self._serialize_job(replayed)}
            )
        armed = reservation.job
        assert armed is not None
        if changed:
            store.append_event(
                str(job["job_id"]),
                run_id=str(job["run_id"]),
                kind="input_revoked",
                message=(
                    "inputs changed since the previous attempt; its report and "
                    "confirmations stay revoked and the new attempt re-verifies"
                ),
                data={
                    "components": changed,
                    "previous": previous_revision,
                    "current": fingerprint["sha256"],
                },
            )
        store.append_event(
            str(job["job_id"]),
            run_id=run_id,
            kind="attempt_started",
            message=f"new attempt {run_id} started",
            data={"run_id": run_id, "input_revision": fingerprint["sha256"]},
        )
        updated = self._launch_attempt(
            store=store,
            job=armed,
            fingerprint=fingerprint,
            expected_input_revision=expected_input_revision,
        )
        return ServiceResponse(202, {"schema": SCHEMA_VERSION, "job": self._serialize_job(updated)})

    # ------------------------------------------------------------------ API: result

    @_envelope_errors
    def result(self, job_id: str) -> ServiceResponse:
        """GET /api/jobs/result — report binding of the *current* attempt."""

        store = self._locate_store()
        store.initialize()
        job = self._load_job_or_404(store, job_id)
        job = self._reconcile(store, job)
        serialized = self._serialize_job(job)
        report = serialized["report"]
        report_available = bool(report.get("available"))
        report_id = report.get("report_id")
        reason: Optional[str] = None
        verified = None
        if report_available:
            bound = self.load_bound_report(job_id)
            expected_target = self._resolve_bound_report_path(job, store=store)
            if (
                isinstance(bound, VerifiedReport)
                and (
                    str(bound[1]) == report.get("path")
                    or (expected_target is not None and bound[1] == expected_target)
                )
                and bound.digest == report_id
            ):
                verified = bound
            else:
                # Failure or an attempt change: diagnose against the original
                # binding, without attributing another attempt's file to it.
                verified, reason = self._read_bound_report(job, store=store)
            if reason is not None:
                report_available = False
                report_id = None
        else:
            stored_reason = (job.get("report_json") or {}).get("reason")
            if isinstance(stored_reason, str) and stored_reason:
                reason = stored_reason
            elif job["status"] in ACTIVE_STATUSES:
                reason = f"job_status:{job['status']}"
            else:
                reason = "report_not_produced"
        return ServiceResponse(
            200,
            {
                "schema": SCHEMA_VERSION,
                "job_id": job["job_id"],
                "report_id": report_id,
                "report_available": report_available,
                "reason": reason,
                # Only the coordinator projects findings. The loaded report
                # travels outside the serializable response.
                "findings": None,
                "coverage": serialized["coverage"],
                "questions": serialized["questions"],
                "artifacts": serialized["artifacts"],
            },
            verified_report=verified,
        )

    def _resolve_bound_report_path(
        self, job: Dict[str, Any], *, store: Optional[JobStore] = None
    ) -> Optional[Path]:
        report = job.get("report_json") or {}
        path = report.get("path")
        if not isinstance(path, str) or not path:
            return None
        target = Path(path)
        if target.is_file():
            return target
        # After legacy layout migration or project relocation, a historical job
        # row may still record the old absolute path under ``.zscope_jobs`` or
        # the previous project root. Fall back only to this exact job/run dir
        # inside the current store; digest verification still runs afterwards.
        job_id = str(job.get("job_id") or "")
        run_id = str(job.get("run_id") or "")
        if job_id and run_id:
            parts = target.parts
            if len(parts) >= 3 and parts[-3] == job_id and parts[-2] == run_id:
                active_store = store or self._locate_store()
                relocated = active_store.db_path.parent / job_id / run_id / parts[-1]
                if relocated.is_file():
                    return relocated
        return target

    def _read_bound_report(
        self, job: Dict[str, Any], *, store: Optional[JobStore] = None
    ) -> Tuple[Optional[VerifiedReport], Optional[str]]:
        """Re-verify and decode the bound snapshot.

        The decoded logical report, path and digest come from a single read.
        A failure carries the public availability reason instead.
        """

        report = job.get("report_json") or {}
        expected = report.get("report_id")
        target = self._resolve_bound_report_path(job, store=store)
        if target is None or not target.is_file():
            return None, "report_artifact_missing"
        try:
            parsed, digest = self.snapshot_reader.read_with_digest(target, expected)
        except OSError:
            return None, "report_artifact_missing"
        except SnapshotMismatch:
            return None, "report_artifact_mismatch"
        except (ValueError, RuntimeError):
            # A missing object reference, a wrong object digest or any other
            # undecodable graph is rejected, not served.
            return None, "report_artifact_corrupt"
        if not isinstance(parsed, dict):
            return None, "report_artifact_corrupt"
        return VerifiedReport(parsed, target, digest), None

    def load_bound_report(self, job_id: str) -> Optional[Tuple[Dict[str, Any], Path]]:
        """Return the parsed report bound to the current attempt, if intact.

        This is the coordinator's wiring point for the lightweight findings
        projection: it must read this per-attempt snapshot (decoded through
        the formal shared-JSON reader) and never the live ``report.json`` in
        the project root.
        """

        store = self._locate_store()
        store.initialize()
        job = self._load_job_or_404(store, job_id)
        verified, _ = self._read_bound_report(job, store=store)
        return verified
