"""Shared MCP and Web projection of bound reports and committed validation windows."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from ..orchestration.validation_store import LIVE_JOB_STATUSES

#: The report filename the product scanner writes into the project root.
CURRENT_REPORT_FILENAME = "zscope_batch_report.json"

#: How often the attempt binding may be re-read before an honest refusal.
_MAX_BINDING_ATTEMPTS = 3

_BINDING_FIELDS = ("job_id", "run_id", "report_id", "input_revision", "status", "report_available")


def _attempt_binding(service: Any, job_id: str) -> Optional[Dict[str, Any]]:
    """Read the current attempt's identity binding from the job row."""

    response = service.detail(job_id)
    if getattr(response, "status_code", 500) != 200:
        return None
    job = dict(getattr(response, "payload", {}) or {}).get("job") or {}
    report = job.get("report") or {}
    return {
        "job_id": job.get("job_id"),
        "run_id": job.get("run_id"),
        "revision": job.get("revision"),
        "input_revision": job.get("input_revision"),
        "status": job.get("status"),
        "report_id": report.get("report_id"),
        "report_path": report.get("path"),
        "report_available": bool(report.get("available")),
        "validation_progress": job.get("validation_progress"),
    }


def _binding_matches(left: Optional[Dict[str, Any]], right: Optional[Dict[str, Any]]) -> bool:
    if left is None or right is None:
        return False
    return all(left.get(field) == right.get(field) for field in _BINDING_FIELDS)


def _project_root_for(config_path: Optional[Path | str]) -> Optional[Path]:
    """Locate the saved YAML's directory; no Bridge cwd, no guesses."""

    if config_path is None:
        return None
    try:
        from ..config.config import ConfigLoader

        config = ConfigLoader.load(str(config_path), read_only=True)
        root = getattr(config.project, "project_root", None)
        return Path(root) if root else None
    except Exception:
        return None


def _review_scope(
    report: Dict[str, Any],
    snapshot: Path,
    project_root: Optional[Path],
    current_report_path: Optional[Path | str] = None,
) -> Tuple[str, bool]:
    """The review scope for this snapshot.

    The snapshot's own scope is the default; the current report's scope is
    shared only when the current report file exists and its decoded logical
    content is still fully equal to the bound snapshot.
    """

    scope_filename = str(snapshot)
    shared = False
    current_path = (
        Path(current_report_path)
        if current_report_path is not None
        else project_root / CURRENT_REPORT_FILENAME if project_root is not None else None
    )
    if current_path is not None:
        if current_path.is_file():
            from ..web.services import ReportFeedbackService

            feedback = ReportFeedbackService(report_filename=str(current_path))
            current = feedback.load_report()
            if isinstance(current, dict) and report == current:
                scope_filename = str(current_path)
                shared = True
    return scope_filename, shared


def project_live_validation_result(
    service: Any, binding: Dict[str, Any], *, view: str, full_report: bool,
) -> Dict[str, Any]:
    read = getattr(service, "validation_snapshot", None)
    if not callable(read) or binding["status"] not in LIVE_JOB_STATUSES:
        return {}
    progress, rows = read(binding, include_issues=True)
    if progress is None:
        return {}
    from .schema import REPORT_SCHEMA_VERSION
    from .views import build_report_views
    from ..web.services import ReportFeedbackService

    confirmed = [issue for bucket, issue in rows if bucket == "issues" and issue.get("validation_status") == "validated"]
    review = [issue for bucket, issue in rows if bucket == "observations" and issue.get("validation_status") == "needs_review"]
    suppressed = [issue for bucket, issue in rows if bucket == "suppressed"]
    report = {
        "schema_version": REPORT_SCHEMA_VERSION,
        "report_status": "partial",
        "run_manifest": {"run_id": binding["run_id"], "project_id": binding["job_id"]},
        "issues": confirmed,
        "summary": {
            key: progress[key]
            for key in ("validated", "needs_review", "rejected", "suppressed", "deduplicated_alias", "other")
        },
        "report_views": build_report_views(confirmed, review, canonical_projection=True, suppressed=suppressed),
    }
    scope = str(Path(getattr(service, "config_path", ".")).parent / ".zscope_jobs"
                / binding["job_id"] / "validation-state.sqlite3")
    return {
        "partial": True,
        "report_status": "partial",
        "validation_progress": progress,
        "findings": ReportFeedbackService.project_report(report, scope, view=view, full_report=full_report),
        "review_scope": {"filename": scope, "shared_with_current": False},
    }


def project_job_result(
    service: Any,
    job_id: str,
    *,
    config_path: Optional[Path | str] = None,
    current_report_path: Optional[Path | str] = None,
    view: str = "with_needs_review",
    full_report: bool = False,
) -> Tuple[int, Dict[str, Any]]:
    """Serve one job's result envelope with the real findings projection.

    Returns ``(status_code, payload)``.  On success the payload carries the
    service result envelope (``report_id`` = bound snapshot byte hash,
    ``coverage``, ``questions``, ``artifacts``, ...) plus:

    * ``findings`` — the existing lightweight projection (report, findings
      with per-issue identity and acceptance, review ``report_id``,
      coverage, view, views) or ``None`` with the honest reason;
    * ``binding`` — the attempt identity the projection was bound to
      (job/run/revision/input_revision/status/report fields);
    * ``review_scope`` — the scope filename used for the review identity and
      whether it is shared with the current report.
    """

    if config_path is None:
        # No explicit path: fall back to the service's own saved config, so
        # the current-report comparison never depends on a process cwd.
        config_path = getattr(service, "config_path", None)
    project_root = _project_root_for(config_path)
    payload: Dict[str, Any] = {}
    for _ in range(_MAX_BINDING_ATTEMPTS):
        # Full attempt fence around the envelope: the binding is read before
        # AND after ``service.result`` — a resume that lands while the
        # envelope is being served makes the two reads disagree, so the
        # envelope is stale and the whole round is retried.  Identical report
        # bytes never make two attempts the same round, and the envelope's
        # coverage/questions/artifacts are only ever published together with
        # a binding of the very same round.
        before = _attempt_binding(service, job_id)
        response = service.result(job_id)
        status_code = int(getattr(response, "status_code", 500))
        payload = dict(getattr(response, "payload", {}) or {})
        if status_code != 200:
            return status_code, payload
        mid = _attempt_binding(service, job_id)
        if before is None or not _binding_matches(before, mid):
            continue
        assert mid is not None
        binding = {
            key: value for key, value in mid.items()
            if key not in {"report_available", "validation_progress"}
        }
        if not payload.get("report_available"):
            if not mid["report_id"] and not mid["report_available"]:
                live = project_live_validation_result(service, mid, view=view, full_report=full_report)
                after = _attempt_binding(service, job_id)
                if not _binding_matches(mid, after):
                    continue
                payload.update(live)
            payload["binding"] = binding
            return 200, payload
        bound = service.load_bound_report(job_id)
        if bound is None:
            payload.update(
                report_available=False, findings=None, reason="report_artifact_unavailable"
            )
            return 200, payload
        report, snapshot = bound
        try:
            raw = Path(snapshot).read_bytes()
        except OSError:
            payload.update(report_available=False, findings=None, reason="report_artifact_missing")
            return 200, payload
        # Re-hash the exact bytes parsed below, never trusting a prior read.
        if hashlib.sha256(raw).hexdigest() != payload.get("report_id"):
            payload.update(report_available=False, findings=None, reason="report_artifact_mismatch")
            return 200, payload
        try:
            decoded = json.loads(raw)
            from ..reporting.shared_objects import decode_storage

            decoded = decode_storage(decoded)
        except (ValueError, UnicodeError):
            decoded = None
        if not isinstance(decoded, dict):
            payload.update(report_available=False, findings=None, reason="report_artifact_invalid")
            return 200, payload
        after = _attempt_binding(service, job_id)
        if not _binding_matches(mid, after):
            # The attempt moved between the reads (even with identical
            # report bytes); retry against the fresh envelope instead of
            # publishing one attempt's envelope with another's binding.
            continue
        scope_filename, shared = _review_scope(
            decoded, Path(snapshot), project_root, current_report_path
        )
        from ..web.services import ReportFeedbackService

        findings = ReportFeedbackService.project_report(decoded, scope_filename, view=view, full_report=full_report)
        payload["findings"] = findings
        payload["partial"] = False
        payload["validation_progress"] = mid["validation_progress"]
        payload["binding"] = binding
        payload["review_scope"] = {
            "filename": scope_filename,
            "shared_with_current": shared,
        }
        return 200, payload
    # The binding keeps moving under us: refuse honestly rather than guess.
    return 200, {
        "schema": payload.get("schema"),
        "job_id": job_id,
        "report_available": False,
        "report_id": None,
        "reason": "attempt_changed",
        "findings": None,
    }
