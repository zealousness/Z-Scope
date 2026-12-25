"""Shared MCP and Web projection of bound reports and committed validation windows."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple

from ..orchestration.validation_store import LIVE_JOB_STATUSES
from .indexed_report import SnapshotMismatch, SnapshotReader, VerifiedReport, same_report_content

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
    expected: str | None = None,
    load_current: Callable[[], Dict[str, Any]] | None = None,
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
    if current_path is not None and current_path.is_file():
        try:
            from .json_io import require_findings_report
            from ..web.services import ReportFeedbackService

            # Identical bytes imply identical logical data. Do not decode the
            # entire graph twice to compare it to a byte-for-byte snapshot.
            if expected and current_path.stat().st_size == snapshot.stat().st_size:
                with current_path.open("rb") as stream:
                    if hashlib.file_digest(stream, "sha256").hexdigest() == expected:
                        require_findings_report(report)
                        return str(current_path), True
            if load_current is None:
                load_current = ReportFeedbackService(report_filename=str(current_path)).load_report
            current = load_current()
            if isinstance(current, dict) and same_report_content(report, current):
                scope_filename = str(current_path)
                shared = True
        except (OSError, ValueError, RuntimeError):
            # A missing or unreadable live report cannot revoke a verified
            # snapshot or authorize edits to the current report.
            return scope_filename, False
    return scope_filename, shared


def project_live_validation_result(
    service: Any,
    binding: Dict[str, Any],
    *,
    view: str,
    full_report: bool,
    projection: str = "",
    detail_keys: frozenset[str] | None = None,
) -> Dict[str, Any]:
    read = getattr(service, "validation_snapshot", None)
    if not callable(read) or binding["status"] not in LIVE_JOB_STATUSES:
        return {}
    from .acceptance import report_context_for
    from .schema import REPORT_SCHEMA_VERSION
    from .views import (
        SUPPRESSED_REPORT_VIEW,
        WITH_NEEDS_REVIEW_REPORT_VIEW,
        annotate_needs_review_sub_state,
        build_report_views,
        canonical_view_fields,
        findings_for_view,
    )
    from ..web.review_reports import report_identity, report_issue_identity
    from ..web.services import ReportFeedbackService

    from ..common.layout import jobs_dir

    scope = str(
        jobs_dir(Path(getattr(service, "config_path", ".")).parent)
        / binding["job_id"]
        / "validation-state.sqlite3"
    )
    report: Dict[str, Any] = {
        "schema_version": REPORT_SCHEMA_VERSION,
        "report_status": "partial",
        "run_manifest": {"run_id": binding["run_id"], "project_id": binding["job_id"]},
    }
    report_id = report_identity(report, scope)
    context = report_context_for(report)
    detail = full_report and projection == "detail" and detail_keys is not None
    compact = not full_report or detail

    def project_row(bucket: str, issue: Dict[str, Any]) -> Dict[str, Any]:
        # The index is local to this WAL read. Never derive identities or
        # acceptance from shortened display strings or trust an input index.
        fields = canonical_view_fields(issue)
        row: Dict[str, Any] = {"fields": fields}
        if detail:
            if detail_keys and report_issue_identity(report, issue) in detail_keys:
                row["value"] = issue
            return row
        if bucket == "suppressed":
            if view != SUPPRESSED_REPORT_VIEW:
                return row
            issue.pop("_review_memory_injected", None)
            issue.pop("_auto_fold_review_memory", None)
        elif view == SUPPRESSED_REPORT_VIEW:
            return row
        elif bucket == "observations":
            if (
                view != WITH_NEEDS_REVIEW_REPORT_VIEW
                or issue.get("validation_status") != "needs_review"
            ):
                return row
        elif bucket != "issues" or issue.get("validation_status") != "validated":
            return row
        if view == WITH_NEEDS_REVIEW_REPORT_VIEW:
            annotate_needs_review_sub_state(issue)
        row["value"] = ReportFeedbackService.project_finding(
            issue,
            report,
            report_id,
            context,
            projection=projection,
            suppressed=view == SUPPRESSED_REPORT_VIEW,
        )
        return row

    if compact:
        progress, prepared = read(
            binding,
            include_issues=True,
            project_issue=project_row,
            cache_key=() if detail else (report_id, binding["input_revision"], view, projection),
            detail_keys=detail_keys if detail else None,
        )
        rows = [
            (bucket, dict(row["fields"], _position=index))
            for index, (bucket, row) in enumerate(prepared)
        ]
    else:
        progress, rows = read(binding, include_issues=True)
    if progress is None:
        return {}
    confirmed = [
        issue
        for bucket, issue in rows
        if bucket == "issues" and issue.get("validation_status") == "validated"
    ]
    review = [
        issue
        for bucket, issue in rows
        if bucket == "observations" and issue.get("validation_status") == "needs_review"
    ]
    suppressed = [issue for bucket, issue in rows if bucket == "suppressed"]
    report["issues"] = confirmed
    report["summary"] = {
        key: progress[key]
        for key in (
            "validated",
            "needs_review",
            "rejected",
            "suppressed",
            "deduplicated_alias",
            "other",
        )
    }
    report["report_views"] = build_report_views(
        confirmed, review, canonical_projection=True, suppressed=suppressed
    )
    if detail:
        # The detail catalog needs all occurrences of the requested identity,
        # including ambiguous revisions and aliases in other views.
        for name, data in report["report_views"].items():
            selected = []
            for header in data["issues"]:
                original = prepared[header["_position"]][1].get("value")
                if original is not None:
                    item = dict(original)
                    if name == WITH_NEEDS_REVIEW_REPORT_VIEW:
                        annotate_needs_review_sub_state(item)
                    elif name == SUPPRESSED_REPORT_VIEW:
                        item.pop("_review_memory_injected", None)
                        item.pop("_auto_fold_review_memory", None)
                    selected.append(item)
            data["issues"] = selected
            data.pop("issues_by_severity", None)
        report["issues"] = report["report_views"]["default"]["issues"]
    if full_report:
        findings = ReportFeedbackService.project_report(
            report, scope, view=view, full_report=True, projection=projection
        )
    else:
        displayed = (
            prepared[header["_position"]][1]["value"] for header in findings_for_view(report, view)
        )
        findings = ReportFeedbackService.findings_payload(
            report,
            report_id,
            view,
            displayed,
            projection=projection,
        )
    return {
        "partial": True,
        "report_status": "partial",
        "validation_progress": progress,
        "findings": findings,
        "review_scope": {"filename": scope, "shared_with_current": False},
    }


def project_job_result(
    service: Any,
    job_id: str,
    *,
    config_path: Optional[Path | str] = None,
    current_report_path: Optional[Path | str] = None,
    load_current: Callable[[], Dict[str, Any]] | None = None,
    view: str = "with_needs_review",
    full_report: bool = False,
    projection: str = "",
    detail_keys: frozenset[str] | None = None,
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
    project_root = None if current_report_path is not None else _project_root_for(config_path)
    reader = getattr(service, "snapshot_reader", None)
    if not isinstance(reader, SnapshotReader):
        reader = SnapshotReader()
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
                live = project_live_validation_result(
                    service,
                    mid,
                    view=view,
                    full_report=full_report,
                    projection=projection,
                    detail_keys=detail_keys,
                )
                after = _attempt_binding(service, job_id)
                if not _binding_matches(mid, after):
                    continue
                payload.update(live)
            payload["binding"] = binding
            return 200, payload
        expected = payload.get("report_id")
        if not isinstance(expected, str) or not expected:
            payload.update(report_available=False, findings=None, reason="report_artifact_mismatch")
            return 200, payload
        verified = getattr(response, "verified_report", None)
        if (
            isinstance(verified, VerifiedReport)
            and verified.digest == expected
            and str(verified[1]) == mid["report_path"]
            and expected == mid["report_id"]
        ):
            decoded, snapshot = verified
        else:
            # External adapters provide only a path. Verify its bytes here
            # instead of trusting a supplied logical report.
            bound = service.load_bound_report(job_id)
            if bound is None:
                payload.update(
                    report_available=False, findings=None, reason="report_artifact_unavailable"
                )
                return 200, payload
            _, snapshot = bound
            try:
                decoded = reader.read(Path(snapshot), expected)
            except OSError:
                payload.update(
                    report_available=False, findings=None, reason="report_artifact_missing"
                )
                return 200, payload
            except SnapshotMismatch:
                payload.update(
                    report_available=False, findings=None, reason="report_artifact_mismatch"
                )
                return 200, payload
            except (ValueError, RuntimeError):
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
            decoded, Path(snapshot), project_root, current_report_path, expected, load_current
        )
        from ..web.services import ReportFeedbackService

        findings = ReportFeedbackService.project_report(
            decoded, scope_filename, view=view, full_report=full_report, projection=projection
        )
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
