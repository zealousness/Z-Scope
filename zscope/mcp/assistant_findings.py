"""Project-scoped MCP bindings for the dashboard's findings and review services."""

from __future__ import annotations

from collections import Counter
import hashlib
import json
from pathlib import Path, PurePosixPath
from posixpath import relpath
from typing import Any, TYPE_CHECKING
from urllib.parse import urlencode

from ..common.issue_identity import issue_build_context_id
from ..orchestration.validation_store import READ_ONLY_MESSAGE, has_partial_identity
from ..reporting.acceptance import acceptance_coverage
from ..reporting.issue_markdown import endpoint_location, parse_location
from ..reporting.schema import COMPLETENESS_STATUSES
from ..web.review_reports import ReportReviewService, live_detail_keys

if TYPE_CHECKING:
    from ..web.projects import ProjectContext
    from ..web.services import ReportFeedbackService


# Keep human-facing names interoperable with the statuses already stored by the Web UI.
STATUS_ALIASES = {"confirmed": "validated", "false_positive": "rejected"}


def _current_findings(feedback: ReportFeedbackService, view: str) -> dict[str, Any]:
    """Use one cache read for both the current report's identity and its availability."""

    def project(report: dict[str, Any]) -> dict[str, Any]:
        return {
            **feedback.project_report(
                report, feedback.report_filename, view=view, projection="cards"
            ),
            "partial": report.get("report_status") == "partial",
        }

    try:
        projected: dict[str, Any] = feedback.cached_report_value(
            "assistant_findings_" + view, project, require_report=True
        )
        return projected
    except FileNotFoundError:
        status = "missing"
    except (OSError, RuntimeError):
        status = "unreadable"
    except (ValueError, TypeError, AttributeError):
        status = "invalid"
    return {
        "report_status": status,
        "report_id": None,
        "view": view,
        "coverage": acceptance_coverage({}),
        "findings": [],
    }


def _card(issue: dict[str, Any], root: Path, *, root_posix: str | None = None) -> dict[str, Any]:
    loc = (
        parse_location(issue.get("location"))
        or parse_location(issue)
        or endpoint_location(issue, "sink")
        or {}
    )
    path = PurePosixPath(str(loc.get("path") or issue.get("file") or "").replace("\\", "/"))
    if path.is_absolute():
        root_str = root_posix if root_posix is not None else root.as_posix()
        declared = PurePosixPath(str(issue.get("file") or "").replace("\\", "/"))
        if (
            not path.is_relative_to(root_str)
            and declared.parts
            and not declared.is_absolute()
        ):
            path = declared
        else:
            path = PurePosixPath(relpath(path, root_str))
    summary = str(issue.get("description") or issue.get("root_cause") or "")
    return {
        "issue_id": issue["issue_id"],
        "severity": issue.get("severity") or issue.get("impact_level"),
        "title": str(issue.get("title") or summary.split("\n")[0] or issue.get("category") or "")[
            :140
        ],
        "file": path.as_posix() if path.parts else "",
        "line": loc.get("start") or issue.get("line"),
        "function": issue.get("function"),
        "acceptance": issue["acceptance"]["state"],
        "validation_status": issue.get("validation_status") or "pending",
        "validation_source": issue.get("validation_source"),
        "cwe": issue.get("cwe"),
        "category": issue.get("category"),
        "summary": summary[:300],
    }


def _page(projected: dict[str, Any], root: Path, args: dict[str, Any]) -> dict[str, Any]:
    page, limit = args.get("page", 1), args.get("limit", 20)
    if page < 1 or not 1 <= limit <= 100:
        raise ValueError("page must be positive and limit must be between 1 and 100")
    prefix = PurePosixPath(args.get("path_prefix", "").replace("\\", "/"))
    if prefix.is_absolute() or ".." in prefix.parts:
        raise ValueError("path_prefix must be project-relative")
    filters = {
        key: str(args[key]).casefold()
        for key in ("function", "severity", "acceptance", "validation_status", "category")
        if key in args
    }
    if "validation_status" in filters:
        filters["validation_status"] = STATUS_ALIASES.get(
            filters["validation_status"], filters["validation_status"]
        )
    keyword = args.get("query", "").casefold()
    facets: dict[str, Counter[str]] = {
        key: Counter() for key in ("severity", "acceptance", "validation_status")
    }
    count = 0
    cards = []
    root_posix = root.as_posix()
    has_prefix = bool(prefix.parts)
    is_suppressed = projected["view"] == "suppressed"
    page_start = (page - 1) * limit
    page_end = page * limit
    f_function = filters.get("function")
    f_severity = filters.get("severity")
    f_acceptance = filters.get("acceptance")
    f_validation = filters.get("validation_status")
    f_category = filters.get("category")
    sev_counts = facets["severity"]
    acc_counts = facets["acceptance"]
    val_counts = facets["validation_status"]

    for issue in projected["findings"]:
        sev = issue.get("severity") or issue.get("impact_level")
        if f_severity is not None and str(sev).casefold() != f_severity:
            continue
        acc = issue["acceptance"]["state"]
        if f_acceptance is not None and str(acc).casefold() != f_acceptance:
            continue
        val = issue.get("validation_status") or "pending"
        if f_validation is not None and str(val).casefold() != f_validation:
            continue
        if f_function is not None and str(issue.get("function")).casefold() != f_function:
            continue
        if f_category is not None and str(issue.get("category")).casefold() != f_category:
            continue

        in_window = page_start <= count < page_end
        if has_prefix or keyword or in_window:
            card = _card(issue, root, root_posix=root_posix)
            if is_suppressed:
                card.update(
                    build_context_id=issue_build_context_id(issue),
                    candidate_disposition=issue.get("candidate_disposition"),
                    suppression_metadata=issue.get("suppression_metadata") or {},
                    origin_rebuttals=issue.get("origin_rebuttals") or [],
                )
            else:
                bcid = issue_build_context_id(issue)
                if bcid:
                    card["build_context_id"] = bcid
            if has_prefix and not PurePosixPath(card["file"]).is_relative_to(prefix):
                continue
            if keyword and not any(
                keyword in str(v).casefold() for v in card.values() if v is not None
            ):
                continue
            if in_window:
                cards.append(card)
        count += 1
        sev_counts[str(sev or "unknown")] += 1
        acc_counts[str(acc or "unknown")] += 1
        val_counts[str(val or "unknown")] += 1
    return {
        "report_id": projected["report_id"],
        "view": projected["view"],
        "coverage": projected["coverage"],
        "total": len(projected["findings"]),
        "filtered_total": count,
        "has_more": count > page * limit,
        "page": page,
        "limit": limit,
        "facets": facets,
        "findings": cards,
    }


def findings_tool(ctx: ProjectContext, name: str, args: dict[str, Any]) -> dict[str, Any]:
    feedback = ctx._report_feedback_service
    acceptance = ctx._acceptance_review_service
    view = args.get("view", "with_needs_review")
    if view not in {"default", "with_needs_review", "suppressed"}:
        raise ValueError("Unknown report view")
    bound = None
    projected: dict[str, Any] = {}
    live_fields: dict[str, Any] = {}
    writing = name in {"findings.feedback", "findings.disposition", "findings.business_review"}
    if writing and (
        has_partial_identity(args) or any(has_partial_identity(item) for item in args.get("items", []))
    ):
        raise ValueError(READ_ONLY_MESSAGE)
    if "job_id" in args:
        from ..reporting.job_result_projection import project_job_result

        status, envelope = project_job_result(
            ctx._scan_jobs_http_service._service(),
            args["job_id"],
            config_path=ctx.config_path,
            current_report_path=feedback.report_filename,
            load_current=feedback.load_report,
            view=view,
            full_report=name == "findings.detail",
            projection="detail" if name == "findings.detail" else "cards",
            detail_keys=(
                live_detail_keys(args["issue_id"], args.get("build_context_id"))
                if name == "findings.detail"
                else None
            ),
        )
        if status != 200 or not (envelope.get("report_available") or envelope.get("partial")):
            return {
                "success": False,
                "report_available": False,
                "report_status": "unavailable",
                "partial": False,
                "coverage_status": "unknown",
                "reason": envelope.get("reason"),
                "error": envelope.get("error"),
                "job_id": args["job_id"],
            }
        projected = envelope["findings"]
        live_fields = {key: envelope.get(key) for key in ("partial", "validation_progress")}
        if writing:
            if envelope.get("partial"):
                raise ValueError(READ_ONLY_MESSAGE)
            if not envelope["review_scope"]["shared_with_current"]:
                raise ValueError("本轮报告与当前项目报告不同，请在当前项目报告中复核")
            args = {key: value for key, value in args.items() if key != "job_id"}
            if name == "findings.feedback":
                args["items"] = [{"report_id": projected["report_id"], **item} for item in args["items"]]
        if name == "findings.detail":
            bound = (projected["report"], envelope["review_scope"]["filename"])
    if name == "findings.list":
        if "job_id" not in args:
            projected = _current_findings(feedback, view)
        page = _page(projected, ctx.config_path.parent, args)
        if view == "suppressed":
            feedback.add_origin_rebuttals(page["findings"])
        partial = bool(live_fields.get("partial") or projected.get("partial"))
        coverage = page["coverage"]
        measured = (
            coverage["completeness"] in COMPLETENESS_STATUSES
            or (coverage["build_coverage"] or {}).get("scan_complete") is not None
        )
        return {
            **page,
            **live_fields,
            "report_available": page["report_id"] is not None and not partial,
            "report_status": "partial" if partial else projected.get("report_status", "available"),
            "partial": partial,
            "coverage_status": "reported" if measured else "unknown",
        }
    review = ReportReviewService(feedback, ctx._source_snippet_service, bound=bound)
    if name == "findings.detail":
        result = review.issue_report(
            args["issue_id"], build_context_id=args.get("build_context_id"), view=args.get("view")
        )
        if args.get("report_id", result["report_id"]) != result["report_id"]:
            raise ValueError("报告已变化，请重新载入")
        if live_fields.get("partial"):
            result["disposition"] = {"success": False, "writable": False, "reason": READ_ONLY_MESSAGE}
            result["business_review"]["context_revision"] = result["business_review"]["base_revision"]
            return {**result, **live_fields}
        resolve = None
        if bound:
            from ..config.acceptance_feedback import resolver_from_report

            resolve = resolver_from_report(bound[0], report_id=result["report_id"])
        status, disposition = acceptance.get(
            urlencode({k: result[k] for k in ("report_id", "issue_id")}), resolve=resolve
        )
        result["disposition"] = {**disposition, "success": status == 200}
        result["business_review"]["context_revision"] = result["business_review"]["base_revision"]
        return {**result, **live_fields}
    if name == "findings.feedback":
        items = args["items"]
        if not 1 <= len(items) <= 50:
            raise ValueError("Supply 1 to 50 feedback items")
        updates = []
        required = {"issue_id", "validation_status", "user_rebuttal"}
        for item in items:
            if not required <= item.keys() <= required | {
                "report_id",
                "build_context_id",
            } or not all(isinstance(v, str) for v in item.values()):
                raise ValueError("Invalid feedback fields")
            state = STATUS_ALIASES.get(item["validation_status"], item["validation_status"])
            if state not in {"validated", "rejected", "needs_review"} or not item["issue_id"]:
                raise ValueError("Invalid feedback status or missing issue_id")
            updates.append({**item, "validation_status": state})
        return feedback.save_validation_feedback(updates)
    if name == "findings.business_review":
        result = review.save_business_review(
            {
                "report_id": args["report_id"],
                "issue_id": args["issue_id"],
                "base_revision": args["context_revision"],
                "answers": args["answers"],
            }
        )
        result["business_review"]["context_revision"] = result["business_review"]["base_revision"]
        return result
    _, _, catalog, _, _ = review.catalog()
    command = {k: v for k, v in args.items() if k != "action"}
    command["type"] = args["action"]
    command["build_context_id"] = issue_build_context_id(catalog.get(args["issue_id"], {})) or None
    command["request_id"] = hashlib.sha256(json.dumps(command, sort_keys=True).encode()).hexdigest()
    status, response = acceptance.post(command)
    return {**response, "success": status == 200}
