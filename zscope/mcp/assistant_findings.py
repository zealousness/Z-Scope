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
from ..reporting.issue_markdown import endpoint_location, issue_identity, parse_location, same_issue_revision
from ..reporting.views import findings_for_view
from ..web.review_reports import ReportReviewService

if TYPE_CHECKING:
    from ..web.projects import ProjectContext


# Keep human-facing names interoperable with the statuses already stored by the Web UI.
STATUS_ALIASES = {"confirmed": "validated", "false_positive": "rejected"}


def _card(issue: dict[str, Any], root: Path) -> dict[str, Any]:
    loc = (
        parse_location(issue.get("location"))
        or parse_location(issue)
        or endpoint_location(issue, "sink")
        or {}
    )
    path = PurePosixPath(str(loc.get("path") or issue.get("file") or "").replace("\\", "/"))
    if path.is_absolute():
        declared = PurePosixPath(str(issue.get("file") or "").replace("\\", "/"))
        if (
            not path.is_relative_to(root.as_posix())
            and declared.parts
            and not declared.is_absolute()
        ):
            path = declared
        else:
            path = PurePosixPath(relpath(path, root.as_posix()))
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
    for issue in projected["findings"]:
        card = _card(issue, root)
        if projected["view"] == "suppressed":
            card.update(
                build_context_id=issue_build_context_id(issue),
                candidate_disposition=issue.get("candidate_disposition"),
                suppression_metadata=issue.get("suppression_metadata") or {},
                origin_rebuttals=issue.get("origin_rebuttals") or [],
            )
        elif issue_build_context_id(issue):
            card["build_context_id"] = issue_build_context_id(issue)
        if not PurePosixPath(card["file"]).is_relative_to(prefix):
            continue
        if any(str(card[k]).casefold() != wanted for k, wanted in filters.items()):
            continue
        if keyword and not any(
            keyword in str(v).casefold() for v in card.values() if v is not None
        ):
            continue
        if (page - 1) * limit <= count < page * limit:
            cards.append(card)
        count += 1
        for key, counts in facets.items():
            counts[str(card[key] or "unknown")] += 1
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


def _bind_feedback_builds(report: dict[str, Any], updates: list[dict[str, Any]]) -> None:
    """Bind every update before writing; legacy callers can omit an unambiguous build."""
    targets: dict[str, dict[str, dict[str, Any]]] = {item["issue_id"]: {} for item in updates}
    conflicts = set()
    for view in ("default", "with_needs_review"):
        for issue in findings_for_view(report, view):
            key = issue_identity(issue)
            if key in targets:
                scope = issue_build_context_id(issue)
                first = targets[key].setdefault(scope, issue)
                if not same_issue_revision(first, issue):
                    conflicts.add((key, scope))
    seen = set()
    for update in updates:
        key = update["issue_id"]
        builds = targets[key]
        build = update.get("build_context_id")
        if build is None and len(builds) == 1:
            build = next(iter(builds))
        if build not in builds or (key, build) in conflicts:
            raise ValueError("问题不存在或构建身份有歧义，请刷新报告")
        if (key, build) in seen:
            raise ValueError("同一问题与构建重复提交")
        seen.add((key, build))
        update["build_context_id"] = build


def findings_tool(ctx: ProjectContext, name: str, args: dict[str, Any]) -> dict[str, Any]:
    feedback = ctx._report_feedback_service
    acceptance = ctx._acceptance_review_service
    view = args.get("view", "with_needs_review")
    if view not in {"default", "with_needs_review", "suppressed"}:
        raise ValueError("Unknown report view")
    bound = None
    if "job_id" in args:
        from ..reporting.job_result_projection import project_job_result

        status, envelope = project_job_result(
            ctx._scan_jobs_http_service._service(),
            args["job_id"],
            config_path=ctx.config_path,
            current_report_path=feedback.report_filename,
            view=view,
            full_report=name == "findings.detail",
        )
        if status != 200 or not envelope.get("report_available"):
            return {
                "success": False,
                "reason": envelope.get("reason"),
                "error": envelope.get("error"),
                "job_id": args["job_id"],
            }
        projected = envelope["findings"]
        if name == "findings.detail":
            bound = (projected["report"], envelope["review_scope"]["filename"])
    if name == "findings.list":
        if "job_id" not in args:
            projected = feedback.cached_report_value(
                "assistant_findings_" + view,
                lambda report: feedback.project_report(report, feedback.report_filename, view=view),
            )
        page = _page(projected, ctx.config_path.parent, args)
        if view == "suppressed":
            feedback.add_origin_rebuttals(page["findings"])
        return page
    review = ReportReviewService(feedback, ctx._source_snippet_service, bound=bound)
    if name == "findings.detail":
        result = review.issue_report(args["issue_id"])
        if args.get("report_id", result["report_id"]) != result["report_id"]:
            raise ValueError("报告已变化，请重新载入")
        resolve = None
        if bound:
            from ..config.acceptance_feedback import resolver_from_report

            resolve = resolver_from_report(bound[0], report_id=result["report_id"])
        status, disposition = acceptance.get(
            urlencode({k: result[k] for k in ("report_id", "issue_id")}), resolve=resolve
        )
        result["disposition"] = {**disposition, "success": status == 200}
        result["business_review"]["context_revision"] = result["business_review"]["base_revision"]
        return result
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
        with feedback._report_cache_lock:
            _bind_feedback_builds(feedback.load_report(), updates)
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
