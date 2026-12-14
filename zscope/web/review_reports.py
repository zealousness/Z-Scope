"""Markdown report delivery and optimistic, per-issue offline review merging."""

from __future__ import annotations

from contextlib import nullcontext
import copy
import io
import json
from pathlib import Path, PurePosixPath
from typing import Any, cast
from urllib.parse import urlencode
import zipfile

from ..reporting.issue_markdown import (
    MAX_DOCUMENT_BYTES,
    build_document,
    context_revision,
    digest,
    issue_identity,
    parse_document,
    review_revision,
    review_state,
    same_issue_revision,
    scoped_issue_id,
)
from ..common.issue_identity import issue_build_context_id
from ..reporting.views import SUPPRESSED_REPORT_VIEW, findings_for_view
from ..orchestration.validation_store import PARTIAL_ID_PREFIX

STATIC = Path(__file__).parent / "static"
MAX_IMPORT_BYTES = 128 * 1024 * 1024
MAX_IMPORT_DOCUMENTS = 10000
VIEWS = ("default", "with_needs_review")


def report_identity(report: dict[str, Any], filename: str) -> str:
    manifest = report.get("run_manifest") or {}
    metadata = report.get("metadata") or {}
    identity = digest(
        {
            "scope": str(Path(filename).resolve()),
            "project": manifest.get("project_id") or metadata.get("project_id"),
            "run": manifest.get("run_id") or metadata.get("run_id"),
        }
    )
    return f"{PARTIAL_ID_PREFIX}{identity}" if report.get("report_status") == "partial" else identity


def report_issue_identity(report: dict[str, Any], issue: dict[str, Any]) -> str:
    identity = issue_identity(issue)
    return f"{PARTIAL_ID_PREFIX}{identity}" if report.get("report_status") == "partial" else identity


def safe_document_path(path: str) -> bool:
    normalized = path.replace("\\", "/")
    parts = normalized.split("/")
    return (
        bool(normalized)
        and not PurePosixPath(normalized).is_absolute()
        and all(
            part not in {"", ".", ".."} and ":" not in part and "\x00" not in part for part in parts
        )
        and normalized.lower().endswith(".md")
    )


class ReportReviewService:
    def __init__(
        self,
        feedback: Any,
        snippets: Any = None,
        *,
        bound: tuple[dict[str, Any], str] | None = None,
    ):
        self.feedback = feedback
        self.snippets = snippets
        self.bound = bound

    def catalog(
        self,
        *,
        include_suppressed: bool = False,
    ) -> tuple[dict[str, Any], str, dict[str, dict[str, Any]], dict[str, list[str]], set[str]]:
        def _build(
            report: dict[str, Any],
        ) -> tuple[dict[str, Any], str, dict[str, dict[str, Any]], dict[str, list[str]], set[str]]:
            report_id = report_identity(
                report, self.bound[1] if self.bound else self.feedback.report_filename
            )
            issues: dict[str, dict[str, Any]] = {}
            views: dict[str, list[str]] = {}
            ambiguous: set[str] = set()
            selected_views: tuple[str, ...] = VIEWS
            if include_suppressed or report.get("report_status") == "partial":
                selected_views = (*VIEWS, SUPPRESSED_REPORT_VIEW)
            for view in selected_views:
                views[view] = []
                seen: set[str] = set()
                for issue in findings_for_view(report, view):
                    key = report_issue_identity(report, issue)
                    if key in issues and not same_issue_revision(issues[key], issue):
                        ambiguous.add(key)
                    issues.setdefault(key, issue)
                    if key not in seen:
                        seen.add(key)
                        views[view].append(key)
            return report, report_id, issues, views, ambiguous

        if self.bound is not None:
            return _build(self.bound[0])
        cached = getattr(self.feedback, "cached_report_value", None)
        if callable(cached):
            return cast(
                tuple[dict[str, Any], str, dict[str, dict[str, Any]], dict[str, list[str]], set[str]],
                cached("review_detail_catalog" if include_suppressed else "review_catalog", _build),
            )
        return _build(self.feedback.load_report())

    def _snippet(self, location: dict[str, Any]) -> dict[str, Any] | None:
        if self.snippets is None:
            return None
        query = urlencode(
            {**location, "end": min(location["end"], location["start"] + 199), "context": 6}
        )
        status, payload = self.snippets.snippet_payload(query)
        return payload if status == 200 and payload.get("success") else None

    def issue_report(
        self, key: str, *, build_context_id: str | None = None, view: str | None = None
    ) -> dict[str, Any]:
        # Suppressed evidence is readable without adding it to export or import.
        report, report_id, issues, views, ambiguous = self.catalog(include_suppressed=True)
        if build_context_id is not None and (
            key not in issues or issue_build_context_id(issues[key]) != build_context_id
        ):
            prefix = PARTIAL_ID_PREFIX if report.get("report_status") == "partial" else ""
            if prefix and not key.startswith(prefix):
                raise KeyError("本轮结果已变化，请刷新列表")
            key = prefix + scoped_issue_id(key.removeprefix(prefix), build_context_id)
        if (
            key not in issues
            or (view is not None and key not in views.get(view, []))
            or (build_context_id is not None and issue_build_context_id(issues[key]) != build_context_id)
        ):
            raise KeyError("issue 不存在，请刷新列表")
        if key in ambiguous:
            raise ValueError("issue 身份存在歧义，无法生成可回写报告")
        issue = issues[key]
        result: dict[str, Any] = {
            "report_id": report_id,
            "issue_id": key,
            "build_context_id": issue_build_context_id(issue),
            "base_revision": review_revision(issue),
            "markdown": build_document(issue, report_id, bound_issue_id=key, snippet_reader=self._snippet),
            "review": review_state(issue),
            "business_review": self.business_review(issue, report_id, key),
        }
        if report.get("report_status") == "partial" or key in views[SUPPRESSED_REPORT_VIEW]:
            result["business_review"]["available"] = False
        return result

    def business_review(self, issue: dict[str, Any], report_id: str, key: str) -> dict[str, Any]:
        from ..semantics.business_assumptions import assumption_key, feedback_reuse_problem

        store = self.feedback.user_config_store
        reader = getattr(store, "get_protocol_answers", None)
        assessment = issue.get("protocol_assessment") or {}
        assumptions = assessment.get("assumptions", []) if isinstance(assessment, dict) else []
        questions = []
        for assumption in assumptions:
            subject = assumption_key(assumption)
            questions.append(
                {
                    "id": assumption["id"],
                    "subject_key": subject,
                    "statement": assumption["statement"],
                    "scope": assumption["scope"],
                }
            )
        rows = reader([q["subject_key"] for q in questions]) if callable(reader) else {}
        for question in questions:
            answer = rows.get(question["subject_key"], {})
            question.update(
                answer=answer.get("answer", "unknown"),
                source_note=answer.get("source_note", ""),
                expected_revision=int(answer.get("revision", 0)),
            )
        return {
            "report_id": report_id,
            "issue_id": key,
            "base_revision": review_revision(issue),
            "available": callable(reader)
            and callable(getattr(store, "save_protocol_answers", None)),
            "questions": questions,
            "revalidation_required": bool(feedback_reuse_problem(issue, store)),
        }

    def save_business_review(self, payload: Any) -> dict[str, Any]:
        from ..config.protocol_feedback import ProtocolAnswerConflict

        if not isinstance(payload, dict) or set(payload) != {
            "report_id",
            "issue_id",
            "base_revision",
            "answers",
        }:
            raise ValueError("业务前提保存参数无效")
        invalidate = getattr(self.feedback, "invalidate_report_cache", None)
        if callable(invalidate):
            invalidate()
        else:
            self.feedback._report_cache_key = None
        _, report_id, issues, _, ambiguous = self.catalog()
        key = payload["issue_id"]
        if (
            not isinstance(key, str)
            or key not in issues
            or key in ambiguous
            or payload["report_id"] != report_id
        ):
            raise ValueError("报告或问题已变化，请重新载入后核对")
        issue = issues[key]
        if payload["base_revision"] != review_revision(issue):
            raise ProtocolAnswerConflict("报告证据已变化，保留草稿；请重新载入后核对")
        current = self.business_review(issue, report_id, key)
        if not current["available"]:
            raise ValueError("项目业务反馈状态库不可用")
        answers = payload["answers"]
        if not isinstance(answers, list) or not answers or len(answers) > 1000:
            raise ValueError("请选择需保存的业务前提")
        assumptions = {a["id"]: a for a in issue["protocol_assessment"]["assumptions"]}
        updates = []
        for answer in answers:
            if not isinstance(answer, dict) or set(answer) != {
                "id",
                "answer",
                "source_note",
                "expected_revision",
            }:
                raise ValueError("业务回答字段无效")
            if not isinstance(answer["id"], str) or answer["id"] not in assumptions:
                raise ValueError("业务前提不属于当前问题")
            updates.append({**answer, "assumption": assumptions[answer["id"]]})
        saved = self.feedback.user_config_store.save_protocol_answers(updates)
        return {
            "success": True,
            "revalidation_required": True,
            "affected_subject_keys": sorted(saved),
            "business_review": self.business_review(issue, report_id, key),
        }

    def offline_report(self) -> bytes:
        _, report_id, issues, views, ambiguous = self.catalog()
        if ambiguous:
            raise ValueError("报告中存在身份歧义，请刷新或重新生成报告后导出")
        if len(issues) > MAX_IMPORT_DOCUMENTS:
            raise ValueError("报告超过 10000 条，无法生成可回写离线包")
        manifest = {
            "schema_version": "zscope.offline-report.v1",
            "report_id": report_id,
            "views": views,
            "issues": [{"issue_id": key, "path": f"issues/{key}.md"} for key in issues],
        }
        page = (STATIC / "offline_template.html").read_text(encoding="utf-8")
        page = page.replace(
            "__ZSCOPE_MANIFEST__", json.dumps(manifest, ensure_ascii=False).replace("<", "\\u003c")
        )
        licenses = {
            name: (STATIC / "vendor" / name).read_text(encoding="utf-8")
            for name in (
                "markdown-it.LICENSE",
                "js-yaml.LICENSE",
                "fflate.LICENSE",
                "prism.LICENSE",
            )
        }
        page = page.replace(
            "__ZSCOPE_LICENSES__", json.dumps(licenses, ensure_ascii=False).replace("<", "\\u003c")
        )
        for name in ("prism.css", "report_view.css"):
            path = STATIC / ("vendor" if name == "prism.css" else "") / name
            page = page.replace(f"__ASSET_{name}__", path.read_text(encoding="utf-8"))
        for name in (
            "markdown-it.js",
            "js-yaml.js",
            "fflate.js",
            "prism.js",
            "prism-c.js",
            "prism-cpp.js",
            "prism-java.js",
            "report_view.js",
            "offline_review.js",
        ):
            path = (
                STATIC
                / ("" if name in {"report_view.js", "offline_review.js"} else "vendor")
                / name
            )
            page = page.replace(
                f"__ASSET_{name}__",
                path.read_text(encoding="utf-8").replace("</script", "<\\/script"),
            )
        output = io.BytesIO()
        total_bytes = 0
        with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("zscope-report/index.html", page.encode("utf-8"))
            for key, issue in issues.items():
                document = build_document(issue, report_id, snippet_reader=self._snippet)
                encoded = document.encode("utf-8")
                if len(encoded) > MAX_DOCUMENT_BYTES:
                    raise ValueError("单条报告超过 16 MiB，无法生成可回写离线包")
                total_bytes += len(encoded)
                if total_bytes > MAX_IMPORT_BYTES:
                    raise ValueError("Markdown 总大小超过 128 MiB，无法生成可回写离线包")
                archive.writestr(f"zscope-report/issues/{key}.md", encoded)
        return output.getvalue()

    def import_reviews(self, payload: Any, *, resolve: bool = False) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise ValueError("导入参数必须为对象")
        documents = payload.get("documents")
        if (
            not isinstance(documents, list)
            or not documents
            or len(documents) > MAX_IMPORT_DOCUMENTS
        ):
            raise ValueError("请选择 1–10000 个 Markdown 报告文件")
        if (
            sum(
                len(str(doc.get("content", "")).encode("utf-8"))
                for doc in documents
                if isinstance(doc, dict)
            )
            > MAX_IMPORT_BYTES
        ):
            raise ValueError("导入内容超过 128 MiB")
        parsed: list[dict[str, Any] | None] = []
        results: list[dict[str, Any]] = []
        counts: dict[str, int] = {}
        occurrences: dict[str, list[int]] = {}
        for index, document in enumerate(documents):
            result: dict[str, Any] = {"index": index}
            results.append(result)
            try:
                if not isinstance(document, dict) or not safe_document_path(
                    str(document.get("path", ""))
                ):
                    raise ValueError("仅支持安全相对路径下的 .md；旧 HTML 请重新导出")
                content = document.get("content", "")
                if not isinstance(content, str):
                    raise ValueError("Markdown 内容必须为文本")
                data = parse_document(content)
                parsed.append(data)
                key = data["metadata"]["issue_id"]
                result["issue_id"] = key
                occurrences.setdefault(key, []).append(index)
            except (ValueError, TypeError) as exc:
                parsed.append(None)
                result.update(status="invalid", message=str(exc))
        # Serialize optimistic review imports against concurrent report updates, reading
        # after parsing the entire import so disk changes made during a large parse are seen.
        lock = getattr(self.feedback, "_report_cache_lock", None) or nullcontext()
        with lock:
            invalidate = getattr(self.feedback, "invalidate_report_cache", None)
            if callable(invalidate):
                invalidate()
            else:
                self.feedback._report_cache_key = None
            _, report_id, issues, _, ambiguous = self.catalog()
            updates = []
            for index, parsed_document in enumerate(parsed):
                if parsed_document is None:
                    continue
                data = parsed_document
                result = results[index]
                meta = data["metadata"]
                key = meta["issue_id"]
                if not data["user_rebuttal"]:
                    result.update(status="skipped_empty", message="本次人工说明为空，未更新")
                    continue
                if len(occurrences[key]) > 1:
                    result.update(
                        status="invalid", message="同一批次包含重复 issue，请只保留一个复核版本"
                    )
                    continue
                if meta["report_id"] != report_id or key not in issues or key in ambiguous:
                    result.update(status="unmatched", message="报告或 issue 身份不匹配，无法自动回写")
                    continue
                current = issues[key]
                desired = {
                    "validation_status": meta["validation_status"],
                    "user_rebuttal": data["user_rebuttal"],
                }
                if review_state(current) == desired:
                    result.update(status="unchanged", message="相同复核已存在，未重复写入")
                    continue
                expected = (
                    documents[index].get("expected_revision") if resolve else meta["base_revision"]
                )
                revision = review_revision(current)
                if not expected or expected != revision:
                    result.update(
                        status="conflict",
                        message="线上结果或证据已变化",
                        expected_revision=revision,
                        baseline={
                            "validation_status": meta["base_status"],
                            "user_rebuttal": meta["base_user_rebuttal"],
                        },
                        current=review_state(current),
                        incoming=desired,
                        context_changed=meta["base_context"] != context_revision(current),
                        validation_reasoning=str(current.get("validation_reasoning") or ""),
                    )
                    continue
                update = copy.deepcopy(current)
                update.update(desired)
                updates.append(update)
                result.update(status="updated", message="已回写本次人工复核")
            persistence = None
            if updates:
                # Only server-owned findings reach the existing report/snapshot/baseline pipeline.
                persistence = self.feedback.save_validation_feedback(
                    updates, save_scope="offline_import"
                )
        for result in results:
            counts[result["status"]] = counts.get(result["status"], 0) + 1
        return {"success": True, "results": results, "counts": counts, "persistence": persistence}
