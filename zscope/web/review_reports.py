"""Markdown report delivery and optimistic, per-issue offline review merging."""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
from contextlib import nullcontext
import copy
import io
import json
import secrets
import threading
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO, Callable, cast
from urllib.parse import urlencode
import zipfile

from ..reporting.indexed_report import ReportRowReader, _IndexedList
from ..reporting.issue_markdown import (
    MAX_DOCUMENT_BYTES,
    build_document,
    build_document_with_revision,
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
SNIPPET_CONTEXT = 6
SNIPPET_LINES = 200
VIEWS = ("default", "with_needs_review")


class PreparedDownloads:
    """Hand finished anonymous ZIPs to this project's native browser downloads."""

    def __init__(self, lifetime: float = 120.0) -> None:
        self._lock = threading.Lock()
        self._pending: dict[str, tuple[BinaryIO, int, int, threading.Timer]] = {}
        self._lifetime = lifetime

    def offer(self, stream: BinaryIO, length: int, parts: int) -> str | None:
        key = secrets.token_hex(24)
        timer = threading.Timer(self._lifetime, self._expire, (key,))
        timer.daemon = True
        with self._lock:
            # Concurrent exports beyond the two pending handoffs still use
            # the ordinary ZIP response, never evicting another tab's file.
            if len(self._pending) >= 2:
                return None
            timer.start()
            self._pending[key] = stream, length, parts, timer
        return key

    def claim(self, key: str) -> tuple[BinaryIO, int, int] | None:
        with self._lock:
            entry = self._pending.pop(key, None)
        if entry is None:
            return None
        stream, length, parts, timer = entry
        timer.cancel()
        return stream, length, parts

    def _expire(self, key: str) -> None:
        item = self.claim(key)
        if item:
            item[0].close()

    def close(self) -> None:
        with self._lock:
            entries = list(self._pending.values())
            self._pending.clear()
        for stream, _, _, timer in entries:
            timer.cancel()
            stream.close()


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


def live_detail_keys(key: str, build: str | None) -> frozenset[str]:
    """Include the legacy unscoped alias, preserving the partial identity boundary."""
    keys = {key}
    if build and key.startswith(PARTIAL_ID_PREFIX):
        keys.add(PARTIAL_ID_PREFIX + scoped_issue_id(key.removeprefix(PARTIAL_ID_PREFIX), build))
    return frozenset(keys)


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


class _IndexedKeyList(list):
    """Order-preserving list of issue keys with O(1) membership checks."""

    __slots__ = ("_keys",)

    def __init__(self, items: Iterable[str] = (), *, keys: set[str] | None = None) -> None:
        super().__init__(items)
        self._keys: set[str] = set(self) if keys is None else keys

    def append(self, item: str) -> None:
        super().append(item)
        self._keys.add(item)

    def __contains__(self, item: object) -> bool:
        return item in self._keys


class _CatalogIssues(Mapping[str, dict[str, Any]]):
    """Lazy issue mapping backed by report_views so saves can rebind in O(1)."""

    def __init__(
        self,
        report: dict[str, Any],
        locations: dict[str, tuple[str, int]],
    ) -> None:
        self._report = report
        self._locations = locations

    def __getitem__(self, key: str) -> dict[str, Any]:
        view, index = self._locations[key]
        return cast(dict[str, Any], self._report["report_views"][view]["issues"][index])

    def __iter__(self) -> Iterator[str]:
        return iter(self._locations)

    def __len__(self) -> int:
        return len(self._locations)

    def __contains__(self, key: object) -> bool:
        return key in self._locations

    def rebind(self, report: dict[str, Any]) -> _CatalogIssues:
        return _CatalogIssues(report, self._locations)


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
    ) -> tuple[dict[str, Any], str, Mapping[str, dict[str, Any]], dict[str, list[str]], set[str]]:
        def _build(
            report: dict[str, Any],
        ) -> tuple[dict[str, Any], str, Mapping[str, dict[str, Any]], dict[str, list[str]], set[str]]:
            report_id = report_identity(
                report, self.bound[1] if self.bound else self.feedback.report_filename
            )
            views: dict[str, list[str]] = {}
            ambiguous: set[str] = set()
            selected_views: tuple[str, ...] = VIEWS
            if include_suppressed or report.get("report_status") == "partial":
                selected_views = (*VIEWS, SUPPRESSED_REPORT_VIEW)
            report_views = report.get("report_views")
            explicit = isinstance(report_views, dict) and all(
                isinstance(report_views.get(v), dict)
                and isinstance(report_views[v].get("issues"), list)
                for v in VIEWS
            )
            ref_cache: dict[str, tuple[str, str]] | None = (
                self.feedback._ref_identities_cache()
                if hasattr(self.feedback, "_ref_identities_cache")
                else None
            )
            prefix = PARTIAL_ID_PREFIX if report.get("report_status") == "partial" else ""
            if explicit:
                assert isinstance(report_views, dict)
                locations: dict[str, tuple[str, int]] = {}
                first_refs: dict[str, str | None] = {}
                for view in selected_views:
                    views[view] = []
                    seen: set[str] = set()
                    section = report_views.get(view)
                    raw_rows = section.get("issues") if isinstance(section, dict) else None
                    if not isinstance(raw_rows, list):
                        continue
                    if isinstance(raw_rows, _IndexedList) and raw_rows._cache is None:
                        loaded = raw_rows._loaded
                        decoder = raw_rows._decoder
                        for idx, elem in enumerate(raw_rows._body):
                            ref_key: str | None = None
                            issue: Any = None
                            if idx in loaded:
                                issue = loaded[idx]
                                if not isinstance(issue, dict):
                                    continue
                                if not getattr(issue, "_dirty", True):
                                    ref_key = getattr(issue, "_ref_key", None)
                            elif (
                                isinstance(elem, list)
                                and len(elem) == 2
                                and elem[0] == "ref"
                                and isinstance(elem[1], str)
                            ):
                                ref_key = elem[1]
                            if ref_key is not None and ref_cache is not None and ref_key in ref_cache:
                                key = prefix + ref_cache[ref_key][0]
                            else:
                                if issue is None:
                                    issue = decoder.decode(elem)
                                    if not isinstance(issue, dict):
                                        continue
                                raw_id = issue_identity(issue)
                                if ref_key is not None and ref_cache is not None:
                                    ref_cache[ref_key] = (raw_id, issue_build_context_id(issue))
                                key = prefix + raw_id
                            if key in locations:
                                prev_ref = first_refs[key]
                                if ref_key is None or prev_ref is None or ref_key != prev_ref:
                                    prev_view, prev_idx = locations[key]
                                    prev_rows = report_views[prev_view]["issues"]
                                    if (
                                        isinstance(prev_rows, _IndexedList)
                                        and prev_rows._cache is None
                                        and prev_idx not in prev_rows._loaded
                                    ):
                                        existing = prev_rows._decoder.decode(
                                            prev_rows._body[prev_idx]
                                        )
                                    else:
                                        existing = prev_rows[prev_idx]
                                    current = (
                                        issue
                                        if issue is not None
                                        else decoder.decode(elem)
                                    )
                                    if not same_issue_revision(existing, current):
                                        ambiguous.add(key)
                            else:
                                locations[key] = (view, idx)
                                first_refs[key] = ref_key
                            if key not in seen:
                                seen.add(key)
                                views[view].append(key)
                    else:
                        for idx, issue in enumerate(raw_rows):
                            if not isinstance(issue, dict):
                                continue
                            ref_key = (
                                getattr(issue, "_ref_key", None)
                                if not getattr(issue, "_dirty", True)
                                else None
                            )
                            if ref_key is not None and ref_cache is not None and ref_key in ref_cache:
                                key = prefix + ref_cache[ref_key][0]
                            else:
                                raw_id = issue_identity(issue)
                                if ref_key is not None and ref_cache is not None:
                                    ref_cache[ref_key] = (raw_id, issue_build_context_id(issue))
                                key = prefix + raw_id
                            if key in locations:
                                prev_ref = first_refs[key]
                                if ref_key is None or prev_ref is None or ref_key != prev_ref:
                                    prev_view, prev_idx = locations[key]
                                    existing = report_views[prev_view]["issues"][prev_idx]
                                    if not same_issue_revision(existing, issue):
                                        ambiguous.add(key)
                            else:
                                locations[key] = (view, idx)
                                first_refs[key] = ref_key
                            if key not in seen:
                                seen.add(key)
                                views[view].append(key)
                    views[view] = _IndexedKeyList(views[view], keys=seen)
                return report, report_id, _CatalogIssues(report, locations), views, ambiguous

            issues: dict[str, dict[str, Any]] = {}
            for view in selected_views:
                views[view] = []
                seen = set()
                for issue in findings_for_view(report, view):
                    key = report_issue_identity(report, issue)
                    if key in issues and not same_issue_revision(issues[key], issue):
                        ambiguous.add(key)
                    issues.setdefault(key, issue)
                    if key not in seen:
                        seen.add(key)
                        views[view].append(key)
                views[view] = _IndexedKeyList(views[view], keys=seen)
            return report, report_id, issues, views, ambiguous

        if self.bound is not None:
            return _build(self.bound[0])
        cached = getattr(self.feedback, "cached_report_value", None)
        if callable(cached):
            return cast(
                tuple[dict[str, Any], str, Mapping[str, dict[str, Any]], dict[str, list[str]], set[str]],
                cached("review_detail_catalog" if include_suppressed else "review_catalog", _build),
            )
        return _build(self.feedback.load_report())

    def _snippet(self, location: dict[str, Any]) -> dict[str, Any] | None:
        if self.snippets is None:
            return None
        query = urlencode(
            {
                **location,
                "end": min(location["end"], location["start"] + SNIPPET_LINES - 1),
                "context": SNIPPET_CONTEXT,
            }
        )
        status, payload = self.snippets.snippet_payload(query)
        return payload if status == 200 and payload.get("success") else None

    def issue_report(
        self,
        key: str,
        *,
        build_context_id: str | None = None,
        view: str | None = None,
        with_details: bool = False,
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
        # The catalog is shared by all detail requests. Expanding evidence on
        # that cached wrapper would retain the contents of every opened row.
        issue = ReportRowReader().read(issues[key])
        markdown, revision = build_document_with_revision(
            issue, report_id, bound_issue_id=key, snippet_reader=self._snippet
        )
        result: dict[str, Any] = {
            "report_id": report_id,
            "issue_id": key,
            "build_context_id": issue_build_context_id(issue),
            "base_revision": revision,
            "markdown": markdown,
            "review": review_state(issue),
            "business_review": self.business_review(issue, report_id, key),
        }
        if report.get("report_status") == "partial" or key in views[SUPPRESSED_REPORT_VIEW]:
            result["business_review"]["available"] = False
        if with_details:
            from .services import DASHBOARD_ARRAY_FIELDS, ReportFeedbackService

            details = ReportFeedbackService._compact_issue(issue)
            result["details"] = {
                name: details[name]
                for name in (
                    *DASHBOARD_ARRAY_FIELDS,
                    "code_snippet",
                    "evidence_pack",
                    "related_needs_review_observations",
                    "related_needs_review_omitted",
                )
                if name in details
            }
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
        rows = reader([q["subject_key"] for q in questions]) if (questions and callable(reader)) else {}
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
        _, report_id, issues, _, ambiguous = self.catalog()
        key = payload["issue_id"]
        if (
            not isinstance(key, str)
            or key not in issues
            or key in ambiguous
            or payload["report_id"] != report_id
        ):
            raise ValueError("报告或问题已变化，请重新载入后核对")
        issue = ReportRowReader().read(issues[key])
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
        """Keep the single, directly importable ZIP contract for existing callers."""
        output = io.BytesIO()
        self.write_offline_report(output)
        return output.getvalue()

    @staticmethod
    def _offline_template() -> str:
        page = (STATIC / "offline_template.html").read_text(encoding="utf-8")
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
        return page

    def write_offline_report(
        self,
        output: BinaryIO,
        *,
        split: bool = False,
        progress: Callable[[int, int, int], None] | None = None,
    ) -> int:
        """Write complete Markdown documents once, then bind each reader to its own part."""
        report, report_id, issues, views, ambiguous = self.catalog()
        if report.get("report_status") == "partial":
            raise ValueError("实时结果只供查看，请等正式报告生成后再导出")
        if ambiguous:
            raise ValueError("报告中存在身份歧义，请刷新或重新生成报告后导出")
        if not split and len(issues) > MAX_IMPORT_DOCUMENTS:
            raise ValueError("报告超过 10000 条，请使用分册导出")
        if progress:
            progress(0, len(issues), 1)
        template = self._offline_template()
        source_reader = getattr(self.snippets, "export_reader", None)
        excerpts = (
            source_reader(context=SNIPPET_CONTEXT, max_lines=SNIPPET_LINES)
            if callable(source_reader)
            else nullcontext(self._snippet)
        )
        reader = ReportRowReader(read_ahead=True)
        # Leave room for review notes when the dashboard requests multiple parts.
        target = MAX_IMPORT_BYTES * 15 // 16 if split else MAX_IMPORT_BYTES
        parts: dict[str, list[str]] = {"zscope-report": []}
        folder = "zscope-report"
        size = 0
        with (
            excerpts as snippet,
            zipfile.ZipFile(
                output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=1
            ) as archive,
        ):
            for count, (key, issue) in enumerate(issues.items(), 1):
                encoded = build_document(
                    reader.read(issue), report_id, bound_issue_id=key, snippet_reader=snippet
                ).encode("utf-8")
                if len(encoded) > MAX_DOCUMENT_BYTES:
                    raise ValueError("单条报告超过 16 MiB，无法生成可回写离线包")
                if split and size and (
                    size + len(encoded) > target or len(parts[folder]) >= MAX_IMPORT_DOCUMENTS
                ):
                    folder = f"zscope-report-{len(parts) + 1:03d}"
                    parts[folder] = []
                    size = 0
                size += len(encoded)
                if size > MAX_IMPORT_BYTES:
                    raise ValueError("Markdown 总大小超过 128 MiB，无法生成可回写离线包")
                archive.writestr(f"{folder}/issues/{key}.md", encoded)
                parts[folder].append(key)
                if progress:
                    progress(count, len(issues), len(parts))

            # Preserve each view's own order with one pass per view, even
            # when large documents produce hundreds of separate volumes.
            part_views: dict[str, dict[str, list[str]]] = {
                name: {view: [] for view in views} for name in parts
            }
            by_id = {key: name for name, keys in parts.items() for key in keys}
            for view, order in views.items():
                for key in order:
                    part_views[by_id[key]][view].append(key)
            for number, (folder, keys) in enumerate(parts.items(), 1):
                manifest = {
                    "schema_version": "zscope.offline-report.v1",
                    "report_id": report_id,
                    "views": part_views[folder],
                    "issues": [{"issue_id": key, "path": f"issues/{key}.md"} for key in keys],
                    "part": number,
                    "parts": len(parts),
                }
                page = template.replace(
                    "__ZSCOPE_MANIFEST__",
                    json.dumps(manifest, ensure_ascii=False).replace("<", "\\u003c"),
                )
                archive.writestr(f"{folder}/index.html", page.encode("utf-8"))
        return len(parts)

    def import_reviews(
        self,
        payload: Any,
        *,
        resolve: bool = False,
        progress: Callable[[str, int, int], None] | None = None,
    ) -> dict[str, Any]:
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
            if progress:
                progress("parse", index, len(documents))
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
                data = parse_document(content, include_body=False)
                key = data["metadata"]["issue_id"]
                result["issue_id"] = key
                occurrences.setdefault(key, []).append(index)
                if not data["user_rebuttal"]:
                    result.update(status="skipped_empty", message="本次人工说明为空，未更新")
                    parsed.append(None)
                else:
                    parsed.append(data)
            except (ValueError, TypeError) as exc:
                parsed.append(None)
                result.update(status="invalid", message=str(exc))
        for index, entry in enumerate(parsed):
            if entry and len(occurrences[entry["metadata"]["issue_id"]]) > 1:
                results[index].update(
                    status="invalid", message="同一批次包含重复 issue，请只保留一个复核版本"
                )
                parsed[index] = None

        def response(persistence: Any = None) -> dict[str, Any]:
            for result in results:
                counts[result["status"]] = counts.get(result["status"], 0) + 1
            return {
                "success": True,
                "results": results,
                "counts": counts,
                "persistence": persistence,
            }

        if not any(parsed):
            return response()
        if progress:
            progress("load", 0, 0)
        # Serialize optimistic review imports against concurrent report updates, reading
        # after parsing the entire import so disk changes made during a large parse are seen.
        lock = getattr(self.feedback, "_report_cache_lock", None) or nullcontext()
        with lock:
            report = self.feedback.report_for_edit()
            working = ReportReviewService(
                self.feedback, bound=(report, self.feedback.report_filename)
            )
            _, report_id, issues, _, ambiguous = working.catalog()
            reader = ReportRowReader(read_ahead=True)
            updates = []
            for index, parsed_document in enumerate(parsed):
                if progress:
                    progress("compare", index, len(parsed))
                if parsed_document is None:
                    continue
                data = parsed_document
                result = results[index]
                meta = data["metadata"]
                key = meta["issue_id"]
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
                transient = reader.read(current)
                revision = review_revision(transient)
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
                        context_changed=meta["base_context"] != context_revision(transient),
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
                    updates, save_scope="offline_import", _prepared_report=report, progress=progress
                )
        return response(persistence)
