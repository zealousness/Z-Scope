"""Human review operations bound to one project's report, baselines and memory store."""

from __future__ import annotations

import json
from pathlib import Path

from ..common.issue_identity import issue_build_context_id
from ..framework.llm_client import LLMClient
from ..reporting.indexed_report import ReportRowReader, _IndexedList
from ..reporting.issue_markdown import issue_identity, scoped_issue_id
from ..reporting.views import (
    build_suppressed_view,
    findings_for_view,
    iter_findings_for_view,
    group_by_severity,
    report_view_summary,
)
from ..review_memory.identity import stable_id, utc_now
from ..review_memory.lifecycle import qualify_and_activate
from ..review_memory.quality import evaluate_rebuttal_quality, refine_rebuttal_with_llm
from ..wiki.store.revision_store import resolve_project_state_root
from .review_reports import report_identity

_PENDING = ("local_only", "needs_clarification", "proposal_failed")
_PAGE_SIZE = 30
_INDEXED_FINDING_VIEWS = ("with_needs_review", "default", "suppressed")


class ReviewMemoryService:
    def __init__(self, feedback, config, wiki, semantics):
        self.wiki = wiki
        self.semantics = semantics
        self.feedback = feedback
        self.config = config
        self.settings = feedback.project_config.review_memory
        self.store = feedback.review_memory_store

    def _ref_cache(self):
        getter = getattr(self.feedback, "_ref_identities_cache", None)
        return getter() if callable(getter) else None

    def _build_finding_index(self, report):
        report_views = report.get("report_views")
        if not isinstance(report_views, dict):
            return {}
        ref_cache = self._ref_cache()
        index = {}
        for view in _INDEXED_FINDING_VIEWS:
            section = report_views.get(view)
            raw_rows = section.get("issues") if isinstance(section, dict) else None
            if not isinstance(raw_rows, list):
                continue
            view_map = {}
            if isinstance(raw_rows, _IndexedList) and raw_rows._cache is None:
                loaded = raw_rows._loaded
                decoder = raw_rows._decoder
                for idx, elem in enumerate(raw_rows._body):
                    pair = None
                    if idx in loaded:
                        row = loaded[idx]
                        if not isinstance(row, dict):
                            continue
                        ref_key = (
                            getattr(row, "_ref_key", None)
                            if not getattr(row, "_dirty", True)
                            else None
                        )
                        if ref_key is not None and ref_cache is not None and ref_key in ref_cache:
                            pair = ref_cache[ref_key]
                        else:
                            pair = (issue_identity(row), issue_build_context_id(row) or "")
                            if ref_key is not None and ref_cache is not None:
                                ref_cache[ref_key] = pair
                    elif (
                        isinstance(elem, list)
                        and len(elem) == 2
                        and elem[0] == "ref"
                        and isinstance(elem[1], str)
                    ):
                        uid = elem[1]
                        if ref_cache is not None and uid in ref_cache:
                            pair = ref_cache[uid]
                        else:
                            row = decoder.decode(elem)
                            if not isinstance(row, dict):
                                continue
                            pair = (issue_identity(row), issue_build_context_id(row) or "")
                            if ref_cache is not None:
                                ref_cache[uid] = pair
                    else:
                        row = decoder.decode(elem)
                        if not isinstance(row, dict):
                            continue
                        pair = (issue_identity(row), issue_build_context_id(row) or "")
                    view_map[pair] = None if pair in view_map else idx
            else:
                for idx, row in enumerate(raw_rows):
                    if not isinstance(row, dict):
                        continue
                    ref_key = (
                        getattr(row, "_ref_key", None)
                        if not getattr(row, "_dirty", True)
                        else None
                    )
                    if ref_key is not None and ref_cache is not None and ref_key in ref_cache:
                        pair = ref_cache[ref_key]
                    else:
                        pair = (issue_identity(row), issue_build_context_id(row) or "")
                        if ref_key is not None and ref_cache is not None:
                            ref_cache[ref_key] = pair
                    view_map[pair] = None if pair in view_map else idx
            index[view] = view_map
        return index

    def _find_in_view(self, report, view, identifiers, build):
        report_views = report.get("report_views")
        section = report_views.get(view) if isinstance(report_views, dict) else None
        raw_rows = section.get("issues") if isinstance(section, dict) else None
        if isinstance(raw_rows, _IndexedList) and raw_rows._cache is None:
            ref_cache = self._ref_cache()
            loaded = raw_rows._loaded
            decoder = raw_rows._decoder
            wanted = set(identifiers)
            found = []
            for idx, elem in enumerate(raw_rows._body):
                if idx in loaded:
                    item = loaded[idx]
                    if (
                        isinstance(item, dict)
                        and issue_identity(item) in wanted
                        and (issue_build_context_id(item) or "") == build
                    ):
                        found.append(item)
                elif (
                    isinstance(elem, list)
                    and len(elem) == 2
                    and elem[0] == "ref"
                    and isinstance(elem[1], str)
                ):
                    uid = elem[1]
                    pair = ref_cache.get(uid) if ref_cache is not None else None
                    if pair is None:
                        decoded = decoder.decode(elem)
                        if not isinstance(decoded, dict):
                            continue
                        pair = (issue_identity(decoded), issue_build_context_id(decoded) or "")
                        if ref_cache is not None:
                            ref_cache[uid] = pair
                    if pair[0] in wanted and pair[1] == build:
                        found.append(raw_rows[idx])
                else:
                    decoded = decoder.decode(elem)
                    if (
                        isinstance(decoded, dict)
                        and issue_identity(decoded) in wanted
                        and (issue_build_context_id(decoded) or "") == build
                    ):
                        found.append(raw_rows[idx])
            return found
        return [
            item
            for item in findings_for_view(report, view)
            if issue_identity(item) in identifiers
            and (issue_build_context_id(item) or "") == build
        ]

    def _finding(self, report, data, views):
        if data.get("report_id") != report_identity(report, self.feedback.report_filename):
            raise ValueError("报告已变化，请刷新")
        build = data.get("build_context_id")
        if not isinstance(build, str):
            raise ValueError("缺少构建身份")
        key = data.get("issue_id")
        identifiers = tuple(dict.fromkeys((key, scoped_issue_id(key, build))))
        cached_report = getattr(self.feedback, "_report_cache", None)
        if report is cached_report and hasattr(self.feedback, "cached_report_value"):
            finding_index = self.feedback.cached_report_value(
                "review_memory:finding_index", self._build_finding_index
            )
            if isinstance(finding_index, dict):
                report_views = report.get("report_views")
                for view in views:
                    if view in finding_index and isinstance(report_views, dict):
                        view_map = finding_index[view]
                        matched_indices = set()
                        for ident in identifiers:
                            pair = (ident, build)
                            if pair in view_map:
                                idx = view_map[pair]
                                if idx is None:
                                    raise ValueError("问题身份有歧义")
                                matched_indices.add(idx)
                        if len(matched_indices) == 1:
                            idx = next(iter(matched_indices))
                            raw_rows = report_views[view]["issues"]
                            reader = ReportRowReader()
                            if (
                                isinstance(raw_rows, _IndexedList)
                                and raw_rows._cache is None
                                and idx not in raw_rows._loaded
                            ):
                                return reader.read(raw_rows._decoder.decode(raw_rows._body[idx]))
                            return reader.read(raw_rows[idx])
                        if matched_indices:
                            raise ValueError("问题身份有歧义")
                        continue
                    found = self._find_in_view(report, view, identifiers, build)
                    if len(found) == 1:
                        return found[0]
                    if found:
                        raise ValueError("问题身份有歧义")
                raise KeyError("当前工程和构建中没有该问题")
        for view in views:
            found = self._find_in_view(report, view, identifiers, build)
            if len(found) == 1:
                return found[0]
            if found:
                raise ValueError("问题身份有歧义")
        raise KeyError("当前工程和构建中没有该问题")

    def _has_matching_rejected_row(self, report, identity, build, expected_rebuttal):
        report_views = report.get("report_views")
        section = report_views.get("with_needs_review") if isinstance(report_views, dict) else None
        raw_rows = section.get("issues") if isinstance(section, dict) else None
        if isinstance(raw_rows, _IndexedList) and raw_rows._cache is None:
            ref_cache = self._ref_cache()
            loaded = raw_rows._loaded
            decoder = raw_rows._decoder
            reader = ReportRowReader()
            for idx, elem in enumerate(raw_rows._body):
                row = None
                if idx in loaded:
                    row = loaded[idx]
                    if not isinstance(row, dict):
                        continue
                    if (
                        issue_identity(row) == identity
                        and issue_build_context_id(row) == build
                        and row.get("validation_status") == "rejected"
                        and row.get("user_rebuttal") == expected_rebuttal
                    ):
                        return True
                    continue
                if (
                    isinstance(elem, list)
                    and len(elem) == 2
                    and elem[0] == "ref"
                    and isinstance(elem[1], str)
                ):
                    uid = elem[1]
                    pair = ref_cache.get(uid) if ref_cache is not None else None
                    if pair is not None and pair != (identity, build):
                        continue
                    decoded = decoder.decode(elem)
                    if not isinstance(decoded, dict):
                        continue
                    if pair is None:
                        pair = (issue_identity(decoded), issue_build_context_id(decoded) or "")
                        if ref_cache is not None:
                            ref_cache[uid] = pair
                        if pair != (identity, build):
                            continue
                    row = reader.read(decoded)
                else:
                    decoded = decoder.decode(elem)
                    if not isinstance(decoded, dict):
                        continue
                    if issue_identity(decoded) != identity or issue_build_context_id(decoded) != build:
                        continue
                    row = reader.read(decoded)
                if (
                    row.get("validation_status") == "rejected"
                    and row.get("user_rebuttal") == expected_rebuttal
                ):
                    return True
            return False
        return any(
            issue_identity(row) == identity
            and issue_build_context_id(row) == build
            and row.get("validation_status") == "rejected"
            and row.get("user_rebuttal") == expected_rebuttal
            for row in iter_findings_for_view(report, "with_needs_review")
        )

    def promote(self, key, data):
        from ..config.semantics_workflow import project_activity

        if set(data) - {"target", "destination", "suggestion_version"}:
            raise ValueError("升级请求只接受目标、用途及建议版本")
        with project_activity(self.semantics.root):
            pattern = self.store.get_proposal(key)
            if not pattern:
                raise KeyError(key)
            suggestion = pattern.get("promotion_suggestion") or {}
            target = data.get("target")
            if (
                target not in ("wiki_constraint", "project_semantics")
                or suggestion.get("target") != target
            ):
                raise ValueError("升级目标与当前建议不符")
            version = self._suggestion_version(pattern)
            if data.get("suggestion_version", version) != version:
                raise ValueError("升级建议已更新，请重新审阅")
            dest = data.get("destination", target)
            if dest != target and not (target == "wiki_constraint" and dest == "project_brief"):
                raise ValueError("无效升级用途")
            if (
                pattern["status"] not in {"advisory", "proposed", "semantic_only"}
                or pattern.get("rebuttal_quality") != "actionable"
            ):
                raise ValueError("升级需要当前可用且质检通过的建议")
            if target == "project_semantics" and self.feedback.project_config.language != "c_cpp":
                raise ValueError("仅 C/C++ 工程可升级为项目原语")
            previous = self.store.promotions(key).get(key, {}).get(dest)
            if previous:
                if previous["suggestion_version"] != version:
                    raise ValueError("已有升级记录，请在目标页面审阅更新后的建议")
                return {**previous, "already_promoted": True}
            result = (
                self.wiki.promote_pattern(pattern, dest)
                if target == "wiki_constraint"
                else self.semantics.propose_review_pattern(pattern)
            )
            task = result.pop("task", None)
            receipt = {
                "suggestion_version": version,
                "target": target,
                "destination": dest,
                "promoted_at": utc_now(),
                **result,
            }
            if task:
                receipt["task_id"] = task["task_id"]
            self.store.record_promotion(key, dest, receipt)
            return {**receipt, "task": task} if task else receipt

    @staticmethod
    def _suggestion_version(pattern):
        return stable_id(
            "suggestion",
            {
                key: pattern.get(key)
                for key in (
                    "promotion_suggestion",
                    "required_checks",
                    "counter_conditions",
                    "candidate_snapshot",
                )
            },
        )

    def badges(self):
        """The sidebar only depends on review records, even before a report exists."""
        if self.settings.mode != "off" and self.store is None:
            raise ValueError("误报记忆状态库不可用，请检查工程目录")
        counts = self.store.record_status_counts() if self.store else {}
        return {
            "pending_count": sum(counts.get(status, 0) for status in _PENDING),
            "conflict_count": counts.get("conflict_warning", 0),
        }

    def summary(self):
        return {
            **self.badges(),
            "mode": self.settings.mode,
            "language": self.feedback.project_config.language,
        }

    @staticmethod
    def _report_counts(report):
        return {
            "suppressed_count": report_view_summary(report)
            .get("suppressed", {})
            .get("issue_count", 0),
            "overturn_count": sum(
                bool(i.get("overturned"))
                for i in iter_findings_for_view(report, "with_needs_review")
            ),
        }

    def report_counts(self):
        return self.feedback.cached_report_value("review_memory:counts", self._report_counts)

    def overview(self):
        patterns, suggestions = self.store.proposal_counts() if self.store else (0, 0)
        return {
            **self.summary(),
            **self.report_counts(),
            "pattern_count": patterns,
            "promotion_count": suggestions,
        }

    def _baseline_rows(self, *, offset=0, limit=None):
        store = self.feedback.user_config_store
        if not store:
            return []
        rows = []
        for row in store.list_false_positive_baselines(offset=offset, limit=limit):
            finding = json.loads(row["issue_json"])
            rows.append(
                {
                    "dedup_key": row["dedup_key"],
                    "updated_at": row["updated_at"],
                    "build_context_id": issue_build_context_id(finding) or "",
                    "function": finding.get("function"),
                    "location": finding.get("location"),
                    "user_rebuttal": finding.get("user_rebuttal"),
                }
            )
        return rows

    def _dashboard_page(self, section, offset):
        if not 0 <= offset <= 2**31 - 1:
            raise ValueError("无效的记录位置")
        if section in {"patterns", "suggestions"}:
            return self._proposal_page(section == "suggestions", offset)
        if section == "baselines":
            rows = self._baseline_rows(offset=offset, limit=_PAGE_SIZE + 1)
        elif section in {"pending", "conflicts"}:
            statuses = _PENDING if section == "pending" else ("conflict_warning",)
            rows = self.store.record_page(statuses, offset, _PAGE_SIZE + 1)
            for row in rows:
                finding = row.get("finding") or {}
                row["finding"] = {k: finding.get(k) for k in ("title", "function", "location")}
            rows = [
                {
                    key: row[key]
                    for key in (
                        "review_id",
                        "status",
                        "finding",
                        "user_rebuttal",
                        "code_contradiction",
                        "clarification_questions",
                        "quality_warnings",
                    )
                    if key in row
                }
                for row in rows
            ]
        else:
            raise ValueError("未知的记录分类")
        return {"rows": rows[:_PAGE_SIZE], "more": len(rows) > _PAGE_SIZE}

    def _proposal_page(self, suggestions, offset):
        patterns, total = self.store.proposal_page(offset, _PAGE_SIZE + 1, suggestions=suggestions)
        page = patterns[:_PAGE_SIZE]
        fields = ("pattern_id", "status", "required_checks")
        if suggestions:
            fields += ("counter_conditions", "promotion_suggestion", "rebuttal_quality")
            receipts = self.store.promotions(page_ids=tuple(p["pattern_id"] for p in page))
        else:
            fields += ("false_positive_reason",)
        items = []
        for pattern in page:
            item = {key: pattern[key] for key in fields if key in pattern}
            if suggestions:
                item["suggestion_version"] = self._suggestion_version(pattern)
                item["promotions"] = receipts.get(pattern["pattern_id"], {})
            items.append(item)
        return {"rows": items, "more": len(patterns) > _PAGE_SIZE, "total": total}

    def clarify(self, key, text):
        with self.feedback._report_cache_lock:
            record = self.store.get_record(key)
            if not record:
                raise KeyError("记录不存在")
            quality = evaluate_rebuttal_quality(text, record["finding"])
            if quality["tier"] != "ok":
                return {"saved": False, **quality}
            if record["status"] not in {
                "local_only",
                "conflict_warning",
                "proposal_failed",
                "needs_clarification",
            }:
                raise ValueError("该记录已处理，请刷新")
            new_id = stable_id("review", {"parent": key, "rebuttal": text})
            # Preserve the original review event, including its source snapshot and reason.
            new = {
                k: v
                for k, v in record.items()
                if k
                not in {
                    "clarification_questions",
                    "code_contradiction",
                    "promotion_suggestion",
                    "quality_warnings",
                    "extraction_error",
                    "pattern_id",
                }
            }
            new.update(
                review_id=new_id,
                clarifies_review_id=key,
                user_rebuttal=text,
                created_at=utc_now(),
                status="pending_extraction",
                rebuttal_quality="pending_audit",
                finding=dict(record["finding"], user_rebuttal=text),
            )
            if not self.store.get_record(new_id):
                self.store.save_record(new)
            job = self.store.create_extraction_job([new_id])
            current_report = self.feedback.report_for_edit()
            original = record["finding"]
            identity = issue_identity(original)
            build = issue_build_context_id(original)
            if self._has_matching_rejected_row(
                current_report, identity, build, record["user_rebuttal"]
            ):
                self.feedback.apply_validation_updates(
                    current_report, [new["finding"]], strict_identity=True
                )
                previous_preserve = getattr(self.feedback, "_preserve_structure_on_save", False)
                self.feedback._preserve_structure_on_save = True
                try:
                    self.feedback.save_report(current_report)
                finally:
                    self.feedback._preserve_structure_on_save = previous_preserve
            self.store.update_record(dict(record, status="superseded", superseded_by=new_id))
            baselines = self.feedback.user_config_store
            if baselines:
                row = baselines.get_finding_baseline_for_issue(record["finding"])
                if (
                    row
                    and row["status"] == "false_positive"
                    and row["user_rebuttal"] == record["user_rebuttal"]
                ):
                    baseline = json.loads(row["issue_json"])
                    baselines.upsert_finding_baseline(
                        row["dedup_key"],
                        row["status"],
                        dict(
                            baseline,
                            user_rebuttal=text,
                            rebuttal_quality="pending_audit",
                            quality_warnings=[],
                        ),
                    )
            return {"saved": True, "review_id": new_id, "job": job}

    def overturn(self, data):
        with self.feedback._report_cache_lock:
            report = self.feedback.report_for_edit()
            item = self._finding(report, data, ["suppressed"])
            # Pattern and suppression level come only from the authoritative report.
            metadata = item.get("suppression_metadata") or {}
            reason = data.get("reason") or "人工恢复到待复核"
            if not isinstance(reason, str) or len(reason) > 4000:
                raise ValueError("恢复理由过长")
            views = report["report_views"]
            remaining = [i for i in views["suppressed"]["issues"] if i is not item]
            inclusive = views["with_needs_review"]
            restored = dict(
                item,
                validation_status="needs_review",
                validation_source="human",
                candidate_disposition="needs_review",
                finding_kind="needs_review",
                overturned=True,
                overturn_reason=reason,
            )
            restored.pop("rejection_source", None)
            restored["prior_suppression"] = restored.pop("suppression_metadata", {})
            items = inclusive["issues"]
            items.append(restored)
            inclusive.update(issue_count=len(items), issues_by_severity=group_by_severity(items))
            for count in ("included_needs_review_count", "independent_needs_review_count"):
                inclusive[count] = int(inclusive.get(count, 0)) + 1
            views["suppressed"] = build_suppressed_view(remaining)
            report.update(
                issues_with_needs_review=items,
                issues_by_severity_with_needs_review=inclusive["issues_by_severity"],
            )
            report.setdefault("metadata", {})["report_view_summary"] = report_view_summary(report)
            store = self.store
            if store is None:
                # Existing reports and same-site baselines can outlive activation.
                from ..review_memory.store import ReviewMemoryStore

                store = ReviewMemoryStore(
                    self.feedback.project_config.project_root,
                    self.settings.state_dir,
                    baseline_store=self.feedback.user_config_store,
                )
            result = store.record_overturn(
                item,
                pattern_id=metadata.get("pattern_id"),
                new_status="needs_review",
                reason=reason,
            )
            self.feedback.save_report(report)
            return {**result, "view": "with_needs_review", "issue_id": issue_identity(restored)}

    def handle(self, method, route, data):
        root = Path(self.feedback.project_config.project_root)
        resolve_project_state_root(root, Path(self.feedback.report_filename).relative_to(root))
        if self.feedback.user_config_store:
            resolve_project_state_root(
                root, self.feedback.user_config_store.db_path.relative_to(root)
            )
        if method == "GET" and route == ["badges"]:
            return self.badges()
        if method == "GET" and route == ["summary"]:
            return self.summary()
        if method == "GET" and route == ["report_counts"]:
            return self.report_counts()
        if method == "GET" and route == ["overview"]:
            return self.overview()
        if method == "POST" and route in (["evaluate_rebuttal"], ["refine_rebuttal"]):
            finding = self._finding(
                self.feedback.load_report(), data, ["with_needs_review", "default", "suppressed"]
            )
            text = data.get("draft", data.get("rebuttal", ""))
            if not isinstance(text, str) or len(text) > 10000:
                raise ValueError("理由须为不超过 10000 字的文本")
            if route == ["evaluate_rebuttal"]:
                return evaluate_rebuttal_quality(text, finding)
            if not self.config or not self.settings.llm_enabled:
                raise ValueError("请先配置并启用模型")
            from ..config.config import resolve_llm_profile_ref

            profile = resolve_llm_profile_ref(self.config, "review_memory")
            client = LLMClient.from_profile(self.config, profile)
            try:
                return refine_rebuttal_with_llm(finding, text, client)
            finally:
                client.close()
        if method == "POST" and route == ["overturn"]:
            return self.overturn(data)
        if not self.store:
            raise ValueError("误报记忆不可用，请检查当前项目配置")
        if method == "GET" and len(route) == 3 and route[0] == "dashboard":
            return self._dashboard_page(route[1], int(route[2]))
        if method == "GET" and route == ["records"]:
            return {"records": self.store.list_records(status=data.get("status"))}
        if method == "GET" and route == ["patterns"]:
            receipts = self.store.promotions()
            return {"patterns": [dict(p, promotions=receipts.get(p["pattern_id"], {}),
                                      suggestion_version=self._suggestion_version(p))
                                 for p in self.store.list_proposals()]}
        if method == "POST" and len(route) == 3 and route[0] == "patterns" and route[2] == "promote":
            return self.promote(route[1], data)
        if method == "POST" and len(route) == 3 and route[0] == "records" and route[2] == "clarify":
            text = data.get("rebuttal")
            if not isinstance(text, str) or len(text) > 10000:
                raise ValueError("请填写补充理由（最多 10000 字）")
            return self.clarify(route[1], text.strip())
        if method == "POST" and len(route) == 3 and route[0] == "patterns" and route[2] == "state":
            key = route[1]
            state = data.get("state")
            pattern = self.store.get_proposal(key)
            if not pattern:
                raise KeyError("模式不存在")
            if state == "enable":
                candidate = (
                    dict(pattern, status="proposed")
                    if pattern["status"] in {"disabled", "stale"}
                    else pattern
                )
                return self.store.save_proposal(
                    dict(qualify_and_activate(candidate), updated_at=utc_now())
                )
            if state not in {"disable", "stale"}:
                raise ValueError("未知模式操作")
            return self.store.set_proposal_status(
                key, "disabled" if state == "disable" else "stale"
            )
        baselines = self.feedback.user_config_store
        if method == "GET" and route == ["baselines"]:
            return {"baselines": self._baseline_rows()}
        if method == "DELETE" and len(route) == 2 and route[0] == "baselines":
            build = data.get("build_context_id")
            if not isinstance(build, str):
                raise ValueError("缺少构建身份")
            row = baselines.get_baseline_for_edit(route[1], build) if baselines else None
            if not row or row["status"] not in {"false_positive", "suppressed"}:
                raise KeyError("基线不存在")
            finding = json.loads(row["issue_json"])
            if build != (issue_build_context_id(finding) or ""):
                raise ValueError("基线构建身份已变化")
            return self.store.record_overturn(
                dict(finding, dedup_key=finding.get("dedup_key") or row["dedup_key"]),
                pattern_id=None,
                new_status="needs_review",
                reason="人工移除同点基线",
            )
        raise KeyError("未知误报记忆接口")
