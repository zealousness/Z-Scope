"""Human review operations bound to one project's report, baselines and memory store."""

from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path

from ..common.issue_identity import issue_build_context_id
from ..framework.llm_client import LLMClient
from ..reporting.issue_markdown import issue_identity, scoped_issue_id
from ..reporting.views import (
    build_suppressed_view,
    findings_for_view,
    group_by_severity,
    report_view_summary,
)
from ..review_memory.identity import stable_id, utc_now
from ..review_memory.lifecycle import qualify_and_activate
from ..review_memory.quality import evaluate_rebuttal_quality, refine_rebuttal_with_llm
from ..wiki.store.revision_store import resolve_project_state_root
from .review_reports import report_identity


class ReviewMemoryService:
    def __init__(self, feedback, config, wiki, semantics):
        self.wiki = wiki
        self.semantics = semantics
        self.feedback = feedback
        self.config = config
        self.settings = feedback.project_config.review_memory
        self.store = feedback.review_memory_store

    def _finding(self, report, data, views):
        if data.get("report_id") != report_identity(report, self.feedback.report_filename):
            raise ValueError("报告已变化，请刷新")
        build = data.get("build_context_id")
        if not isinstance(build, str):
            raise ValueError("缺少构建身份")
        key = data.get("issue_id")
        identifiers = (key, scoped_issue_id(key, build))
        for view in views:
            found = [
                item
                for item in findings_for_view(report, view)
                if issue_identity(item) in identifiers
                and (issue_build_context_id(item) or "") == build
            ]
            if len(found) == 1:
                return found[0]
            if found:
                raise ValueError("问题身份有歧义")
        raise KeyError("当前工程和构建中没有该问题")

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
        records = self.store.list_records() if self.store else []
        return {
            "pending_count": sum(
                r["status"] in {"local_only", "needs_clarification", "proposal_failed"}
                for r in records
            ),
            "conflict_count": sum(r["status"] == "conflict_warning" for r in records),
        }

    def overview(self):
        badges = self.badges()
        patterns = self.store.list_proposals() if self.store else []
        report = self.feedback.load_report()
        views = report_view_summary(report)
        return {
            **badges,
            "mode": self.settings.mode,
            "pattern_count": len(patterns),
            "language": self.feedback.project_config.language,
            "promotion_count": sum(
                (p.get("promotion_suggestion") or {}).get("target")
                in {"wiki_constraint", "project_semantics"}
                for p in patterns
            ),
            "suppressed_count": views.get("suppressed", {}).get("issue_count", 0),
            "overturn_count": sum(
                bool(i.get("overturned")) for i in findings_for_view(report, "with_needs_review")
            ),
        }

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
            current_report = self.feedback.load_report()
            original = record["finding"]
            if any(
                issue_identity(row) == issue_identity(original)
                and issue_build_context_id(row) == issue_build_context_id(original)
                and row.get("validation_status") == "rejected"
                and row.get("user_rebuttal") == record["user_rebuttal"]
                for row in findings_for_view(current_report, "with_needs_review")
            ):
                updated = deepcopy(current_report)
                self.feedback.apply_validation_updates(
                    updated, [new["finding"]], strict_identity=True
                )
                self.feedback.save_report(updated)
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
            report = deepcopy(self.feedback.load_report())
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
            client = LLMClient.from_profile(self.config, "default")
            try:
                return refine_rebuttal_with_llm(finding, text, client)
            finally:
                client.close()
        if method == "POST" and route == ["overturn"]:
            return self.overturn(data)
        if not self.store:
            raise ValueError("误报记忆不可用，请检查当前项目配置")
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
            rows = []
            for row in baselines.list_false_positive_baselines() if baselines else []:
                finding = json.loads(row["issue_json"])
                rows.append(
                    dict(
                        dedup_key=row["dedup_key"],
                        updated_at=row["updated_at"],
                        build_context_id=issue_build_context_id(finding) or "",
                        function=finding.get("function"),
                        location=finding.get("location"),
                        user_rebuttal=finding.get("user_rebuttal"),
                    )
                )
            return {"baselines": rows}
        if method == "DELETE" and len(route) == 2 and route[0] == "baselines":
            row = baselines.get_finding_baseline(route[1]) if baselines else None
            if not row or row["status"] not in {"false_positive", "suppressed"}:
                raise KeyError("基线不存在")
            finding = json.loads(row["issue_json"])
            if data.get("build_context_id") != (issue_build_context_id(finding) or ""):
                raise ValueError("基线构建身份已变化")
            return self.store.record_overturn(
                dict(finding, dedup_key=route[1]),
                pattern_id=None,
                new_status="needs_review",
                reason="人工移除同点基线",
            )
        raise KeyError("未知误报记忆接口")
