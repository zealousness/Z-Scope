"""Wiki management for one registered project. The client supplies IDs, never state paths."""

from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import threading
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import Any, Sequence
from uuid import uuid4

from ..framework.llm_client import LLMClient
from ..tools.contracts import page_result
from ..wiki.compiler import CompilerChunkTimeout, LLMWikiCompilerProvider, WikiCompiler, build_ingest_plan
from ..wiki.control import (
    ManifestCache,
    open_knowledge_service,
    read_knowledge_sources,
    wiki_status,
)
from ..wiki.ingestion.registry import DOC_KINDS, ImportRegistry
from ..wiki.maintenance import SourceDelta, WikiWriterLock, compare_manifests
from ..wiki.source_index import SourceIndex
from ..wiki.source_manifest import build_source_manifest
from ..wiki.store.revision_store import WikiStore, resolve_project_state_root, resolve_state_child
from .services import WikiControlService


def _conflict_rows(store: WikiStore, revision_id: str):
    for (raw,) in store.connection.execute(
        "SELECT constraint_json FROM constraints WHERE revision_id=? ORDER BY constraint_id",
        (revision_id,),
    ):
        row = json.loads(raw)
        if row.get("status") == "conflicted":
            yield row


def _conflict_count(store: WikiStore, revision_id: str) -> int:
    # The sidebar is present even on pages that never open the knowledge base.
    # Leave the full statements, provenance and conflict graph in SQLite.
    try:
        (count,) = store.connection.execute(
            "SELECT COUNT(*) FROM constraints WHERE revision_id=? "
            "AND json_extract(constraint_json, '$.status') = 'conflicted'",
            (revision_id,),
        ).fetchone()
        return int(count)
    except sqlite3.OperationalError as exc:
        if "no such function: json_extract" not in str(exc):
            raise
        return sum(1 for _ in _conflict_rows(store, revision_id))


def _conflict_groups(rows, sources):
    # Use the compiler's links, including one-way links, without merging distinct scopes.
    links = {key: set() for key in rows}
    for key, row in rows.items():
        for other in row.get("conflicts_with", ()):
            if other in rows:
                links[key].add(other)
                links[other].add(key)

    def location(item):
        refs = item["source_refs"]
        source = sources.get(refs[0], {}) if refs else {}
        return source.get("relative_path", ""), source.get("start_line", 0), item["constraint_id"]

    groups = []
    seen = set()
    for key, row in rows.items():
        if key in seen:
            continue
        items = []
        pending = {key}
        while pending:
            current = pending.pop()
            seen.add(current)
            pending.update(links[current] - seen)
            item = rows[current]
            items.append({field: item[field] for field in ("constraint_id", "statement", "source_refs")})
        items.sort(key=location)
        groups.append({"subject": row["subject"], "kind": row["kind"], "items": items})
    return sorted(groups, key=lambda group: (-len(group["items"]), group["kind"]))


class WikiService(WikiControlService):
    def __init__(self, path, project, config):
        super().__init__(path)
        self.root = Path(path).parent
        self.project = project
        self.config = config
        self.wiki = project.wiki
        self.registry = ImportRegistry(
            self.root,
            self.wiki.imports_dir,
            max_file_bytes=self.wiki.max_file_bytes,
            max_total_bytes=self.wiki.max_total_bytes,
        )
        self.lock = threading.Lock()
        self._source_cache = ManifestCache()
        self.task = {"status": "idle"}

    @property
    def state(self):
        return resolve_project_state_root(self.root, self.wiki.state_dir)

    def _options(self):
        return dict(
            imports_dir=self.wiki.imports_dir,
            overrides={
                "exclude": self.wiki.document_exclude,
                "explanatory": self.wiki.explanatory_overrides,
                "generated": self.wiki.generated_overrides,
            },
            max_file_bytes=self.wiki.max_file_bytes,
            max_files=self.wiki.max_files,
            max_total_bytes=self.wiki.max_total_bytes,
        )

    def _manifest(self):
        return build_source_manifest(
            self.root,
            project_id=self.project.project_id or self.root.name,
            prune_paths=(self.state.relative_to(self.root),),
            **self._options(),
        )

    def _sources(self):
        return read_knowledge_sources(
            self.root,
            project_id=self.project.project_id or self.root.name,
            state_dir=self.wiki.state_dir,
            cache=self._source_cache,
            **self._options(),
        )

    def _review(self, sources, *, brief=True, constraints=True):
        result: dict[str, Any] = {}
        if brief:
            result.update(project_brief=None, human_overrides=[])
            if resolve_state_child(self.state, "wiki.db").is_file():
                with WikiStore(self.state, read_only=True) as store:
                    result["human_overrides"] = store.human_overrides()
        if constraints:
            result["constraints"] = []
        # Pins belong to the project even when there is no current revision.
        # Only search needs a fallback source index in that case.
        if sources is None:
            return result
        with open_knowledge_service(
            self.root,
            sources=sources,
            sections_only=True,
            state_dir=self.wiki.state_dir,
            project_brief_enabled=self.wiki.compiler_enabled and self.wiki.project_brief_enabled,
            **self._options(),
        ) as (knowledge, _):
            if brief:
                result["project_brief"] = knowledge.get_project_brief()
            if constraints:
                result["constraints"] = knowledge.constraints_for_review()
        return result

    def overview(self, *, dashboard=False):
        active = self.wiki.mode != "off"
        status = wiki_status(self.root, state_dir=self.wiki.state_dir)
        sources_current = None
        records = list(self.registry.records().values()) if active else []
        documents = []
        if active:
            sources = self._sources()
            manifest = sources[0]
            if status["available"]:
                sources_current = status["active"]["source_manifest_digest"] == manifest.source_manifest_digest
            managed = {
                self.registry.path(row["normalized_relpath"]).relative_to(self.root).as_posix()
                for row in records
            }
            documents = [
                {
                    "source_id": row.source_id,
                    "relative_path": row.relative_path,
                    "size_bytes": row.size_bytes,
                }
                for row in manifest.accepted
                if row.relative_path not in managed
            ]
        with self.lock:
            task = dict(self.task)
        overview = {
            "mode": self.wiki.mode,
            "status": status,
            "sources_current": sources_current,
            "vision_ready": bool(self.config and self.wiki.vision_llm_ref),
            "imports": records,
            "documents": documents,
            "document_count": len(documents) + len(records),
            "task": task,
        }
        if dashboard and active:
            review = self._review(sources if sources_current else None)
            review["constraints"] = [
                {key: row.get(key) for key in ("constraint_id", "status", "statement")}
                for row in review["constraints"]
            ]
            overview.update(review)
        return overview

    def badges(self):
        if self.wiki.mode == "off":
            return {"attention": 0, "conflicts": 0}
        attention = sum(bool(r.get("warnings")) for r in self.registry.records().values())
        status = wiki_status(self.root, state_dir=self.wiki.state_dir)
        conflicts = 0
        if status["available"]:
            with WikiStore(self.state, read_only=True) as store:
                conflicts = _conflict_count(store, status["active"]["revision_id"])
        return {"attention": attention, "conflicts": conflicts}

    def conflicts(self):
        # Review the published snapshot behind the badge, even when live documents
        # have changed. Runtime knowledge still goes through open_knowledge_service.
        status = wiki_status(self.root, state_dir=self.wiki.state_dir)
        if not status["available"]:
            return {"revision_id": None, "updated_at": None, "count": 0, "groups": [], "sources": {}}
        revision = status["active"]
        revision_id = revision["revision_id"]
        sources = {}
        with WikiStore(self.state, read_only=True) as store:
            rows = {row["constraint_id"]: row for row in _conflict_rows(store, revision_id)}
            ids = sorted({ref for row in rows.values() for ref in row["source_refs"]})
            for start in range(0, len(ids), 500):
                batch = ids[start : start + 500]
                placeholders = ",".join("?" for _ in batch)
                for ref_id, raw in store.connection.execute(
                    f"SELECT ref_id, ref_json FROM document_refs WHERE revision_id=? AND ref_id IN ({placeholders})",
                    (revision_id, *batch),
                ):
                    ref = json.loads(raw)
                    sources[ref_id] = {
                        key: ref[key]
                        for key in (
                            "relative_path", "original_filename", "heading_path", "start_line",
                            "end_line", "page_range", "page_start", "page_end", "excerpt",
                        )
                        if key in ref
                    }
        return {
            "revision_id": revision_id,
            "updated_at": revision["updated_at"],
            "count": len(rows),
            "groups": _conflict_groups(rows, sources),
            "sources": sources,
        }

    @contextmanager
    def _vision_for(self, filenames):
        with ExitStack() as stack:
            client = None
            if (
                self.config
                and self.wiki.vision_llm_ref
                and any(name.lower().endswith(".pdf") for name in filenames)
            ):
                client = LLMClient.from_profile(self.config, self.wiki.vision_llm_ref)
                stack.callback(client.close)
            yield client

    def _require_enabled(self):
        if self.wiki.mode == "off":
            raise ValueError("请先启用项目知识库")

    def import_paths(
        self, paths: list[str], *, doc_kind: str = "general", scope_paths: Sequence[str] = ()
    ) -> dict[str, Any]:
        self._require_enabled()
        if not isinstance(paths, list) or not 1 <= len(paths) <= self.wiki.max_files:
            raise ValueError("请选择配置数量上限以内的文件")
        if not all(isinstance(path, str) and path.strip() for path in paths):
            raise ValueError("请选择工程内的相对文件路径")
        if len(paths) > 1:
            # Reject an invalid batch before committing its first file.
            for path in paths:
                self.registry.source_path(path)
        with self._vision_for(paths) as client:
            receipts = [
                self.registry.import_file(
                    path,
                    doc_kind=doc_kind,
                    scope_paths=scope_paths,
                    vision_client=client,
                    max_pages=self.wiki.vision_max_pages_per_doc,
                )
                for path in paths
            ]
        return {"success": all(row["enabled"] for row in receipts), "receipts": receipts}

    def import_markdown(
        self,
        filename: str,
        markdown: str,
        *,
        doc_kind: str = "general",
        scope_paths: Sequence[str] = (),
    ) -> dict[str, Any]:
        self._require_enabled()
        if Path(filename).suffix.lower() not in {".md", ".markdown"}:
            raise ValueError("文件名须使用 .md 或 .markdown 后缀")
        if len(markdown) > self.wiki.max_file_bytes:
            raise ValueError("超过 max_file_bytes")
        receipt = self.registry.import_bytes(
            filename, markdown.encode("utf-8"), doc_kind=doc_kind, scope_paths=scope_paths
        )
        return {**receipt, "success": receipt["enabled"]}

    def upload(self, data):
        files = data.get("files")
        if not isinstance(files, list) or not 1 <= len(files) <= self.wiki.max_files:
            raise ValueError("请选择配置数量上限以内的文件")
        if not all(
            isinstance(item, dict) and isinstance(item.get("filename"), str) for item in files
        ):
            raise ValueError("上传项缺少文件名")
        receipts = []
        with self._vision_for(item["filename"] for item in files) as client:
            for item in files:
                name = item["filename"]
                encoded = item.get("content_base64")
                if not isinstance(encoded, str) or len(encoded) > 4 * (
                    (self.wiki.max_file_bytes + 2) // 3
                ):
                    raise ValueError("文件缺失或超过配置的文件大小上限")
                raw = base64.b64decode(encoded, validate=True)
                scopes = item.get("scope_paths", [])
                if not isinstance(scopes, list) or not all(
                    isinstance(path, str) for path in scopes
                ):
                    raise ValueError("scope_paths 必须是列表")
                receipts.append(
                    self.registry.import_bytes(
                        name,
                        raw,
                        doc_kind=item.get("doc_kind", "general"),
                        scope_paths=scopes,
                        vision_client=client,
                        max_pages=self.wiki.vision_max_pages_per_doc,
                    )
                )
        return {"receipts": receipts}

    def promote_pattern(self, pattern, destination):
        if self.wiki.mode == "off":
            raise ValueError("请先启用项目知识库")
        suggestion = pattern["promotion_suggestion"]
        draft = suggestion["draft_payload"]
        statement = draft.get("statement") or suggestion["reason"]
        if not isinstance(statement, str) or not statement.strip() or len(statement) > 2000:
            raise ValueError("升级建议须包含 1 至 2000 字的约束说明")
        statement = statement.strip()
        marker = "promoted_from_review_memory:" + pattern["pattern_id"]
        project = self.project.project_id or self.root.name
        subject = draft.get("subject_id") or f"project:{project}"
        if not isinstance(subject, str) or len(subject) > 300 or any(c in subject for c in "\r\n`"):
            raise ValueError("无效的约束主体")
        scopes = draft.get("scope_paths", [])
        if not isinstance(scopes, list):
            raise ValueError("scope_paths 必须是目录或 glob 的列表")
        lines = ["# 人工审阅的领域约定", "", marker, "", f"适用主体：`{subject}`", "", statement]
        for title, key in (("核验条件", "required_checks"), ("例外条件", "counter_conditions")):
            if pattern.get(key):
                lines.extend(["", "## " + title, *("- " + check for check in pattern[key])])
        filename = (
            "review-" + hashlib.sha256(pattern["pattern_id"].encode()).hexdigest()[:24] + ".md"
        )
        with self.lock:
            if self.task["status"] == "running":
                raise TimeoutError("项目知识库正在重编")
            with (
                WikiWriterLock(resolve_state_child(self.state, "locks", "compiler.lock")),
                WikiStore(self.state) as store,
            ):
                pins = None
                if destination == "project_brief":
                    if not (self.wiki.compiler_enabled and self.wiki.project_brief_enabled):
                        raise ValueError("请先启用 Wiki 编译器与全局卡片")
                    from ..wiki.compiler.project_brief import validate_overrides

                    pins = store.human_overrides()
                    parts = [statement]
                    for label, values in (
                        ("范围", scopes),
                        ("核验", pattern.get("required_checks")),
                        ("例外", pattern.get("counter_conditions")),
                    ):
                        if values:
                            parts.append(label + "：" + "、".join(values))
                    pin = " ".join([*parts, f"[{marker}]"])
                    if len(pin) > 200:
                        raise ValueError(
                            "含来源及适用条件的卡片条目超过 200 字，请转为 Wiki 约束文档"
                        )
                    if pin not in pins:
                        pins = validate_overrides([*pins, pin])
                row = self.registry.import_bytes(
                    filename,
                    ("\n".join(lines) + "\n").encode(),
                    doc_kind="architecture",
                    scope_paths=scopes,
                )
                if not row["enabled"]:
                    raise ValueError("托管文档未通过导入检查：" + " ".join(row["warnings"]))
                if pins is not None:
                    store.save_human_overrides(pins)
            return {"import_id": row["import_id"], "source": marker, "task": self._start_rebuild()}

    def _start_rebuild(self):
        if self.task["status"] != "running":
            self.task.clear()
            self.task.update(task_id=uuid4().hex, status="running", stage="indexing")
            threading.Thread(target=self._compile, daemon=True, name="wiki-rebuild").start()
        return dict(self.task)

    def rebuild(self, *, pins=None):
        with self.lock:
            if pins is not None:
                if self.task["status"] == "running":
                    raise TimeoutError("项目知识库正在重编")
                with (
                    WikiWriterLock(resolve_state_child(self.state, "locks", "compiler.lock")),
                    WikiStore(self.state) as store,
                ):
                    store.save_human_overrides(pins)
            return self._start_rebuild()

    def _compile(self):
        try:
            outcome = self._compile_revision()
        except CompilerChunkTimeout:
            outcome = {"status": "failed", "error": "知识库编译超过 max_wall_seconds 时间上限，未发布本轮结果。"}
        except TimeoutError:
            outcome = {"status": "failed", "error": "编译器正被占用，请稍后重试。"}
        except Exception as exc:
            outcome = {"status": "failed", "error": f"知识库编译失败（{type(exc).__name__}）。"}
        with self.lock:
            self.task.update(outcome)

    def _compile_revision(self):
        with ExitStack() as stack:
            stack.enter_context(
                WikiWriterLock(resolve_state_child(self.state, "locks", "compiler.lock"))
            )
            manifest = self._manifest()
            index = SourceIndex(resolve_state_child(self.state, "source-index.db"))
            stack.callback(index.close)
            options = self._options()
            options.pop("imports_dir")
            index.rebuild(
                self.root,
                manifest=manifest,
                prune_paths=(self.state.relative_to(self.root),),
                **options,
            )
            store = stack.enter_context(
                WikiStore(
                    self.state,
                    project_brief_enabled=self.wiki.compiler_enabled
                    and self.wiki.project_brief_enabled,
                )
            )
            store.source_index = index
            active = store.active_revision()
            previous = store.revision_manifest(active["revision_id"]) if active else {}
            delta = compare_manifests(previous or {}, manifest)
            if active and self.config and self.wiki.compiler_enabled:
                # A project initially compiled offline still needs its first model pass.
                previous_compiler = store.revision_metadata(active["revision_id"]).get("compiler") or {}
                if previous_compiler.get("kind") == "deterministic":
                    pending = compare_manifests({}, manifest)
                    delta = SourceDelta(pending.added_source_ids, (), delta.removed_source_ids)
            if active and not (
                delta.added_source_ids or delta.changed_source_ids or delta.removed_source_ids
            ):
                row = store.connection.execute(
                    "SELECT brief_json FROM project_briefs WHERE revision_id=?",
                    (active["revision_id"],),
                ).fetchone()
                same_pins = bool(
                    row and json.loads(row[0]).get("human_overrides") == store.human_overrides()
                )
                if active.get("source_manifest_digest") == manifest.source_manifest_digest and (
                    same_pins or not (store.project_brief_enabled and manifest.accepted)
                ):
                    return {
                        "status": "completed",
                        "revision_id": active["revision_id"],
                        "outcome": "unchanged",
                    }
            provider = None
            if (
                self.config
                and self.wiki.compiler_enabled
                and (delta.added_source_ids or delta.changed_source_ids)
            ):
                profile = "wiki_compiler" if "wiki_compiler" in self.config.llms else "default"
                client = LLMClient.from_profile(self.config, profile)
                stack.callback(client.close)
                provider = LLMWikiCompilerProvider(client, max_tokens=self.wiki.compiler_max_tokens)
            compiler = WikiCompiler.from_config(self.config, provider)
            with self.lock:
                self.task["stage"] = "compiling"
                if provider is not None:
                    self.task["compiler_limits"] = {
                        "wiki_compiler_workers": compiler.max_workers,
                        "context_window": compiler.context_tokens,
                        "max_tokens": compiler.completion_tokens,
                    }
            if active is None:
                skeleton = store.build_skeleton(self.root, manifest)
                rid = skeleton.revision_id
            else:
                rid = active["revision_id"]
            if provider is not None:
                store.brief_client = client
                store.brief_max_tokens = self.wiki.compiler_max_tokens
            plan = build_ingest_plan(
                manifest,
                base_revision_id=rid,
                added_source_ids=delta.added_source_ids,
                changed_source_ids=delta.changed_source_ids,
                removed_source_ids=delta.removed_source_ids,
                initial=not active,
                max_constraints=self.wiki.max_constraints,
                max_wall_seconds=self.wiki.max_wall_seconds,
            )
            result = store.compile_and_apply(self.root, manifest, plan, compiler)
            outcome = {
                "status": "completed",
                "revision_id": result.revision_id,
                "outcome": result.outcome,
            }
            if compiler.planning_failure:
                failure = compiler.planning_failure
                path = next(
                    doc.relative_path for doc in manifest.accepted if doc.source_id == failure["source_id"]
                )
                outcome.update(
                    status="failed",
                    stage="chunk_planning",
                    failure={**failure, "relative_path": path},
                    error=(
                        f"文档分块失败，{path} 第 {failure['start_line']}–{failure['end_line']} 行"
                        f"预计需要 {failure['estimated_tokens']} token，单节输入上限为 "
                        f"{failure['input_budget_tokens']} token。请缩短该节或调整上下文窗口和输出上限。"
                        "已保留上个可用版本。"
                    ),
                )
            elif result.outcome in {"extraction_failed", "source_rejected"}:
                outcome.update(status="failed", stage="extraction", error="模型未完成文档抽取，已保留上个可用版本。")
            return outcome

    def handle(self, method, route, data):
        if method == "GET" and route == ["badges"]:
            return self.badges()
        if method == "GET" and route == ["overview"]:
            return self.overview()
        if method == "GET" and route == ["dashboard"]:
            return self.overview(dashboard=True)
        self._require_enabled()
        if method == "GET" and route == ["conflicts"]:
            return self.conflicts()
        if method == "POST" and route == ["imports", "upload"]:
            return self.upload(data)
        if method == "GET" and route == ["rebuild"]:
            with self.lock:
                return dict(self.task)
        if method == "POST" and route == ["rebuild"]:
            return self.rebuild()
        if len(route) >= 2 and route[0] == "imports":
            key = route[1]
            if method == "GET" and route[2:] == ["preview"]:
                return {"markdown": self.registry.preview(key)}
            if len(route) == 2 and method == "PATCH":
                return self.registry.update(key, data)
            if len(route) == 2 and method == "DELETE":
                self.registry.remove(key)
                return {"removed": True}
        if (
            method == "GET"
            and len(route) == 3
            and route[0] == "documents"
            and route[2] == "preview"
        ):
            item = next((s for s in self._sources()[0].accepted if s.source_id == route[1]), None)
            if not item:
                raise KeyError("文档不存在")
            with resolve_project_state_root(self.root, item.relative_path).open("rb") as f:
                raw = f.read(self.wiki.max_file_bytes + 1)
            if "sha256:" + hashlib.sha256(raw).hexdigest() != item.content_digest:
                raise ValueError("文档已改变，请刷新台账")
            return {"markdown": raw.decode("utf-8-sig")}
        if method == "PUT" and route == ["brief"]:
            pins = data.get("human_overrides")
            if not isinstance(pins, list):
                raise ValueError("human_overrides 必须是列表")
            return {"human_overrides": pins, "task": self.rebuild(pins=pins)}
        if method == "GET" and route in (["brief"], ["constraints"]):
            status = wiki_status(self.root, state_dir=self.wiki.state_dir)
            sources = self._sources() if status["available"] else None
            if (
                sources
                and sources[0].source_manifest_digest != status["active"]["source_manifest_digest"]
            ):
                sources = None
            return self._review(
                sources, brief=route == ["brief"], constraints=route == ["constraints"]
            )
        if method == "POST" and route == ["search"]:
            with open_knowledge_service(
                self.root,
                sources=self._sources(),
                sections_only=True,
                project_id=self.project.project_id or self.root.name,
                state_dir=self.wiki.state_dir,
                project_brief_enabled=self.wiki.compiler_enabled
                and self.wiki.project_brief_enabled,
                **self._options(),
            ) as (knowledge, reason):
                query = data.get("query")
                if not isinstance(query, str) or not 1 <= len(query.strip()) <= 500:
                    raise ValueError("检索词长度应为 1 至 500 字")
                doc_kind, module_hint = data.get("doc_kind"), data.get("module_hint")
                if doc_kind is not None and doc_kind not in DOC_KINDS:
                    raise ValueError("未知 doc_kind")
                if module_hint is not None and (not isinstance(module_hint, str) or len(module_hint) > 300):
                    raise ValueError("module_hint 须为不超过 300 字的文本")
                offset, limit = data.get("offset", 0), data.get("limit", 25)
                if type(offset) is not int or offset < 0:
                    raise ValueError("offset 须为非负整数")
                if type(limit) is not int or not 1 <= limit <= 100:
                    raise ValueError("limit 须为 1 至 100 的整数")
                items = knowledge.search_sections(query.strip(), doc_kind=doc_kind, module_hint=module_hint)
                results = items[offset : offset + limit]
                page = page_result(offset, limit, len(results), len(items))
                return {**page, "truncated": page["has_more"], "results": results, "coverage": reason}
        raise KeyError("未知知识库接口")
