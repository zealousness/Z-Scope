"""Project-bound primitive authoring, evidence and human review HTTP service."""

from __future__ import annotations

from collections import OrderedDict
from copy import deepcopy
import hashlib
import heapq
import io
import json
import os
from pathlib import Path
import tempfile
import threading
import time
from typing import Any
from urllib.parse import parse_qs

import yaml
from ruamel.yaml.error import YAMLError

from ..config.catalog_reviews import CatalogReviews
from ..config.evidence_json import EvidenceProgress
from ..config.project_semantics import (
    ProjectSemanticsStore,
    ProjectSemanticsError,
    canonical_digest,
    empty_project_semantics,
    validate_project_semantics,
)
from ..config.semantics_workflow import (
    COLLECTIONS,
    SemanticsConflict,
    catalog_entries,
    complete_review,
    discovery_current,
    evidence_payload,
    project_activity,
    _inputs_match,
    project_inputs,
    revision,
    save_document,
    workflow_status,
)
from ..config.support import load_yaml_unique, _UniqueKeyLoader
from ..orchestration.primitive_tasks import PrimitiveTasks


_SNAPSHOT_CACHE_MAX_ENTRIES = 8
_SNAPSHOT_CACHE: OrderedDict[tuple[Path, str], tuple[dict[str, Any], str]] = OrderedDict()
_SNAPSHOT_CACHE_LOCK = threading.Lock()
_DEFAULT_SEMANTICS_REVISION = revision


class SemanticsService:
    def __init__(self, config_path: Path):
        self.config_path = Path(config_path).resolve()
        self.root = self.config_path.parent
        self.tasks = PrimitiveTasks(self.config_path)
        self.progress = EvidenceProgress()

    def location(self):
        raw = load_yaml_unique(self.config_path)
        project = raw.get("project") or {}
        if project.get("language") == "java":
            return None
        name = project.get("semantics_file")
        if not name:
            raise ValueError(
                "请在项目设置的 YAML 中添加 project.semantics_file: zscope.semantics.yaml。"
            )
        path = (self.root / name).resolve()
        if (
            not path.is_relative_to(self.root)
            or path == self.config_path
            or path.suffix not in {".yaml", ".yml"}
        ):
            raise ValueError("语义文档必须是当前工程内独立的 YAML 文件。")
        return path

    def read(self):
        path, document, _, _ = self.snapshot()
        return path, document

    def snapshot(self, *, copy: bool = True):
        """Bind displayed content and version even when an external editor writes."""
        path = self.location()
        if path is None:
            raise ValueError("Java 项目不适用项目原语。")
        before_stat = path.stat()
        raw = path.read_bytes()
        version = hashlib.sha256(raw).hexdigest()
        cache_key = (path, version)
        with _SNAPSHOT_CACHE_LOCK:
            cached = _SNAPSHOT_CACHE.get(cache_key)
            if cached is not None:
                _SNAPSHOT_CACHE.move_to_end(cache_key)
        if cached is not None:
            after_stat = path.stat()
            if (
                revision is not _DEFAULT_SEMANTICS_REVISION
                and revision(path) != version
            ) or (
                (after_stat.st_dev, after_stat.st_ino, after_stat.st_mtime_ns, after_stat.st_size)
                != (before_stat.st_dev, before_stat.st_ino, before_stat.st_mtime_ns, before_stat.st_size)
                and revision(path) != version
            ):
                raise SemanticsConflict("读取期间语义文档发生变化，请重新载入；本地草稿不会被覆盖。")
            cached_doc, cached_content = cached
            return path, (deepcopy(cached_doc) if copy else cached_doc), version, cached_content
        content = raw.decode("utf-8")
        try:
            document = validate_project_semantics(
                yaml.load(content, Loader=_UniqueKeyLoader), allow_unbound_primitive_proposals=True
            )
        except yaml.YAMLError as exc:
            raise ProjectSemanticsError(f"语义 YAML 无法解析：{exc}") from exc
        after_stat = path.stat()
        if (
            revision is not _DEFAULT_SEMANTICS_REVISION
            and revision(path) != version
        ) or (
            (after_stat.st_dev, after_stat.st_ino, after_stat.st_mtime_ns, after_stat.st_size)
            != (before_stat.st_dev, before_stat.st_ino, before_stat.st_mtime_ns, before_stat.st_size)
            and revision(path) != version
        ):
            raise SemanticsConflict("读取期间语义文档发生变化，请重新载入；本地草稿不会被覆盖。")
        with _SNAPSHOT_CACHE_LOCK:
            _SNAPSHOT_CACHE[cache_key] = (deepcopy(document) if copy else document, content)
            _SNAPSHOT_CACHE.move_to_end(cache_key)
            while len(_SNAPSHOT_CACHE) > _SNAPSHOT_CACHE_MAX_ENTRIES:
                _SNAPSHOT_CACHE.popitem(last=False)
        return path, document, version, content

    def status(self, *, summary=False, catalog=False, progress=None):
        path = self.location()
        if path is None:
            return {"applicable": False, "ready": True, "stage": "not_applicable", "reasons": []}
        if not path.exists():
            return {
                "applicable": True,
                "ready": False,
                "stage": "missing",
                "version": "missing",
                "path": str(path.relative_to(self.root)),
                "reasons": ["请创建项目语义文档。"],
                **self.tasks.history(),
            }
        path, document, version, _ = self.snapshot(copy=False)
        receipt = document["discovery_receipt"]
        verified: list[dict[str, Any]] = []
        if summary and receipt.get("evidence_ref"):
            # The saved rows and task history are immediately browsable, but
            # only the full check can publish readiness or a current catalog.
            status = {
                "stage": "checking",
                "ready": False,
                "discovery_current": False,
                "review_complete": False,
                "can_complete": False,
                "reasons": [],
                "declaration": receipt.get("declaration"),
                "coverage_gap_count": receipt.get("coverage_gap_count"),
            }
        else:
            status = workflow_status(
                document,
                self.root,
                self.config_path,
                on_current=verified.append if catalog else None,
                progress=progress,
            )
        if verified and status.get("resource_summary", {}).get("functions") is not None:
            try:
                status["catalog"] = self._catalog_page(
                    document, version, verified[0]["receipt"], {"state": "catalog"}
                )
            except (OSError, ValueError, TypeError, KeyError) as exc:
                # A broken catalog must not hide the status or review queue.
                status["catalog_error"] = str(exc)
        from ..config.config import ConfigLoader

        configuration_ready = True
        try:
            config = ConfigLoader.load(str(self.config_path), read_only=True)
            if (
                not config.project.compile_commands_path
                or not config.project.compile_commands_path.is_file()
            ):
                raise ValueError("请在工程设置中指定当前执行机上存在的编译数据库。")
        except (ValueError, OSError) as exc:
            configuration_ready = False
            status["reasons"] = ["工程与模型配置：" + str(exc), *status["reasons"]]
        history = self.tasks.history()
        tasks = history["tasks"]
        active = next(
            (
                task
                for task in tasks
                if task["status"] in {"queued", "running", "publishing", "cancelling"}
            ),
            None,
        )
        if summary or progress is not None:
            # Large receipts repeat every build id. The workbench only
            # displays these totals and diagnostics, not the full manifest.
            receipt = {
                key: receipt[key]
                for key in (
                    "evidence_ref",
                    "analyzed_function_instances",
                    "skipped_function_instances",
                    "interface_candidates",
                    "blocking_coverage_gaps",
                    "coverage_gaps",
                    "llm",
                )
                if key in receipt
            }
        return {
            **status,
            "applicable": True,
            "configuration_ready": configuration_ready,
            "version": version,
            "path": str(path.relative_to(self.root)),
            "evidence_version": document["discovery_receipt"].get("evidence_ref", ""),
            "receipt": receipt,
            **history,
            "active_task": active,
            "counts": {
                state: sum(
                    row.get("status") == state for key in COLLECTIONS for row in document[key]
                )
                for state in ("pending", "stale", "confirmed", "rejected")
            },
        }

    @staticmethod
    def row(document, collection, identifier):
        if collection not in COLLECTIONS:
            raise ValueError("未知的语义条目类型。")
        row = next((row for row in document[collection] if row["id"] == identifier), None)
        if row is None:
            raise SemanticsConflict("条目已变化或不属于当前文档。")
        return row

    def _current_evidence(self, document):
        verified: list[dict[str, Any]] = []
        current, reason = discovery_current(
            document, self.root, self.config_path, on_current=verified.append
        )
        if not current:
            raise SemanticsConflict(reason)
        return verified[0]

    def _catalog_page(self, document, version, receipt, params):
        state = params["state"]
        reviews = CatalogReviews(self.config_path, receipt, document=document)
        entries = catalog_entries(
            receipt,
            state,
            kind=params.get("kind", ""),
            category=params.get("category", ""),
            query=params.get("q", "").casefold(),
            reviews=reviews,
        )
        if params.get("decision"):
            if state not in {"recommended", "interfaces"}:
                raise ValueError("请在推荐配对或接口目录中筛选登记状态。")
            entries = reviews.filter_groups(entries, params["decision"])
        page = max(1, int(params.get("page", "1")))
        cards = entries[(page - 1) * 30 : page * 30]
        return {
            "version": version,
            "evidence_version": document["discovery_receipt"]["evidence_ref"],
            "rows": deepcopy(cards),
            **deepcopy(reviews.page(cards)),
            "total": len(entries),
            "page": page,
        }

    def _inventory(self):
        from ..config.semantics_workflow import (
            _discovery_context_current,
            evidence_payload_with_digest,
        )
        from ..retrieval.build_context import input_validation_pass

        task = self.tasks.latest_completed_inventory()
        if task is None:
            return {
                "symbols": [],
                "current": False,
                "reason": "请先准备 native 接口目录。",
                "coverage_gaps": [],
                "skipped_symbol_count": 0,
                "coverage_gaps_truncated": False,
            }
        payload, snapshot_digest = evidence_payload_with_digest(self.root, task["result_ref"], copy=False)
        snapshot = payload["snapshot"]
        tool = snapshot.get("native_tool") or {}
        path_state_cache: dict[Path, Any] = {}
        lookup_path_caches: dict[str, dict[Any, Any]] = {}
        inputs_ok = _inputs_match(
            snapshot.get("inputs"), project_inputs(self.root, self.config_path)
        )
        with input_validation_pass():
            contexts_ok = (
                inputs_ok
                and bool(snapshot.get("contexts"))
                and all(
                    _discovery_context_current(
                        context,
                        snapshot.get("lookup_inputs") or {},
                        path_state_cache=path_state_cache,
                        path_caches=lookup_path_caches,
                    )
                    for context in snapshot["contexts"]
                )
            )
        current = contexts_ok and (
            not tool.get("path") or revision(Path(tool["path"])) == tool["sha256"]
        )
        gaps = []
        gap_count = 0
        for item in payload.get("coverage_gaps") or []:
            text = str(item)
            if text:
                gap_count += 1
                if current and len(gaps) < 50:
                    gaps.append(text)
        skipped_count = int(payload.get("skipped_symbol_count") or gap_count)
        return {
            "current": current,
            "version": snapshot_digest or canonical_digest(snapshot),
            "symbols": payload["symbols"] if current else [],
            "reason": "" if current else "接口目录已失效，请重新准备。",
            "coverage_gaps": gaps,
            "skipped_symbol_count": skipped_count if current else 0,
            "coverage_gaps_truncated": current and gap_count > 50,
        }

    @staticmethod
    def _symbol_page(symbols, search, page):
        first, end = (page - 1) * 30, page * 30
        if not search:
            return symbols[first:end], len(symbols)
        total = 0

        def matches():
            nonlocal total
            for row in symbols:
                name = str(row.get("name", "")).casefold()
                file = str(row.get("file", "")).casefold()
                if name == search:
                    rank = 0
                elif name.startswith(search):
                    rank = 1
                elif search in name:
                    rank = 2
                elif (
                    search in file
                    or search in str(row.get("signature", "")).casefold()
                    or search in str(row.get("build_context_id", "")).casefold()
                ):
                    rank = 3
                else:
                    continue
                total += 1
                header = file.endswith((".h", ".hpp", ".hh", ".hxx", ".inc"))
                yield (rank, header, name, file), row

        # nsmallest is stable on ties, including symbols from different builds.
        top = heapq.nsmallest(min(end, len(symbols)), matches(), key=lambda item: item[0])
        return [row for _, row in top[first:]], total

    def get(self, endpoint: str, query: str = ""):
        try:
            params = {key: values[0] for key, values in parse_qs(query).items()}
            if endpoint == "/api/semantics":
                view = params.get("view")
                if view not in {"dashboard", "checked"}:
                    return 200, self.status(summary=view == "summary")
                # One reader finishing must not clear a concurrent reader's counters.
                self.progress = progress = EvidenceProgress()
                try:
                    return 200, self.status(catalog=view == "dashboard", progress=progress)
                finally:
                    progress.current = None
            if endpoint == "/api/semantics/task":
                return 200, self.tasks.get(
                    params.get("id", ""), max(0, int(params.get("cursor", "0")))
                )
            if endpoint == "/api/semantics/symbols":
                inventory = self._inventory()
                search = params.get("q", "").casefold()
                page = max(1, int(params.get("page", "1")))
                rows, total = self._symbol_page(inventory["symbols"], search, page)
                return 200, {
                    **inventory,
                    "total": total,
                    "page": page,
                    "symbols": [dict(row) for row in rows],
                }
            path, document, version, content = self.snapshot(copy=False)
            if endpoint == "/api/semantics/document":
                return 200, {
                    "content": content,
                    "version": version,
                    "evidence_version": document["discovery_receipt"].get("evidence_ref", ""),
                }
            if endpoint == "/api/semantics/entries":
                state, search = params.get("state", "todo"), params.get("q", "").casefold()
                if state in {"catalog", "interfaces", "resources", "recommended", "optional"}:
                    receipt = self._current_evidence(document)["receipt"]
                    return 200, self._catalog_page(document, version, receipt, params)
                unresolved_primitives = {
                    gap.split("configured_primitive_not_resolved:", 1)[1]
                    for gap in (document.get("discovery_receipt", {}).get("blocking_coverage_gaps") or [])
                    if isinstance(gap, str) and gap.startswith("configured_primitive_not_resolved:")
                }
                matched_items: list[tuple[str, dict[str, Any]]] = []
                page = max(1, int(params.get("page", "1")))
                first = (page - 1) * 30
                total = 0
                for collection in COLLECTIONS:
                    for row in document[collection]:
                        is_unresolved_primitive = (
                            collection == "interfaces"
                            and row.get("primitive") is True
                            and row.get("status") != "rejected"
                            and str(row.get("id") or "") in unresolved_primitives
                        )
                        if state != "all" and (
                            (row["status"] not in {"pending", "stale"} and not is_unresolved_primitive)
                            if state == "todo"
                            else row["status"] != state
                        ):
                            continue
                        if search:
                            selector = row.get("selector") or {}
                            quick_hit = (
                                search in str(row.get("id") or "").casefold()
                                or search in str(selector.get("name") or "").casefold()
                                or search in str(selector.get("file") or "").casefold()
                                or search in str(row.get("basis") or "").casefold()
                            )
                            if not quick_hit and search not in json.dumps(row, ensure_ascii=False).casefold():
                                continue
                        if first <= total < first + 30:
                            matched_items.append((collection, row))
                        total += 1
                page_rows = []
                for collection, row in matched_items:
                    effects = row.get("effects") or []
                    cases = row.get("cases") or []
                    page_rows.append(
                        {
                            "collection": collection,
                            "id": row["id"],
                            "selector": row.get("selector", {}),
                            "status": row["status"],
                            "primitive": row.get("primitive", False),
                            "basis": row.get("basis", ""),
                            "roles": sorted(
                                {
                                    str(eff.get("role") or "")
                                    for eff in effects
                                    if isinstance(eff, dict) and eff.get("role")
                                }
                            ),
                            "has_applies_case": any(
                                isinstance(c, dict) and c.get("effect") == "applies" for c in cases
                            ),
                            "pairs_count": len(row.get("pairs") or []),
                            **(
                                {"variant_count": len(row.get("variants") or [])}
                                if params.get("view") == "queue"
                                else {"variants": row.get("variants", [])}
                            ),
                            "row_version": canonical_digest(row),
                            "evidence_digest": row.get("evidence_digest", ""),
                            "stale_reason": (
                                row.get("stale_reason")
                                or (
                                    "configured_primitive_not_resolved"
                                    if collection == "interfaces"
                                    and row.get("primitive") is True
                                    and str(row.get("id") or "") in unresolved_primitives
                                    else ""
                                )
                            ),
                        }
                    )
                return 200, {
                    "rows": page_rows,
                    "total": total,
                    "page": page,
                    "version": version,
                    "evidence_version": document["discovery_receipt"].get("evidence_ref", ""),
                }
            if endpoint == "/api/semantics/entry":
                collection = params.get("collection", "interfaces")
                row = self.row(document, collection, params.get("id", ""))
                reference = str(
                    row.get("evidence_ref")
                    or document["discovery_receipt"].get("evidence_ref")
                    or ""
                )
                evidence: dict[str, Any] = {}
                source, diagnostics = "", []
                saved_only = params.get("view") == "saved"
                if reference and not saved_only:
                    try:
                        payload = evidence_payload(
                            self.root, reference, copy=False, include_fact_summaries=False
                        )
                        matched = next(
                            (
                                item
                                for item in payload.get(collection, [])
                                if item["id"] == row["id"]
                            ),
                            None,
                        )
                        evidence = deepcopy(matched) if matched is not None else {}
                        for dispute in payload["receipt"].get("review_conflicts", []):
                            if dispute["id"] == row["id"]:
                                evidence["contrary_evidence"] = deepcopy(dispute["other"])
                    except (ValueError, OSError) as exc:
                        diagnostics.append(str(exc))
                if params.get("view") == "evidence":
                    return 200, {
                        "version": version,
                        "row_version": canonical_digest(row),
                        "evidence_version": document["discovery_receipt"].get("evidence_ref", ""),
                        "evidence": evidence,
                        "diagnostics": diagnostics,
                    }
                relative = row.get("selector", {}).get("file") or row.get("file")
                if relative:
                    target = (self.root / relative).resolve()
                    if (
                        target.is_relative_to(self.root)
                        and target.is_file()
                        and target.suffix.lower()
                        in {".c", ".cpp", ".cc", ".h", ".hpp", ".hh", ".cxx", ".hxx", ".inc"}
                    ):
                        # The source path comes exclusively from the saved row;
                        # request parameters can never select an arbitrary file.
                        with target.open(encoding="utf-8", errors="replace") as handle:
                            source = handle.read(128000)
                return 200, {
                    "row": row,
                    "collection": collection,
                    "row_version": canonical_digest(row),
                    "content": yaml.safe_dump(row, allow_unicode=True, sort_keys=False),
                    "version": version,
                    "evidence_version": document["discovery_receipt"].get("evidence_ref", ""),
                    "source": source,
                    "evidence": evidence,
                    **({"evidence_pending": bool(reference)} if saved_only else {}),
                    "diagnostics": diagnostics,
                }
            if endpoint == "/api/semantics/evidence":
                # No caller-supplied file path. Only current registered evidence.
                payload = evidence_payload(
                    self.root, document["discovery_receipt"].get("evidence_ref", "")
                )
                return 200, {
                    "receipt": payload.get("receipt", {}),
                    "llm_audit": payload.get("llm_audit", {}),
                }
            return 404, {"error": "未知的项目原语接口。"}
        except SemanticsConflict as exc:
            return 409, {"error": str(exc), "code": "semantics_conflict"}
        except (ValueError, OSError, TypeError, KeyError, YAMLError) as exc:
            return 400, {"error": str(exc), "code": "semantics_invalid"}

    def _guard(self, path, document, payload):
        if payload.get("version") != revision(path):
            raise SemanticsConflict("文档已更新，草稿保留在浏览器；请载入最新版本进行比较。")
        if payload.get("evidence_version", "") != document["discovery_receipt"].get(
            "evidence_ref", ""
        ):
            raise SemanticsConflict("发现证据版本已变化，请重新审视当前证据。")

    def _review(self, path, document, payload):
        from ..config.semantics_workflow import REVIEW_POLICY, decisions_digest

        evidence: dict[str, Any] | None = None
        receipt = document["discovery_receipt"]
        bound = receipt.get("review_policy") == REVIEW_POLICY and (
            receipt.get("discovery_decisions_digest") == decisions_digest(document)
        )
        items = payload.get("items")
        if not isinstance(items, list) or not 1 <= len(items) <= 100:
            raise ValueError("请显式选择 1–100 个条目。")
        seen = set()
        conditions = []
        review_items = []
        for item in items:
            if not isinstance(item, dict):
                raise ValueError("每项审阅决定必须为对象。")
            collection, identifier = item.get("collection"), item.get("id")
            if (collection, identifier) in seen:
                raise ValueError("批次包含重复条目。")
            seen.add((collection, identifier))
            row = self.row(document, collection, identifier)
            if item.get("row_version") != canonical_digest(row):
                raise SemanticsConflict(f"条目 {identifier} 已变化。")
            decision = item.get("decision")
            if decision not in {"confirmed", "rejected", "pending"}:
                raise ValueError("未知审阅操作。")
            if decision == "rejected" and not str(item.get("reason", "")).strip():
                raise ValueError("拒绝条目需要填写原因。")
            if payload.get("preview"):
                review_items.append({
                    "id": identifier, "collection": collection,
                    "selector": row.get("selector") or {},
                    "builds": sorted({v["build_context_id"] for v in row.get("variants", [])}
                                     or {row.get("build_context_id", "")}),
                    "effects": row.get("effects", []),
                    "pairs": row.get("pairs", []),
                    "previous": row.get("status"),
                    "decision": decision,
                    "reason": item.get("reason", ""),
                    "unchanged": (
                        row.get("status") == decision
                        and ("reason" not in item or item["reason"] == row.get("review_note", ""))
                        and ("cases" not in item or item["cases"] == row.get("cases"))
                    ),
                })
            # Rejecting a stale row or an unresolved primitive root grants zero
            # scan authority and is the only way via WebUI/MCP to retire
            # superseded proposals or old-build primitives after a toolchain
            # upgrade (including across multiple batches after roots_digest
            # shifts). Confirming (or any non-reject decision) still requires
            # exact current-round machine evidence.
            unresolved_primitive = (
                collection == "interfaces"
                and row.get("primitive") is True
                and f"configured_primitive_not_resolved:{identifier}"
                in (receipt.get("blocking_coverage_gaps") or [])
            )
            dismissing_unbacked = decision == "rejected" and (
                row.get("status") == "stale" or unresolved_primitive
            )
            if not dismissing_unbacked:
                if evidence is None:
                    evidence = self._current_evidence(document)
                machine = next(
                    (entry for entry in evidence.get(collection, []) if entry["id"] == identifier),
                    None,
                )
                if machine is None or machine.get("evidence_digest") != row.get("evidence_digest"):
                    raise SemanticsConflict(f"条目 {identifier} 没有本轮可核验的发现证据。")
                for field in (
                    "selector",
                    "variants",
                    "build_context_id",
                    "usr",
                    "handler_usr",
                    "callsite_id",
                    "slot_usr",
                    "target_usrs",
                    "attribution",
                ):
                    if machine.get(field) != row.get(field):
                        raise SemanticsConflict(f"条目 {identifier} 的 {field} 与本轮发现证据不一致。")
            if collection == "interfaces" and decision == "confirmed":
                before = row.get("cases", [])
                promoted = False
                if "cases" in item and item.get("cases") is not None:
                    row["cases"] = deepcopy(item["cases"])
                elif row.get("cases") == [{"when": {"op": "true"}, "effect": "unknown"}]:
                    # Discovery emits `effect: "unknown"` placeholders for
                    # owned-object-factory candidates pending human review;
                    # explicit human confirmation promotes them to `applies`.
                    row["cases"] = [{"when": {"op": "true"}, "effect": "applies"}]
                    promoted = True
                conditions.append({
                    "id": identifier,
                    "before": before,
                    "after": row.get("cases", []),
                    "auto_promoted": promoted,
                })
            row["status"] = decision
            if decision in {"confirmed", "rejected"}:
                row.pop("stale_reason", None)
            row["review_note"] = str(item.get("reason", ""))
            row["reviewed_at_epoch"] = int(time.time())
        validate_project_semantics(document)
        if bound:
            receipt["discovery_decisions_digest"] = decisions_digest(document)
        # Preflight validates the entire transaction, including unselected rows.
        if payload.get("preview"):
            return {
                "valid": True,
                "count": len(items),
                "scope": [f"{item['collection']}:{item['id']}" for item in items],
                "review_conditions": conditions,
                "review_items": review_items,
            }
        save_document(
            path,
            document,
            root=self.root,
            expected_revision=payload["version"],
            allow_proposals=False,
        )
        return {**self.status(), "review_conditions": conditions}

    def _save_text(self, path, document, payload):
        from ruamel.yaml import YAML

        content = payload.get("content")
        if not isinstance(content, str) or len(content.encode()) > 2 * 1024 * 1024:
            raise ValueError("YAML 文档需要是小于 2 MiB 的文本。")
        parser = YAML()
        parser.preserve_quotes = True
        candidate = parser.load(content)
        validate_project_semantics(
            json.loads(json.dumps(candidate)), allow_unbound_primitive_proposals=True
        )
        if candidate["discovery_receipt"] != document["discovery_receipt"]:
            raise ValueError("发现收据由后台维护；请只编辑条目。")
        for key in COLLECTIONS:
            old = {row["id"]: row for row in document[key]}
            for row in candidate[key]:
                previous = old.get(row["id"])
                if previous is None:
                    if not (
                        key == "interfaces"
                        and row.get("primitive")
                        and row["status"] == "pending"
                        and not row.get("variants")
                    ):
                        raise ValueError(
                            "新条目必须是尚未绑定的 pending 原语声明；派生条目由发现任务生成。"
                        )
                elif row != previous:
                    if row["status"] not in {previous["status"], "pending"}:
                        raise ValueError("请使用确认／拒绝操作提交审阅决定。")
                    for field in (
                        "variants",
                        "evidence_ref",
                        "evidence_digest",
                        "llm_review",
                        "catalog_promoted",
                        "catalog_pair_keys",
                        "catalog_pair_peers",
                        "catalog_spec_digests",
                    ):
                        if row.get(field) != previous.get(field):
                            raise ValueError(f"{row['id']}.{field} 是只读发现证据。")
                    if not row.get("primitive") and row.get("selector") != previous.get("selector"):
                        raise ValueError("派生条目身份不可手工替换，请重新发现。")
                    row["status"] = "pending"
            if key != "interfaces" and set(old) != {row["id"] for row in candidate[key]}:
                raise ValueError("派生条目请拒绝并记录原因，不可直接删除。")
            if key == "interfaces" and any(
                not row.get("primitive") and row["id"] not in {new["id"] for new in candidate[key]}
                for row in document[key]
            ):
                raise ValueError("派生条目请拒绝并记录原因，不可直接删除。")
        validate_project_semantics(
            json.loads(json.dumps(candidate)), allow_unbound_primitive_proposals=True
        )
        if payload.get("preview"):
            return {"valid": True}
        stream = io.StringIO()
        parser.dump(candidate, stream)
        fd, name = tempfile.mkstemp(prefix=".semantics-", suffix=".tmp", dir=path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(stream.getvalue())
                handle.flush()
                os.fsync(handle.fileno())
            if revision(path) != payload["version"]:
                raise SemanticsConflict("保存期间语义文档已变化。")
            os.replace(name, path)
        finally:
            if os.path.exists(name):
                os.unlink(name)
        return self.status()

    def propose_review_pattern(self, pattern):
        path = self.location()
        if path is None:
            raise ValueError("Java 项目不适用项目原语")
        draft = pattern["promotion_suggestion"]["draft_payload"]
        selector = draft.get("selector") or {}
        if not isinstance(selector, dict):
            raise ValueError("原语 selector 必须是对象")
        name = (
            selector.get("name")
            or draft.get("function")
            or (pattern.get("candidate_snapshot") or {}).get("function")
        )
        if not isinstance(name, str) or not name.strip():
            raise ValueError("原语建议缺少函数名")
        if selector.get("kind", "function") != "function":
            raise ValueError("项目原语建议需要函数选择器")
        proposed_selector = {"kind": "function", "name": name.strip()}
        if "file" in selector:
            raw_file = selector["file"]
            if not isinstance(raw_file, str) or not raw_file:
                raise ValueError("函数文件必须是工程内相对路径")
            relative = Path(raw_file)
            if (
                not relative.parts
                or relative.is_absolute()
                or ".." in relative.parts
                or "\\" in raw_file
                or ":" in raw_file
                or not (self.root / relative).resolve().is_relative_to(self.root)
            ):
                raise ValueError("函数文件必须是工程内相对路径")
            proposed_selector["file"] = relative.as_posix()
        identifier = "project:review:" + canonical_digest(pattern["pattern_id"])[:24]
        marker = "promoted_from_review_memory:" + pattern["pattern_id"]
        with project_activity(self.root):
            if path.exists():
                _, document, version, _ = self.snapshot()
            else:
                document, version = empty_project_semantics(), "missing"
            existing = next(
                (row for row in document["interfaces"] if row["id"] == identifier), None
            )
            if existing:
                if existing.get("promoted_from_review_memory") != pattern["pattern_id"]:
                    raise ValueError("原语候选标识冲突")
                return {"interface_id": identifier, "status": existing["status"], "source": marker}
            # Bindings, confirmation and discovery receipts belong to native discovery / human review.
            row = {
                "id": identifier,
                "primitive": True,
                "status": "pending",
                "basis": "expected_contract",
                "selector": proposed_selector,
                "effects": draft.get("effects", []),
                "cases": draft.get("cases", []),
                "otherwise": "unknown",
                "variants": [],
                "pairs": [],
                "derived_from": [],
                "promoted_from_review_memory": pattern["pattern_id"],
                "evidence_summary": marker + " · " + pattern["promotion_suggestion"]["reason"],
            }
            document["interfaces"].append(row)
            document["discovery_receipt"]["declaration"] = "custom"
            save_document(path, document, root=self.root, expected_revision=version)
        return {"interface_id": identifier, "status": "pending", "source": marker}

    def _declare_primitives(self, document, payload, *, batch: bool) -> list[str]:
        items = payload.get("items") if batch else [payload]
        if not isinstance(items, list) or not 1 <= len(items) <= 100:
            raise ValueError("每批请声明 1–100 个原语。")
        field_types = {
            "symbol_id": str,
            "role": str,
            "carrier": str,
            "argument": int,
            "members": str,
            "dereference": int,
            "condition": str,
            "resource_family": str,
            "pairs": str,
            "lock_mode": str,
            "replace": bool,
        }
        wanted: set[str] = set()
        for number, item in enumerate(items, 1):
            if not isinstance(item, dict) or not isinstance(item.get("symbol_id"), str):
                raise ValueError(f"第 {number} 项缺少接口目录标识。")
            if batch:
                for key, value in item.items():
                    if type(value) is not field_types.get(key):
                        raise ValueError(f"第 {number} 项的字段 {key} 无效。")
            wanted.add(item["symbol_id"])
        inventory = self._inventory()
        if not inventory["current"] or payload.get("inventory_version") != inventory["version"]:
            raise SemanticsConflict("接口目录版本已变化，请重新选择函数。")
        symbols = {row["id"]: row for row in inventory["symbols"] if row["id"] in wanted}
        interfaces = document["interfaces"]
        positions = {item["id"]: i for i, item in enumerate(interfaces)}
        declared: list[str] = []
        for number, item in enumerate(items, 1):
            try:
                symbol = symbols.get(item["symbol_id"])
                if symbol is None:
                    raise ValueError("请选择目录中精确的函数实例。")
                row = self._primitive_row(symbol, item)
                identifier = row["id"]
                if identifier in declared:
                    raise ValueError("同一批次不能重复声明同一个接口。")
                index = positions.get(identifier)
                if index is None:
                    interfaces.append(row)
                else:
                    existing = interfaces[index]
                    if not (
                        item.get("replace") is True
                        and existing.get("primitive") is True
                        and existing.get("status") == "pending"
                        and not existing.get("variants")
                    ):
                        raise ValueError(
                            "该接口已有声明；若是待绑定的 pending 原语，可传 replace=true 更新，或使用高级 YAML 编辑。"
                        )
                    interfaces[index] = row
                declared.append(identifier)
            except ValueError as exc:
                if batch:
                    raise ValueError(f"第 {number} 项：{exc}") from exc
                raise
        document["discovery_receipt"]["declaration"] = "custom"
        return declared

    @staticmethod
    def _primitive_row(symbol, payload):
        from ..config.project_semantics import EXECUTABLE_ROLES

        role = payload.get("role")
        if not isinstance(role, str) or role not in EXECUTABLE_ROLES:
            raise ValueError("请选择受支持的原语模板。")
        return_roles = {"allocator", "calloc", "reallocator", "io_acquire"}
        default_carrier = "return" if role in return_roles else "argument"
        carrier_root = payload.get("carrier") or default_carrier
        carrier = {
            "root": carrier_root,
            "phase": "post" if carrier_root == "return" else "pre",
            "dereference": int(payload.get("dereference", 0)),
            "members": [x.strip() for x in str(payload.get("members", "")).split(".") if x.strip()],
        }
        if carrier["root"] == "argument":
            carrier["index"] = int(payload.get("argument", 0))
            if not 0 <= carrier["index"] < symbol.get("parameter_count", 0):
                raise ValueError("参数索引超出所选 native 函数的参数范围。")
        if carrier["root"] not in {"return", "argument"}:
            raise ValueError("请选择返回值或参数载体。")
        condition = payload.get("condition", "always")
        conditions = {
            "always": {"op": "true"},
            "return_nonnull": {
                "op": "compare",
                "left": {"kind": "return"},
                "operator": "!=",
                "right": {"kind": "literal", "value": None},
            },
            "return_zero": {
                "op": "compare",
                "left": {"kind": "return"},
                "operator": "==",
                "right": {"kind": "literal", "value": 0},
            },
            "return_nonnegative": {
                "op": "compare",
                "left": {"kind": "return"},
                "operator": ">=",
                "right": {"kind": "literal", "value": 0},
            },
            "return_nonzero": {
                "op": "compare",
                "left": {"kind": "return"},
                "operator": "!=",
                "right": {"kind": "literal", "value": 0},
            },
        }
        if condition not in conditions:
            raise ValueError("未知生效条件，复杂条件请使用高级 YAML。")
        domain_by_role = {
            "allocator": "resource",
            "calloc": "resource",
            "reallocator": "resource",
            "deallocator": "resource",
            "ownership_transfer": "resource",
            "reference_retention": "resource",
            "io_acquire": "handle",
            "io_release": "handle",
            "lock": "lock",
            "unlock": "lock",
            "lock_init": "lock",
            "lock_destroy": "lock",
            "lock_state": "lock",
            "lock_wait": "lock",
            "condition_init": "lock",
            "condition_destroy": "lock",
            "condition_signal": "lock",
            "thread_create": "process",
            "thread_release": "process",
            "command_sink": "process",
            "callback_register": "callback",
            "copy": "copy",
            "send_sink": "taint",
            "recv_source": "taint",
            "format_sink": "taint",
            "standard_operation": "protocol",
        }
        effect_protocol: dict[str, Any] = {}
        raw_lock_mode = payload.get("lock_mode")
        if raw_lock_mode:
            if role != "lock" or raw_lock_mode not in {"exclusive", "shared"}:
                raise ValueError("lock_mode 仅适用于 lock 角色，取值须为 exclusive 或 shared。")
            effect_protocol["lock_mode"] = raw_lock_mode
        elif role == "lock":
            effect_protocol["lock_mode"] = "exclusive"
        if role == "io_acquire" and condition in {"return_nonnegative", "return_nonzero"}:
            effect_protocol["handle_validity"] = {
                "kind": "nonnegative" if condition == "return_nonnegative" else "nonzero",
                "invalid_value": -1 if condition == "return_nonnegative" else 0,
                "close_on_error": "unknown",
            }
        default_family = {
            "handle": "handle",
            "lock": "mutex",
            "process": "thread" if role.startswith("thread_") else "process",
            "callback": "callback",
            "copy": "buffer",
            "taint": "io",
            "protocol": "standard",
        }.get(domain_by_role[role], "malloc")
        effect: dict[str, Any] = {
            "domain": domain_by_role[role],
            "role": role,
            "operation": role,
            "carrier": carrier,
            "strength": "must_under_guard",
            "resource_family": str(payload.get("resource_family") or default_family),
        }
        if effect_protocol:
            effect["protocol"] = effect_protocol
        return {
            "id": "project:primitive:"
            + canonical_digest(
                [symbol["file"], symbol["usr"], symbol["signature"], symbol["build_context_id"]]
            )[:24],
            "primitive": True,
            "status": "pending",
            "basis": "expected_contract",
            "selector": {
                "kind": "function",
                **{
                    key: symbol[key]
                    for key in ("name", "file", "signature", "usr", "build_context_id")
                },
            },
            "effects": [effect],
            "cases": [{"when": conditions[condition], "effect": "applies"}],
            "otherwise": "unknown",
            "pairs": [
                value.strip() for value in str(payload.get("pairs", "")).split(",") if value.strip()
            ],
            "variants": [],
            "derived_from": [],
            "evidence_summary": "人工声明，等待 native 绑定与发现后的审阅。",
        }

    def post(self, endpoint: str, payload: dict[str, Any], *, review_source: str = "web"):
        try:
            if endpoint == "/api/semantics/tasks":
                return 202, {
                    "task": self.tasks.create(
                        mode=payload.get("mode", ""),
                        request_id=payload.get("request_id", ""),
                        expected_revision=payload.get("version", ""),
                    )
                }
            if endpoint == "/api/semantics/cancel":
                return 200, {"task": self.tasks.cancel(payload.get("id", ""))}
            with project_activity(self.root):
                path = self.location()
                if path is None:
                    raise ValueError("Java 项目不适用项目原语。")
                if endpoint == "/api/semantics/initialize":
                    if path.exists():
                        raise SemanticsConflict("语义文档已存在，不会覆盖。")
                    save_document(
                        path, empty_project_semantics(), root=self.root, expected_revision="missing"
                    )
                    return 200, self.status()
                if endpoint == "/api/semantics/skip":
                    from ..config.project_semantics import BUILTIN_ONLY_SKIPPED

                    if payload.get("reason") != "user_declined_discovery" or self.tasks.has_active():
                        raise ValueError("跳过需要用户明确选择，且原语任务已结束。")
                    if path.exists():
                        _, document, version, _ = self.snapshot()
                    else:
                        document, version = empty_project_semantics(), "missing"
                    document["discovery_receipt"]["declaration"] = BUILTIN_ONLY_SKIPPED
                    save_document(path, document, root=self.root, expected_revision=payload.get("version", version))
                    return 200, self.status()
                path, document = self.read()
                self._guard(path, document, payload)
                if endpoint == "/api/semantics/recommendations":
                    receipt = self._current_evidence(document)["receipt"]
                    return 200, CatalogReviews(
                        self.config_path, receipt, document=document
                    ).review(payload, source=review_source)
                if endpoint == "/api/semantics/recommendations/promote":
                    receipt = self._current_evidence(document)["receipt"]
                    target_id = ""
                    try:
                        from ..config.config import ConfigLoader

                        target_id = str(
                            getattr(
                                ConfigLoader.load(str(self.config_path), read_only=True).project,
                                "target_id",
                                "",
                            )
                            or ""
                        )
                    except Exception:
                        target_id = ""
                    result = CatalogReviews(
                        self.config_path, receipt, document=document
                    ).promote(
                        payload,
                        document,
                        path=path,
                        expected_revision=payload["version"],
                        target_id=target_id,
                        source=review_source,
                    )
                    if result.get("saved"):
                        return 200, {**result, "version": revision(path), "status": self.status()}
                    return 200, result
                if endpoint == "/api/semantics/review":
                    return 200, self._review(path, document, payload)
                if endpoint == "/api/semantics/draft":
                    from ruamel.yaml import YAML

                    parser = YAML()
                    parser.preserve_quotes = True
                    edited = parser.load(str(payload.get("content", "")))
                    collection, identifier = payload.get("collection"), payload.get("id")
                    previous = self.row(document, collection, identifier)
                    if (
                        payload.get("row_version") != canonical_digest(previous)
                        or not isinstance(edited, dict)
                        or edited.get("id") != identifier
                    ):
                        raise SemanticsConflict("条目身份或版本已变化，草稿未发布。")
                    candidate = parser.load(path.read_text(encoding="utf-8"))
                    for index, row in enumerate(candidate[collection]):
                        if row["id"] == identifier:
                            candidate[collection][index] = edited
                    stream = io.StringIO()
                    parser.dump(candidate, stream)
                    return 200, self._save_text(
                        path, document, {**payload, "content": stream.getvalue()}
                    )
                if endpoint == "/api/semantics/complete":
                    complete_review(
                        path,
                        root=self.root,
                        config_path=self.config_path,
                        expected_revision=payload["version"],
                    )
                elif endpoint in {"/api/semantics/save", "/api/semantics/validate"}:
                    return 200, self._save_text(
                        path, document, {**payload, "preview": endpoint.endswith("validate")}
                    )
                elif endpoint == "/api/semantics/declare":
                    if payload.get("declaration") != "none_known" or any(
                        row.get("primitive") and row["status"] != "rejected"
                        for row in document["interfaces"]
                    ):
                        raise ValueError("已有有效原语声明时不能选择没有已知自定义原语。")
                    document["discovery_receipt"]["declaration"] = "none_known"
                    save_document(
                        path, document, root=self.root, expected_revision=payload["version"]
                    )
                elif endpoint in {"/api/semantics/primitive", "/api/semantics/primitives"}:
                    batch = endpoint == "/api/semantics/primitives"
                    declared = self._declare_primitives(document, payload, batch=batch)
                    save_document(
                        path, document, root=self.root, expected_revision=payload["version"]
                    )
                    if batch:
                        return 200, {**self.status(), "declared": len(declared), "interface_ids": declared}
                elif endpoint == "/api/semantics/migrate":
                    from ..config.semantics_migration import migrate_workbook_document

                    if any(document[key] for key in COLLECTIONS) or document[
                        "discovery_receipt"
                    ].get("evidence_ref"):
                        raise ValueError("迁移仅写入尚未发现的空语义文档，避免覆盖已有决定。")
                    relative = Path(str(payload.get("workbook", "user_config.xlsx")))
                    source = (self.root / relative).resolve()
                    if (
                        relative.is_absolute()
                        or not source.is_relative_to(self.root)
                        or source.suffix != ".xlsx"
                    ):
                        raise ValueError("请选择工程内的旧 XLSX 工作簿。")
                    migrated, report = migrate_workbook_document(source)
                    save_document(
                        path, migrated, root=self.root, expected_revision=payload["version"]
                    )
                    return 200, {**self.status(), "migration_report": report}
                else:
                    return 404, {"error": "未知的项目原语操作。"}
                return 200, self.status()
        except SemanticsConflict as exc:
            return 409, {"error": str(exc), "code": "semantics_conflict"}
        except (ValueError, OSError, TypeError, KeyError, YAMLError) as exc:
            return 400, {"error": str(exc), "code": "semantics_invalid"}
