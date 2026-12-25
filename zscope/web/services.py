"""Service layer used by the Z-SCOPE dashboard HTTP handlers."""

from __future__ import annotations

import json
import hashlib
import logging
import os
import sqlite3
import threading
from collections import Counter, OrderedDict
from contextlib import ExitStack, contextmanager
from copy import deepcopy
from itertools import islice
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Iterator, Optional, TextIO
from urllib.parse import parse_qs

from ..common.issue_identity import issue_build_context_id

from ..config.config import ConfigLoader, yaml
from ..config.editor import (
    read_structured_document,
    save_document_data,
    save_document_text,
    validate_document_file,
)
from ..config.user_config_workbook import SHEET_HEADERS
from ..framework.llm_usage import scan_token_usage_snapshot
from ..orchestration.rollout import rollout_runtime_policy
from ..reporting.views import (
    DEFAULT_REPORT_VIEW,
    WITH_NEEDS_REVIEW_REPORT_VIEW,
    SUPPRESSED_REPORT_VIEW,
    SUPPRESSED_DISPOSITIONS,
    findings_for_view,
    iter_findings_for_view,
    group_by_severity,
    report_view_summary,
)
from ..reporting.issue_markdown import issue_identity, same_issue_revision, scoped_issue_id
from ..reporting.indexed_report import (
    IndexProgress,
    _IndexedDict,
    _IndexedList,
    iter_report_rows,
    verified_edit_copy,
)
from ..reporting.shared_objects import SharedDict, SharedList
from ..reporting.acceptance import acceptance_coverage, acceptance_for_issue, report_context_for
from ..rules.query import query_effective_rules, validate_rule_filters
from ..wiki.control import wiki_query, wiki_status
from ..review_memory.identity import (
    candidate_projection,
    project_id,
    review_subject_id,
    stable_id,
    utc_now,
)
from ..review_memory.store import ReviewMemoryStore

logger = logging.getLogger(__name__)

ALLOWED_VALIDATION_STATUSES = {
    "validated",
    "needs_review",
    "uncertain",
    "unvalidated",
    "pending",
    "rejected",
}

DASHBOARD_TEXT_LIMITS = {
    "dedup_key": 240,
    "category": 80,
    "normalized_category": 80,
    "subcategory": 80,
    "defect_class": 80,
    "code_snippet": 12000,
    "reasoning": 10000,
    "reasoning_process": 10000,
    "validation_reasoning": 10000,
    "llm_explanation": 4000,
    "promotion_review_reason": 2000,
    "user_rebuttal": 10000,
    "description": 5000,
    "root_cause": 5000,
    "suggested_fix": 5000,
    "guard_analysis": 4000,
    "exploit_scenario": 4000,
}

DASHBOARD_ISSUE_FIELDS = (
    "title",
    "severity",
    "id",
    "candidate_id",
    "candidate_source",
    "finding_kind",
    "build_context_id",
    "candidate_disposition",
    "suppression_metadata",
    "reopened_after_code_drift",
    "prior_human_rejection_summary",
    "function",
    "location",
    "category",
    "subcategory",
    "description",
    "root_cause",
    "suggested_fix",
    "reasoning",
    "reasoning_process",
    "code_snippet",
    "validation_status",
    "validation_source",
    "attribution",
    "validation_reasoning",
    "llm_explanation",
    "promotion_review_reason",
    "user_rebuttal",
    "confidence",
    "impact_level",
    "dedup_key",
    "stable_fingerprint",
    "defect_class",
    "rule",
    "rule_id",
    "rule_engine",
    "rule_revision",
    "rule_source",
    "rule_status",
    "rule_catalog_version",
    "rule_catalog_sha256",
    "skill",
    "candidate_kind",
    "signal_source",
    "native_rule_id",
    "cwe",
    "source",
    "sink",
    "guard_analysis",
    "exploit_scenario",
    "final_score",
    "file",
    "line",
    "start_line",
    "end_line",
    "entry_function",
    "sink_function",
    "target_function",
    "analyzed_from",
    "reachable_from_entry",
    "internal_sink_lifted",
    "normalized_category",
    "source_loc",
    "sink_loc",
)

DASHBOARD_ARRAY_FIELDS = (
    "wiki_excerpts",
    "positive_evidence",
    "negative_evidence",
    "evidence_refs",
    "call_path",
    "path_constraints",
    "call_paths",
)

# The queue filters and sorts on descriptions, coordinates, labels and scores.
# The selected Markdown document supplies the long narrative sections.
_QUEUE_FIELDS = tuple(
    key
    for key in DASHBOARD_ISSUE_FIELDS
    if key
    not in {
        "suggested_fix",
        "reasoning",
        "reasoning_process",
        "code_snippet",
        "llm_explanation",
        "guard_analysis",
        "exploit_scenario",
        "promotion_review_reason",
    }
)

# Keep location fallbacks and the fields used by MCP search/facets. Evidence
# and Wiki text are requested separately when the user opens a detail.
_CARD_FIELDS = (
    "title",
    "severity",
    "impact_level",
    "function",
    "location",
    "file",
    "line",
    "start_line",
    "end_line",
    "sink_loc",
    "category",
    "description",
    "root_cause",
    "validation_status",
    "validation_source",
    "cwe",
    "candidate_disposition",
    "suppression_metadata",
)

DASHBOARD_EVIDENCE_PACK_FIELDS = (
    "checker",
    "build_context_id",
    "candidate_source",
    "candidate_is_conclusion",
    "validation_required",
    "final_score",
    "score",
    "entry_function",
    "sink_function",
    "target_function",
    "resource",
    "resource_kind",
    "path",
    "source_path",
    "value_flow",
    "lifecycle_pair",
    "ast_cfg",
    "clang_matcher_fact",
    "semantic_overlay_evidence",
)


def empty_report() -> Dict[str, Any]:
    return {
        "issues": [],
        "issues_by_severity": {"critical": [], "high": [], "medium": [], "low": []},
    }


class ConfigService:
    """Read and write the structured dashboard config document."""

    def __init__(
        self,
        config_path: Optional[Path] = None,
        *,
        default_name: str = "zscope.yaml",
        scan_depth: Optional[str] = None,
    ):
        self.config_path = Path(config_path).resolve() if config_path else None
        self.default_name = default_name
        self.scan_depth = scan_depth

    @property
    def path(self) -> Path:
        return self.config_path or Path(self.default_name)

    def load_document(self) -> Dict[str, Any]:
        path = self.path
        if not path.exists():
            return {}
        if yaml is None:
            raise RuntimeError("PyYAML is required for structured config editing")
        content = path.read_text(encoding="utf-8")
        data = yaml.safe_load(content) if content.strip() else {}
        return data if isinstance(data, dict) else {}

    def save_document(self, data: Dict[str, Any]) -> None:
        save_document_data(self.path, data, expand_environment=False)

    def structured_payload(self) -> Dict[str, Any]:
        # Validate the formal document without forcing multi-target execution.
        if self.path.exists() and self.path.read_text(encoding="utf-8").strip():
            validate_document_file(self.path, expand_environment=False)
        payload = read_structured_document(self.path)
        payload["config_path"] = str(self.path.resolve())
        document = payload["config"]
        multi_target = (
            document.get("config_version") == 3
            and len((document.get("project") or {}).get("targets") or []) != 1
        )
        effective = None
        if document and not multi_target:
            overrides: Dict[str, Any] = {}
            if self.scan_depth is not None:
                overrides["scan_depth"] = self.scan_depth
            try:
                effective = ConfigLoader.load(str(self.path), **overrides)
            except (ValueError, TypeError, KeyError) as exc:
                payload["execution_error"] = str(exc)
        if effective is not None:
            payload["effective_scan"] = {
                "depth": effective.scan.depth,
                "depth_source": effective.scan.depth_source,
                "rollout": rollout_runtime_policy(effective),
            }
            payload["llm_usage"] = scan_token_usage_snapshot(effective)
        return payload

    def read_text(self) -> Dict[str, str]:
        path = self.path
        if not path.exists():
            return {"content": ""}
        return {"content": path.read_text(encoding="utf-8")}

    def prepare_project(self) -> Dict[str, Any]:
        if self.scan_depth is None:
            from ..config.v3_preparation import prepare_saved_config

            return prepare_saved_config(str(self.path))
        from ..config.preparation import prepare_project

        overrides = {"scan_depth": self.scan_depth} if self.scan_depth is not None else {}
        config = ConfigLoader.load(str(self.path), read_only=True, **overrides)
        return prepare_project(config, self.path)

    def write_text(self, content: str) -> Dict[str, Any]:
        self._validate_and_replace(content)
        return {"success": True, "path": str(self.path)}

    def _validate_and_replace(self, content: str) -> None:
        save_document_text(self.path, content, expand_environment=False)


class RuleService:
    """Return the immutable effective rule catalog used by the current config."""

    def __init__(self, config_path: Optional[Path] = None, *, default_name: str = "zscope.yaml"):
        self.config_path = Path(config_path).resolve() if config_path else None
        self.default_name = default_name

    @property
    def path(self) -> Path:
        return self.config_path or Path(self.default_name)

    def payload(self, query: str = "") -> Dict[str, Any]:
        """Load the current config and apply read-only catalog query filters."""

        params = parse_qs(query, keep_blank_values=True)
        filters = {
            name: str((params.get(name) or [""])[0]).strip()
            for name in ("language", "engine", "skill", "status", "q")
        }
        validate_rule_filters(filters)

        config = ConfigLoader.load(str(self.path))
        effective = getattr(config, "effective_rules", None)
        if effective is None:
            raise RuntimeError("rule preflight did not produce an EffectiveRuleSet")
        return query_effective_rules(
            effective,
            language=filters["language"],
            engine=filters["engine"],
            skill=filters["skill"],
            status=filters["status"],
            query=filters["q"],
        )


class WikiControlService:
    """Expose only read-only Wiki status and bounded candidate-context query."""

    def __init__(self, config_path: Optional[Path] = None, *, default_name: str = "zscope.yaml"):
        self.config_path = Path(config_path).resolve() if config_path else None
        self.default_name = default_name

    @property
    def path(self) -> Path:
        return self.config_path or Path(self.default_name)

    def _config(self) -> Any:
        return ConfigLoader.load(str(self.path))

    def status_payload(self) -> Dict[str, Any]:
        config = self._config()
        wiki = config.project.wiki
        return wiki_status(config.project.project_root, state_dir=wiki.state_dir)

    def query_payload(self, query: str) -> Dict[str, Any]:
        params = parse_qs(query, keep_blank_values=True, max_num_fields=64)
        unknown = sorted(set(params) - {"subject", "fact_kind", "candidate_file", "max_tokens"})
        if unknown:
            raise ValueError(f"unsupported Wiki query fields: {unknown}")
        subjects = [str(item).strip() for item in params.get("subject", ()) if str(item).strip()]
        if not subjects or len(subjects) > 32 or any(len(item) > 300 for item in subjects):
            raise ValueError("subject must be provided 1-32 times and be at most 300 characters")
        fact_kind = str((params.get("fact_kind") or ["unknown"])[0] or "unknown").strip()
        if len(fact_kind) > 80:
            raise ValueError("fact_kind must be at most 80 characters")
        candidate_file = (
            str((params.get("candidate_file") or [""])[0] or "").replace("\\", "/").strip()
        )
        if candidate_file.startswith("/") or ".." in Path(candidate_file).parts:
            raise ValueError("candidate_file must be project-root relative")

        config = self._config()
        wiki = config.project.wiki
        raw_values = params.get("max_tokens")
        raw_limit: Optional[str] = raw_values[0] if raw_values else None
        try:
            max_tokens = None if raw_limit is None else int(raw_limit)
        except (TypeError, ValueError) as exc:
            raise ValueError("max_tokens must be an integer") from exc
        if max_tokens is not None and max_tokens < 256:
            raise ValueError("max_tokens must be at least 256")
        root = config.project.project_root
        return wiki_query(
            root,
            subjects=subjects,
            fact_kind=fact_kind,
            candidate_file=candidate_file,
            max_tokens=max_tokens,
            project_id=str(config.project.project_id or root.name),
            state_dir=wiki.state_dir,
            imports_dir=wiki.imports_dir,
            project_brief_enabled=wiki.compiler_enabled and wiki.project_brief_enabled,
            overrides={
                "exclude": list(wiki.document_exclude),
                "explanatory": list(wiki.explanatory_overrides),
                "generated": list(wiki.generated_overrides),
            },
            max_file_bytes=wiki.max_file_bytes,
            max_files=wiki.max_files,
            max_total_bytes=wiki.max_total_bytes,
        )


class WorkbookService:
    """Normalize workbook payloads for dashboard editing."""

    def __init__(self, user_config_store: Any = None):
        self.user_config_store = user_config_store

    def path(self) -> Optional[Path]:
        store = self.user_config_store
        if not store:
            return None
        workbook = getattr(store, "workbook", None)
        path = getattr(workbook, "path", None)
        return Path(path) if path else None

    def payload(self) -> Dict[str, Any]:
        store = self.user_config_store
        if not store:
            return self.empty_payload()
        rows = store.workbook.read_rows()
        normalized_rows = {name: list(rows.get(name, [])) for name in SHEET_HEADERS}
        return {
            "headers": SHEET_HEADERS,
            "rows": normalized_rows,
            "sheets": [
                {
                    "name": name,
                    "headers": headers,
                    "rows": normalized_rows.get(name, []),
                }
                for name, headers in SHEET_HEADERS.items()
            ],
        }

    def write_payload(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        if not self.user_config_store:
            raise RuntimeError("Config store not available")
        rows = self.rows_from_payload(payload)
        self.user_config_store.workbook.write_rows(rows)
        return self.payload()

    def import_bytes(self, data: bytes) -> Dict[str, Any]:
        store = self.user_config_store
        if not store:
            raise RuntimeError("Config store not available")
        if not data:
            raise ValueError("Uploaded workbook is empty")
        path = self.path()
        if path is None:
            raise RuntimeError("Workbook path not available")
        tmp_path = path.with_suffix(".upload.tmp.xlsx")
        try:
            tmp_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_path.write_bytes(data)
            rows = type(store.workbook)(tmp_path).read_rows()
            store.workbook.write_rows(rows)
        finally:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        return self.payload()

    def download_bytes(self) -> bytes:
        store = self.user_config_store
        if not store:
            raise RuntimeError("Config store not available")
        path = self.path()
        if path is None:
            raise RuntimeError("Workbook path not available")
        if not path.exists():
            store.workbook.write_rows({name: [] for name in SHEET_HEADERS})
        return path.read_bytes()

    @staticmethod
    def empty_payload() -> Dict[str, Any]:
        return {
            "headers": SHEET_HEADERS,
            "rows": {name: [] for name in SHEET_HEADERS},
            "sheets": [
                {"name": name, "headers": headers, "rows": []}
                for name, headers in SHEET_HEADERS.items()
            ],
        }

    @staticmethod
    def rows_from_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
        rows = payload.get("rows")
        if isinstance(rows, dict):
            return {name: list(rows.get(name, [])) for name in SHEET_HEADERS}
        sheets = payload.get("sheets")
        if isinstance(sheets, list):
            by_name = {}
            for sheet in sheets:
                if isinstance(sheet, dict) and sheet.get("name") in SHEET_HEADERS:
                    by_name[sheet["name"]] = sheet.get("rows", [])
            return {name: list(by_name.get(name, [])) for name in SHEET_HEADERS}
        raise ValueError("Expected workbook rows or sheets")


class UserConfigService:
    """CRUD helpers for dashboard-editable user configuration resources."""

    def __init__(self, user_config_store: Any = None):
        self.user_config_store = user_config_store

    def warnings_payload(self) -> Dict[str, Any]:
        store = self.user_config_store
        if not store:
            return {"items": []}
        return {"items": store.list_config_warnings()}

    def clear_warnings(self) -> tuple[int, Dict[str, Any]]:
        store = self.user_config_store
        if not store:
            return 400, {"success": False, "error": "Config store not available"}
        store.clear_config_warnings()
        return 200, {"success": True}

    def list_resource(self, resource: str) -> tuple[int, Dict[str, Any]]:
        store = self.user_config_store
        if not store:
            return 200, {"items": []}
        dispatch = {
            "external_functions": store.list_external_functions,
            "paired_functions": store.list_paired_functions,
            "pointer_targets": store.get_pointer_targets,
            "function_intents": store.list_function_intents,
        }
        fn = dispatch.get(resource)
        if not fn:
            return 404, {"success": False, "error": f"Unknown user config resource: {resource}"}
        return 200, {"items": fn()}

    def upsert_resource(self, resource: str, payload: Dict[str, Any]) -> tuple[int, Dict[str, Any]]:
        store = self.user_config_store
        if not store:
            return 400, {"success": False, "error": "Config store not available"}
        try:
            if resource == "external_functions":
                store.upsert_external_function(
                    payload["func_name"],
                    payload.get("description", ""),
                    library=payload.get("library", ""),
                    memory_behavior=payload.get("memory_behavior"),
                    concurrency_behavior=payload.get("concurrency_behavior"),
                    return_semantics=payload.get("return_semantics", ""),
                )
            elif resource == "paired_functions":
                store.upsert_paired_function(
                    payload["category"],
                    payload["acquire_func"],
                    payload["release_func"],
                    payload.get("description", ""),
                )
            elif resource == "pointer_targets":
                store.upsert_pointer_target(
                    payload["pointer_location"],
                    payload.get("scope", "local"),
                    payload.get("target_functions", []),
                    payload.get("context", ""),
                )
            elif resource == "function_intents":
                store.upsert_function_intent(
                    payload["func_name"],
                    payload.get("file_path", ""),
                    caller_constraints=payload.get("caller_constraints"),
                    concurrency_group=payload.get("concurrency_group", ""),
                    concurrent_with=payload.get("concurrent_with"),
                    notes=payload.get("notes", ""),
                )
            else:
                return 404, {"success": False, "error": f"Unknown user config resource: {resource}"}
        except KeyError as exc:
            return 400, {"success": False, "error": f"Missing field: {exc}"}
        return 200, {"success": True}

    def delete_resource(self, resource: str, payload: Dict[str, Any]) -> tuple[int, Dict[str, Any]]:
        store = self.user_config_store
        if not store:
            return 400, {"success": False, "error": "Config store not available"}
        try:
            if resource == "external_functions":
                store.delete_external_function(payload["func_name"])
            elif resource == "paired_functions":
                store.delete_paired_function(payload["id"])
            elif resource == "pointer_targets":
                store.delete_pointer_target(payload["id"])
            elif resource == "function_intents":
                store.delete_function_intent(
                    payload["func_name"],
                    payload.get("file_path", ""),
                )
            else:
                return 404, {"success": False, "error": f"Unknown user config resource: {resource}"}
        except KeyError as exc:
            return 400, {"success": False, "error": f"Missing field: {exc}"}
        return 200, {"success": True}


class CpgService:
    """Dashboard-facing CPG backend status and build operations."""

    def __init__(self, code_index: Any = None, project_config: Any = None, *, index_factory: Any = None):
        self.code_index = code_index
        self.project_config = project_config
        self._index_factory = index_factory
        self._index_lock = threading.Lock()

    @property
    def backend(self) -> Any:
        return getattr(self.code_index, "backend", None) if self.code_index else None

    def status_payload(self) -> Dict[str, Any]:
        backend = self.backend
        if not backend:
            return {"status": "unavailable", "error": None}
        error = None
        joern_client = getattr(backend, "joern_client", None)
        if joern_client is not None:
            error = getattr(joern_client, "cpg_error", None)
        return {"status": backend.status(), "error": error}

    def build(self) -> tuple[int, Dict[str, Any]]:
        if self.code_index is None and self._index_factory is not None:
            with self._index_lock:
                if self.code_index is None:
                    try:
                        self.code_index = self._index_factory()
                    except (ValueError, OSError, RuntimeError) as exc:
                        return 400, {"success": False, "error": str(exc)}
        backend = self.backend
        if not backend:
            return 400, {"success": False, "error": "Backend not available"}
        if not self.project_config:
            return 400, {"success": False, "error": "Project config not available"}

        joern_client = getattr(backend, "joern_client", None)
        importer = getattr(joern_client, "import_cpg_async", None)
        if not callable(importer):
            return 400, {
                "success": False,
                "error": "Current backend does not support async CPG build",
            }

        project_root = str(getattr(self.project_config, "project_root", ""))
        compile_commands = getattr(self.project_config, "compile_commands_path", None)
        cc_path = str(compile_commands) if compile_commands else None
        importer(project_root, project_root, cc_path)
        return 200, {"success": True, "status": "building"}

    def close(self) -> None:
        if self.code_index is not None:
            close = getattr(self.code_index, "close", None)
            if callable(close):
                close()


class SourceSnippetService:
    """Resolve and slice source files visible to the dashboard."""

    def __init__(self, project_config: Any = None):
        self.project_config = project_config

    def search_roots(self) -> list[Path]:
        roots: list[Path] = []
        if self.project_config:
            for attr in ("project_root",):
                value = getattr(self.project_config, attr, None)
                if value:
                    roots.append(Path(value))
            for value in getattr(self.project_config, "include_paths", []) or []:
                roots.append(Path(value))
        if not roots:
            roots.extend([Path.cwd(), repo_root()])

        unique: list[Path] = []
        seen: set[str] = set()
        for root in roots:
            try:
                resolved = root.resolve()
            except OSError:
                continue
            key = str(resolved).lower()
            if key not in seen and resolved.exists():
                unique.append(resolved)
                seen.add(key)
        return unique

    def resolve_source_file(
        self, raw_path: str, *, roots: list[Path] | None = None
    ) -> Optional[Path]:
        if not raw_path:
            return None
        normalized = raw_path.replace("\\", "/").strip()
        requested = Path(normalized)
        if roots is None:
            roots = self.search_roots()
        candidates = [requested] if requested.is_absolute() else [root / requested for root in roots]
        if normalized.endswith(".ph"):
            candidates += [path.with_suffix(".h") for path in candidates]

        for candidate in candidates:
            try:
                resolved = candidate.resolve()
            except OSError:
                continue
            if any(resolved.is_relative_to(root) for root in roots) and resolved.is_file():
                return resolved
        return None

    @staticmethod
    def _read_range(
        stream: TextIO, first: int, last: int, offsets: list[int] | None = None
    ) -> tuple[int, list[dict[str, Any]]]:
        # TextIO seek cookies preserve UTF-8 decoder state and universal newlines.
        # A sparse index avoids reading from line one for each new location.
        stride = 128
        number = 0
        if offsets is not None:
            block = min((first - 1) // stride, len(offsets) - 1)
            stream.seek(offsets[block])
            number = block * stride
        lines = []
        while number < last:
            line = stream.readline()
            if not line:
                break
            number += 1
            if offsets is not None and number == len(offsets) * stride:
                offsets.append(stream.tell())
            if number >= first:
                lines.append({"no": number, "text": line.removesuffix("\n")})
        return number, lines

    @contextmanager
    def export_reader(
        self, *, context: int, max_lines: int
    ) -> Iterator[Callable[[dict[str, Any]], dict[str, Any] | None]]:
        """Keep only a bounded number of open sources and their sparse line indexes."""
        roots = self.search_roots()
        files: OrderedDict[str, tuple[TextIO, list[int]] | None] = OrderedDict()

        def read(location: dict[str, Any]) -> dict[str, Any] | None:
            raw = location["path"]
            try:
                if raw not in files:
                    if len(files) >= 256:
                        _, oldest = files.popitem(last=False)
                        if oldest:
                            oldest[0].close()
                    path = self.resolve_source_file(raw, roots=roots)
                    files[raw] = (
                        (path.open(encoding="utf-8", errors="ignore"), [0]) if path else None
                    )
                files.move_to_end(raw)
                source = files[raw]
                if source is None:
                    return None
                stream, offsets = source
                first = max(1, location["start"] - context)
                last = min(location["end"], location["start"] + max_lines - 1) + context
                return {"lines": self._read_range(stream, first, last, offsets)[1]}
            except OSError:
                return None

        try:
            yield read
        finally:
            for source in files.values():
                if source:
                    source[0].close()

    def snippet_payload(self, query: str) -> tuple[int, Dict[str, Any]]:
        parsed_query = parse_qs(query)
        raw_path = str((parsed_query.get("path") or [""])[0] or "")
        source_path = self.resolve_source_file(raw_path)
        if not source_path:
            return 404, {"success": False, "error": f"source file not found: {raw_path}"}
        try:
            start = int((parsed_query.get("start") or ["1"])[0] or "1")
            end = int((parsed_query.get("end") or [str(start)])[0] or start)
            context = int((parsed_query.get("context") or ["6"])[0] or "6")
        except ValueError:
            return 400, {"success": False, "error": "invalid line range"}
        start = max(1, start)
        end = max(start, end)
        snippet_start = max(1, start - max(context, 0))
        limit = end + max(context, 0)
        try:
            with source_path.open(encoding="utf-8", errors="ignore") as stream:
                snippet_end, lines = self._read_range(stream, snippet_start, limit)
        except OSError as exc:
            return 500, {"success": False, "error": str(exc)}
        if not snippet_end:
            return 200, {
                "success": True,
                "path": raw_path,
                "resolved_path": str(source_path),
                "lines": [],
            }
        return 200, {
            "success": True,
            "path": raw_path,
            "resolved_path": str(source_path),
            "start": start,
            "end": end,
            "snippet_start": snippet_start,
            "snippet_end": snippet_end,
            "lines": lines,
            "code_snippet": "\n".join(str(line["text"]) for line in lines),
        }


class ReportFeedbackService:
    """Persist dashboard validation feedback into reports, snapshots, and user DB."""

    def __init__(
        self,
        user_config_store: Any = None,
        snapshot_store: Any = None,
        *,
        report_filename: str = "zscope_batch_report.json",
        project_config: Any = None,
    ):
        self.user_config_store = user_config_store
        self.snapshot_store = snapshot_store
        self.project_config = project_config
        self.review_memory_store = None
        review_config = getattr(project_config, "review_memory", None)
        if review_config is not None and getattr(review_config, "mode", "off") != "off":
            try:
                self.review_memory_store = ReviewMemoryStore(
                    project_config.project_root, review_config.state_dir, baseline_store=user_config_store
                )
            except Exception:
                self.review_memory_store = None
        self.report_filename = report_filename
        self.index_progress = IndexProgress()
        from .review_reports import PreparedDownloads

        self.prepared_downloads = PreparedDownloads()
        self.export_progress: dict[str, dict[str, int]] = {}
        self.import_progress: dict[str, dict[str, Any]] = {}
        self._report_cache_lock = threading.RLock()
        self._report_cache_key: Optional[tuple[Any, ...]] = None
        self._report_cache: Optional[Dict[str, Any]] = None
        self._derived_cache_key: Optional[tuple[Any, ...]] = None
        self._derived_caches: Dict[str, Any] = {}
        self._ref_identities: Dict[str, tuple[str, str]] = {}
        self._preserve_structure_on_save = False

    def _ref_identities_cache(self) -> Dict[str, tuple[str, str]]:
        if len(self._ref_identities) > 200_000:
            self._ref_identities.clear()
        return self._ref_identities

    @staticmethod
    def _report_file_stamp_from_stat(
        report_path: Path, stat: os.stat_result
    ) -> tuple[Any, ...]:
        digest = ""
        # Large reports are atomically replaced. A time-dependent digest would
        # read the entire file here and invalidate the cache again a second later.
        if stat.st_size <= 1024 * 1024:
            hasher = hashlib.blake2b(digest_size=16)
            with report_path.open("rb") as handle:
                while chunk := handle.read(1024 * 1024):
                    hasher.update(chunk)
            digest = hasher.hexdigest()
        return (
            str(report_path.resolve()),
            stat.st_dev,
            stat.st_ino,
            stat.st_mtime_ns,
            stat.st_ctime_ns,
            stat.st_size,
            digest,
        )

    @classmethod
    def _report_file_stamp(cls, report_path: Path) -> tuple[Any, ...]:
        return cls._report_file_stamp_from_stat(report_path, report_path.stat())

    def invalidate_report_cache(self) -> None:
        with self._report_cache_lock:
            self._report_cache_key = None
            self._report_cache = None
            self._derived_cache_key = None
            self._derived_caches.clear()

    def release_idle_report_cache(self) -> bool:
        """Discard reusable data without waiting for another tab's read or edit."""
        if not self._report_cache_lock.acquire(blocking=False):
            return False
        try:
            self.invalidate_report_cache()
            if self.snapshot_store is not None:
                self.snapshot_store.clear_read_cache()
            return True
        finally:
            self._report_cache_lock.release()

    def load_report(self, *, require_report: bool = False) -> Dict[str, Any]:
        """Only a missing report may use the optional empty fallback."""
        with self._report_cache_lock:
            report_path = Path(self.report_filename)
            try:
                cache_key = self._report_file_stamp(report_path)
            except FileNotFoundError:
                self.invalidate_report_cache()
                if require_report:
                    raise
                return empty_report()
            if self._report_cache_key == cache_key and self._report_cache is not None:
                return self._report_cache
            # Drop the previous generation's index before building its replacement.
            self.invalidate_report_cache()
            try:
                from ..reporting.json_io import LARGE_REPORT_BYTES, read_report, require_findings_report

                raw_report = read_report(report_path, indexed=True, progress=self.index_progress)
            except json.JSONDecodeError:
                if report_path.stat().st_size >= LARGE_REPORT_BYTES:
                    raise
                text = report_path.read_text(encoding="utf-8")
                if not text.lstrip().startswith("```"):
                    raise
                from ..reporting.shared_objects import decode_storage

                raw_report = decode_storage(json.loads(strip_json_code_fence(text)))
            report = require_findings_report(raw_report)
            self._report_cache_key = cache_key
            self._report_cache = report
            return report

    def cached_report_value(
        self, namespace: str, builder: Callable[[Dict[str, Any]], Any], *, require_report: bool = False
    ) -> Any:
        with self._report_cache_lock:
            report = self.load_report(require_report=require_report)
            key = self._report_cache_key
            if key is None:
                return builder(report)
            if self._derived_cache_key != key:
                self._derived_cache_key = key
                self._derived_caches.clear()
            if namespace not in self._derived_caches:
                self._derived_caches[namespace] = builder(report)
            return self._derived_caches[namespace]

    def save_report(self, report: Dict[str, Any]) -> None:
        from ..reporting.json_io import require_findings_report, write_report_atomic_indexed

        with self._report_cache_lock:
            report_path = Path(self.report_filename)
            _timings, indexed_handle = write_report_atomic_indexed(report_path, report)
            if indexed_handle is not None:
                hot_report, written_stat = indexed_handle
                try:
                    require_findings_report(hot_report)
                    new_stamp = self._report_file_stamp_from_stat(report_path, written_stat)
                except (OSError, ValueError):
                    self.invalidate_report_cache()
                    return
                preserved: Dict[str, Any] = {}
                if (
                    self._preserve_structure_on_save
                    and self._report_cache_key is not None
                    and self._derived_cache_key == self._report_cache_key
                ):
                    for key in ("coverage", "review_memory:counts", "review_memory:finding_index"):
                        if key in self._derived_caches:
                            preserved[key] = self._derived_caches[key]
                    for key in ("review_catalog", "review_detail_catalog"):
                        entry = self._derived_caches.get(key)
                        if (
                            isinstance(entry, tuple)
                            and len(entry) == 5
                            and hasattr(entry[2], "rebind")
                        ):
                            preserved[key] = (
                                hot_report,
                                entry[1],
                                entry[2].rebind(hot_report),
                                entry[3],
                                entry[4],
                            )
                self._report_cache_key = new_stamp
                self._report_cache = hot_report
                if preserved:
                    self._derived_cache_key = new_stamp
                    self._derived_caches = preserved
                else:
                    self._derived_cache_key = None
                    self._derived_caches.clear()
                return
            self.invalidate_report_cache()

    def report_for_edit(self) -> Dict[str, Any]:
        """Read an isolated working copy while the caller holds the report lock."""
        path = Path(self.report_filename)
        if self._report_cache is not None and path.is_file():
            isolated = verified_edit_copy(path, self._report_cache)
            if isolated is not None:
                return isolated
        self.invalidate_report_cache()
        report = self.load_report()
        self.invalidate_report_cache()
        return report

    @staticmethod
    def _lightweight_report(report: Dict[str, Any], *, instances: bool = True) -> Dict[str, Any]:
        def summary_fields(value: Any) -> Any:
            # Both sections also contain the full scan trace and per-call logs.
            if isinstance(value, dict):
                return {
                    name: field
                    for name, field in value.items()
                    if not isinstance(field, (dict, list))
                }
            return value

        report_views = report.get("report_views")
        compact_views: Dict[str, Any] = {}
        if isinstance(report_views, dict):
            for name, view in report_views.items():
                if not isinstance(view, dict):
                    continue
                compact_views[name] = {
                    key: view[key]
                    for key in dict.keys(view)
                    if key not in {"issues", "issues_by_severity"}
                }

        raw_metadata = report.get("metadata")
        metadata: Dict[str, Any] = raw_metadata if isinstance(raw_metadata, dict) else {}
        return {
            "entry_function": report.get("entry_function"),
            "overall_verdict": report.get("overall_verdict"),
            "finding_status": report.get("finding_status"),
            "completeness": report.get("completeness"),
            "scan_outcome": report.get("scan_outcome"),
            "summary": summary_fields(report.get("summary")),
            "report_views": compact_views,
            "run_manifest": summary_fields(report.get("run_manifest")),
            "needs_review_governance": report.get("needs_review_governance"),
            "metadata": {
                "report_view_summary": metadata.get("report_view_summary"),
                **(
                    {key: metadata.get(key) for key in ("entry_instances", "job")}
                    if instances
                    else {}
                ),
            },
        }

    def selected_view_payload(self, path: str) -> Dict[str, Any]:
        from urllib.parse import urlparse

        view = selected_report_view(path)
        query = parse_qs(urlparse(path).query)
        projection = (query.get("projection") or [""])[0]
        if projection not in {"overview", "coverage", "queue"}:
            projection = ""
        full_report = str((query.get("full_report") or [""])[0]).lower() in {
            "1",
            "true",
            "yes",
        }

        def project(report: Dict[str, Any]) -> Dict[str, Any]:
            # Coverage is independent of the active tab. In particular its deferred
            # count requires a pass over the whole terminal-state collection.
            coverage = self._derived_caches.get("coverage")
            payload = self.project_report(
                report,
                self.report_filename,
                view=view,
                coverage=coverage,
                projection=projection,
                ref_cache=self._ref_identities_cache(),
            )
            if report is self._report_cache:
                self._derived_caches["coverage"] = payload["coverage"]
            return payload

        try:
            if full_report:
                result = self.project_report(
                    self.load_report(require_report=True), self.report_filename, view=view, full_report=True
                )
            else:
                result = self.cached_report_value(
                    f"findings:{view}:{projection}", project, require_report=True
                )
        except FileNotFoundError:
            return {
                **self.project_report(empty_report(), self.report_filename, view=view),
                "report_available": False,
                "report_status": "missing",
                "report_id": None,
                "partial": False,
            }
        from ..orchestration.validation_store import PARTIAL_ID_PREFIX

        partial = result["report_id"].startswith(PARTIAL_ID_PREFIX)
        result = {
            **result,
            "report_available": not partial,
            "report_status": "partial" if partial else "available",
            "partial": partial,
        }
        if view == SUPPRESSED_REPORT_VIEW and "findings" in result:
            # Origin reviews can change without replacing the report.
            result = {**result, "findings": [dict(item) for item in result["findings"]]}
            self.add_origin_rebuttals(result["findings"])
        return result

    def add_origin_rebuttals(self, findings: list[Dict[str, Any]]) -> None:
        if self.review_memory_store is not None:
            requests = []
            for item in findings:
                metadata = item.get("suppression_metadata") or {}
                origins = metadata.get("origin_review_ids") or []
                if isinstance(origins, list):
                    requests.append((item, [rid for rid in origins[:4] if isinstance(rid, str)]))
            texts = self.review_memory_store.rebuttals(rid for _, ids in requests for rid in ids)
            for item, ids in requests:
                item["origin_rebuttals"] = [texts[rid] for rid in ids if rid in texts]

    @classmethod
    def project_report(
        cls,
        report: Dict[str, Any],
        report_filename: str,
        *,
        view: str = "with_needs_review",
        full_report: bool = False,
        coverage: Optional[Dict[str, Any]] = None,
        projection: str = "",
        ref_cache: Optional[Dict[str, tuple[str, str]]] = None,
    ) -> Dict[str, Any]:
        """Project an already bound report without consulting the live file."""
        from .review_reports import report_identity

        if full_report and projection == "detail":
            # Internal input for one issue report, never sent as a list.
            return {"report": report}
        findings = iter_findings_for_view(report, view)
        context = report_context_for(report)
        report_id = report_identity(report, report_filename)
        projected = (
            cls.project_finding(
                original,
                report,
                report_id,
                context,
                projection=projection,
                full_report=full_report,
                suppressed=view == SUPPRESSED_REPORT_VIEW,
                ref_cache=ref_cache,
            )
            for original in findings
        )
        return cls.findings_payload(
            report,
            report_id,
            view,
            projected,
            projection=projection,
            full_report=full_report,
            coverage=coverage,
        )

    @classmethod
    def project_finding(
        cls,
        original: Dict[str, Any],
        report: Dict[str, Any],
        report_id: str,
        context: Dict[str, Any],
        *,
        projection: str,
        full_report: bool = False,
        suppressed: bool = False,
        ref_cache: Optional[Dict[str, tuple[str, str]]] = None,
    ) -> Dict[str, Any]:
        from ..orchestration.validation_store import PARTIAL_ID_PREFIX
        from .review_reports import report_issue_identity

        acceptance = acceptance_for_issue(original, context)
        if not full_report and projection in {"overview", "coverage"}:
            return {"acceptance": acceptance}
        item = (
            original
            if full_report
            else cls._compact_issue(
                original,
                queue=projection in {"queue", "snapshot"},
                card=projection == "cards",
                suppressed=suppressed,
            )
        )
        ref_key = (
            getattr(original, "_ref_key", None)
            if isinstance(original, SharedDict) and not original._dirty
            else None
        )
        if ref_key is not None and ref_cache is not None and ref_key in ref_cache:
            raw_id, build_id = ref_cache[ref_key]
            computed_id = (
                f"{PARTIAL_ID_PREFIX}{raw_id}" if report.get("report_status") == "partial" else raw_id
            )
        else:
            raw_id = issue_identity(original)
            build_id = issue_build_context_id(original)
            if ref_key is not None and ref_cache is not None:
                ref_cache[ref_key] = (raw_id, build_id)
            computed_id = (
                f"{PARTIAL_ID_PREFIX}{raw_id}"
                if report.get("report_status") == "partial"
                else report_issue_identity(report, original)
            )
        return dict(
            item,
            issue_id=computed_id,
            report_id=report_id,
            build_context_id=build_id,
            acceptance=acceptance,
        )

    @classmethod
    def findings_payload(
        cls,
        report: Dict[str, Any],
        report_id: str,
        view: str,
        projected: Iterable[Dict[str, Any]],
        *,
        projection: str,
        full_report: bool = False,
        coverage: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if not full_report and projection in {"overview", "coverage"}:
            counts = Counter(item["acceptance"]["state"] for item in projected)
            result = {
                "projection": projection,
                "report_id": report_id,
                "view": view,
                "acceptance_counts": dict(counts),
                "issue_count": sum(counts.values()),
                "coverage": coverage if coverage is not None else acceptance_coverage(report),
            }
            if projection == "coverage":
                result["report"] = {"metadata": cls._instance_metadata(report)}
            return result
        queue = not full_report and projection in {"queue", "snapshot", "cards"}
        summary = report if full_report else cls._lightweight_report(report, instances=not queue)
        if not full_report and projection == "snapshot":
            summary["metadata"].update(cls._instance_metadata(report))
        return {
            **({"projection": "queue"} if not full_report and projection == "queue" else {}),
            "report": summary,
            "findings": list(projected),
            "report_id": report_id,
            "coverage": coverage if coverage is not None else acceptance_coverage(report),
            "view": view,
            "views": report_view_summary(report),
        }

    @staticmethod
    def _instance_metadata(report: Dict[str, Any]) -> Dict[str, Any]:
        """Keep identities and gaps intact. Omit per-candidate evidence from coverage."""

        def fields(row: Any, *names: str) -> Dict[str, Any]:
            if not isinstance(row, dict):
                return {}
            return {name: row[name] for name in names if name in row}

        def instances(source: Dict[str, Any]) -> list[Dict[str, Any]]:
            rows = source.get("instances")
            if not isinstance(rows, list):
                return []
            items = []
            for row in rows:
                if not isinstance(row, dict):
                    continue
                item = fields(
                    row,
                    "identity",
                    "source",
                    "function_name",
                    "function_names",
                    "usr",
                    "build_context_id",
                    "status",
                    "error",
                    "scope_gaps",
                    "blocked_consumers",
                    "candidate_count",
                )
                if isinstance(row.get("candidates"), list):
                    item["candidates"] = [
                        fields(c, "category", "defect_class") for c in row["candidates"]
                    ]
                items.append(item)
            return items

        metadata = fields(report.get("metadata"), "job", "entry_instances")
        plan = metadata.get("entry_instances")
        result = {
            "job": fields(
                metadata.get("job"),
                "schema",
                "job_id",
                "run_id",
                "executed_instances",
                "cached_instances",
            )
        }
        if isinstance(plan, dict):
            compact = fields(
                plan,
                "schema",
                "planned_instances",
                "scheduled_instances",
                "scan_coverage_complete",
                "gaps",
                "scan_coverage_reasons",
            )
            compact["instances"] = instances(plan)
            analysis = plan.get("instance_analysis")
            if isinstance(analysis, dict):
                compact["instance_analysis"] = {
                    **fields(
                        analysis,
                        "schema",
                        "scheduled_instances",
                        "analyzed_instances",
                        "instance_scope_complete",
                    ),
                    "instances": instances(analysis),
                }
            result["entry_instances"] = compact
        return result

    @classmethod
    def _compact_issue(
        cls,
        issue: Dict[str, Any],
        depth: int = 0,
        *,
        queue: bool = False,
        card: bool = False,
        suppressed: bool = False,
    ) -> Dict[str, Any]:
        compact: Dict[str, Any] = {}
        truncated_fields: list[str] = []

        fields = _CARD_FIELDS if card else _QUEUE_FIELDS if queue else DASHBOARD_ISSUE_FIELDS
        for key in fields:
            if key not in issue:
                continue
            if (
                queue
                and key == "validation_reasoning"
                and not suppressed
                and issue.get("candidate_disposition") not in SUPPRESSED_DISPOSITIONS
            ):
                continue
            value = issue[key]
            if isinstance(value, str):
                # Root cause is also the card title when no trigger summary
                # exists. Keep that fallback without shipping the whole section.
                if queue and key == "root_cause" and len(value) > 320:
                    compact_value = value[:320].rstrip() + "…"
                else:
                    compact_value = cls._compact_issue_text(key, value, issue)
                if compact_value != value:
                    truncated_fields.append(key)
                compact[key] = compact_value
            else:
                compact[key] = cls._compact_value(value, depth=1)

        if card:
            pack = issue.get("evidence_pack")
            if isinstance(pack, dict) and "path" in pack:
                compact["evidence_pack"] = {"path": cls._compact_value(pack["path"], depth=1)}
            return compact

        for key in () if queue else DASHBOARD_ARRAY_FIELDS:
            value = issue.get(key)
            if isinstance(value, list):
                compact[key] = cls._compact_value(value, depth=1)

        evidence_pack = issue.get("evidence_pack")
        if isinstance(evidence_pack, dict):
            compact_pack = {
                key: cls._compact_value(evidence_pack[key], depth=1)
                for key in (
                    ("final_score", "build_context_id") if queue else DASHBOARD_EVIDENCE_PACK_FIELDS
                )
                if key in evidence_pack
            }
            if compact_pack:
                compact["evidence_pack"] = compact_pack

        related = None if queue else issue.get("related_needs_review_observations")
        if isinstance(related, list) and depth < 1:
            compact["related_needs_review_observations"] = [
                cls._compact_issue(item, depth=depth + 1)
                for item in related[:6]
                if isinstance(item, dict)
            ]
            if len(related) > 6:
                compact["related_needs_review_omitted"] = len(related) - 6

        if truncated_fields:
            compact["_truncated_fields"] = truncated_fields
        return compact

    @classmethod
    def _compact_issue_text(cls, key: str, value: str, issue: Dict[str, Any]) -> str:
        if key == "dedup_key" and len(value) > DASHBOARD_TEXT_LIMITS["dedup_key"]:
            digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:24]
            return f"sha256:{digest}"
        if key in {"category", "normalized_category"} and len(value) > DASHBOARD_TEXT_LIMITS[key]:
            fallback = issue.get("subcategory") or issue.get("defect_class") or "unknown"
            return cls._compact_text(str(fallback), DASHBOARD_TEXT_LIMITS[key])
        return cls._compact_text(value, DASHBOARD_TEXT_LIMITS.get(key, 2000))

    @classmethod
    def _compact_value(cls, value: Any, depth: int = 0) -> Any:
        if isinstance(value, str):
            return cls._compact_text(value, 1200 if depth else 4000)
        if isinstance(value, (int, float, bool)) or value is None:
            return value
        if isinstance(value, list):
            max_items = 8 if depth > 0 else 16
            list_result = [
                cls._compact_value(item, depth + 1)
                for item in islice(iter_report_rows(value), max_items)
            ]
            if len(value) > max_items:
                list_result.append(f"... [truncated {len(value) - max_items} items]")
            return list_result
        if isinstance(value, dict):
            if depth >= 3:
                return cls._compact_json(value, 1200)
            dict_result = {
                str(key): cls._compact_value(value[key], depth + 1)
                for key in islice(dict.keys(value), 40)
            }
            omitted = len(value) - len(dict_result)
            if omitted > 0:
                dict_result["_truncated_keys"] = omitted
            return dict_result
        return cls._compact_text(str(value), 1200)

    @staticmethod
    def _compact_json(value: dict[str, Any], limit: int) -> str:
        """Match the existing prefix, count and digest without a full JSON string."""
        from ..reporting.json_stream import iter_json

        encoder = json.JSONEncoder(ensure_ascii=False, default=str)
        digest = hashlib.sha256()
        prefix = []
        length = 0
        for chunk in iter_json(encoder, value, transient=True):
            if length < limit:
                prefix.append(chunk[: limit - length])
            length += len(chunk)
            digest.update(chunk.encode())
        text = "".join(prefix)
        if length <= limit:
            return text
        return f"{text.rstrip()}... [truncated {length - limit} chars, sha256:{digest.hexdigest()[:12]}]"

    @staticmethod
    def _compact_text(value: str, limit: int) -> str:
        if len(value) <= limit:
            return value
        digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]
        return (
            f"{value[:limit].rstrip()}... [truncated {len(value) - limit} chars, sha256:{digest}]"
        )

    def persist_validation_feedback(
        self, updates: list[Any], *, progress: Callable[[str, int, int], None] | None = None
    ) -> Dict[str, Any]:
        from ..config.user_config_store import UserConfigStore

        with ExitStack() as stack:
            supersede = None
            writer = None
            if len(updates) > 1:
                if isinstance(self.review_memory_store, ReviewMemoryStore):
                    supersede = stack.enter_context(self.review_memory_store.validation_batch())
                if isinstance(self.user_config_store, UserConfigStore):
                    writer = stack.enter_context(self.user_config_store.baseline_writer())
            return self._persist_feedback(updates, supersede, writer=writer, progress=progress)

    def _persist_feedback(
        self,
        updates: list[Any],
        supersede: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        *,
        writer: Callable[[str, str, dict[str, Any]], None] | None = None,
        progress: Callable[[str, int, int], None] | None = None,
    ) -> Dict[str, Any]:
        from ..review_memory.quality import evaluate_rebuttal_quality

        store = self.user_config_store
        if not store:
            return {
                "db_available": False,
                "db_path": "",
                "baseline_upserts": 0,
                "suppression_upserts": 0,
            }
        result: Dict[str, Any] = {
            "db_available": True,
            "db_path": str(getattr(store, "db_path", "")),
            "baseline_upserts": 0,
            "suppression_upserts": 0,
            "review_memory_records": 0,
            "review_memory_errors": [],
            "review_memory_items": [],
        }
        for index, issue in enumerate(updates):
            if progress:
                progress("feedback", index, len(updates))
            if not isinstance(issue, dict):
                continue
            if len(updates) > 1:
                # Baseline and review archives serialize every field. A shared
                # child's deepcopy starts cold and retains any local edits.
                # Expand it for this write only, not on all pending updates.
                issue = {
                    key: deepcopy(value) if isinstance(value, (SharedDict, SharedList)) else value
                    for key, value in issue.items()
                }
            status, reasoning, rebuttal = normalize_validation(issue)
            quality = evaluate_rebuttal_quality(str(rebuttal or ""), issue) if status == "rejected" else None
            local_only = quality is not None and quality["tier"] == "low_quality"
            quality_fields = (
                {"rebuttal_quality": "local_only" if local_only else "pending_audit",
                 "quality_warnings": quality["reasons"]}
                if quality is not None else {}
            )
            suppression = issue.get("suppression_metadata") or {}
            overturn = status in {"validated", "needs_review"} and isinstance(suppression, dict) and suppression.get(
                "level"
            ) in {"same_site_baseline", "same_site_code_drift", "verified_pattern"}
            if overturn and self.review_memory_store is not None:
                try:
                    self.review_memory_store.record_overturn(
                        issue, pattern_id=suppression.get("pattern_id"), new_status=status,
                        reason=str(rebuttal or reasoning or status),
                    )
                except Exception as exc:
                    result["review_memory_errors"].append(str(exc))
            dedup_key = feedback_dedup_key(issue)
            if dedup_key:
                baseline_status = {
                    "validated": "true_positive",
                    "needs_review": "needs_review",
                    "uncertain": "uncertain",
                    "rejected": "false_positive",
                }.get(status)
                if baseline_status:
                    write = writer or store.upsert_finding_baseline
                    write(
                        dedup_key, baseline_status,
                        {**issue, **quality_fields, "user_rebuttal": rebuttal, "validation_source": "human"},
                    )
                    result["baseline_upserts"] += 1
            if status == "rejected" and not issue_build_context_id(issue):
                store.add_false_positive_suppression(
                    func_name=str(issue.get("function") or ""),
                    location=str(issue.get("location") or ""),
                    category=feedback_category(issue),
                    reason=str(rebuttal or reasoning or "user rejected finding"),
                    scope="finding",
                    rule=str(issue.get("rule") or issue.get("candidate_source") or ""),
                    note=str(issue.get("description") or ""),
                )
                result["suppression_upserts"] += 1
            if status == "rejected":
                if self.review_memory_store is not None:
                    try:
                        finding = dict(issue)
                        review_id = stable_id(
                            "review",
                            {
                                "project_id": project_id(self.project_config),
                                "issue_id": finding.get("issue_id") or finding.get("id"),
                                "dedup_key": dedup_key,
                                "build_context_id": issue_build_context_id(finding),
                                "rebuttal": rebuttal or "",
                            },
                        )
                        record = {
                            "schema_version": "zscope.review-record.v1",
                            "review_id": review_id,
                            "review_subject_id": review_subject_id(
                                {"project_id": project_id(self.project_config), "finding": finding}
                            ),
                            "project_id": project_id(self.project_config),
                            "repository_identity": {},
                            "finding": finding,
                            "candidate_snapshot": dict(finding),
                            "candidate_projection": candidate_projection(finding),
                            "user_rebuttal": str(rebuttal or ""),
                            "source_context": {
                                "source_context_fingerprint": finding.get(
                                    "source_context_fingerprint", ""
                                ),
                                "file": finding.get("file", finding.get("source", "")),
                                "function": finding.get("function", ""),
                                "snippet": finding.get("code_snippet", ""),
                            },
                            "evidence_refs": list(finding.get("evidence_refs") or []),
                            "status": "local_only" if local_only else "pending_extraction",
                            **quality_fields,
                            "created_at": utc_now(),
                        }
                        review_config = getattr(self.project_config, "review_memory", None)
                        enqueue = (
                            review_config is not None
                            and review_config.mode in {"extract", "active"}
                            and review_config.extraction == "auto_extract"
                            and not local_only
                        )
                        saved, job_id = self.review_memory_store.save_feedback(record, enqueue=enqueue)
                        result["review_memory_records"] += 1
                        result["review_memory_items"].append(
                            {
                                "review_id": saved["review_id"],
                                "extraction_status": saved["status"],
                                **{key: saved.get(key, value) for key, value in quality_fields.items()},
                                **(
                                    {"extraction_status": "queued", "job_id": job_id}
                                    if job_id
                                    else {}
                                ),
                            }
                        )
                    except Exception as exc:
                        result["review_memory_errors"].append(str(exc))
            elif status == "validated" and not overturn and self.review_memory_store is not None:
                try:
                    if supersede is not None:
                        supersede(issue)
                    else:
                        self.review_memory_store.supersede_for_finding(issue, reason="validated")
                except Exception as exc:
                    # Validation feedback is already persisted above; memory
                    # reconciliation must not roll back the user action.
                    result["review_memory_errors"].append(str(exc))
        return result

    def apply_validation_updates(
        self, report: Dict[str, Any], updates: list[Any], *, strict_identity: bool = False
    ) -> None:
        update_map = {
            ((issue_identity(issue), issue_build_context_id(issue)) if strict_identity else issue_key(issue)): normalize_validation(
                issue
            )
            for issue in updates
            if isinstance(issue, dict)
        }
        ref_cache = self._ref_identities_cache() if strict_identity else None

        def apply_fields(issue: Dict[str, Any], value: tuple[str, Any, Any]) -> None:
            status, reasoning, rebuttal = value
            issue["validation_status"] = status
            if not strict_identity:
                issue["validation_reasoning"] = reasoning
            issue["user_rebuttal"] = rebuttal
            # Display provenance only: the status now reflects a human decision.
            issue["validation_source"] = "human"

        def update_issue(issue: Any) -> None:
            if not isinstance(issue, dict):
                return
            key = (
                (issue_identity(issue), issue_build_context_id(issue))
                if strict_identity
                else issue_key(issue)
            )
            if key in update_map:
                apply_fields(issue, update_map[key])

        def indexed_list_matches(items: _IndexedList) -> list[tuple[int, tuple[str, Any, Any]]]:
            assert ref_cache is not None
            matches: list[tuple[int, tuple[str, Any, Any]]] = []
            loaded = items._loaded
            decoder = items._decoder
            for idx, elem in enumerate(items._body):
                if idx in loaded:
                    row = loaded[idx]
                    if isinstance(row, dict):
                        key = (issue_identity(row), issue_build_context_id(row))
                        if key in update_map:
                            matches.append((idx, update_map[key]))
                    continue
                if (
                    isinstance(elem, list)
                    and len(elem) == 2
                    and elem[0] == "ref"
                    and isinstance(elem[1], str)
                ):
                    uid = elem[1]
                    entry = ref_cache.get(uid)
                    if entry is None:
                        decoded = decoder.decode(elem)
                        if not isinstance(decoded, dict):
                            continue
                        entry = (issue_identity(decoded), issue_build_context_id(decoded))
                        ref_cache[uid] = entry
                    if entry in update_map:
                        matches.append((idx, update_map[entry]))
                    continue
                decoded = decoder.decode(elem)
                if isinstance(decoded, dict):
                    key = (issue_identity(decoded), issue_build_context_id(decoded))
                    if key in update_map:
                        matches.append((idx, update_map[key]))
            return matches

        def update_issue_list(items: Any) -> None:
            if not isinstance(items, list) or not items:
                return
            if strict_identity and isinstance(items, _IndexedList) and items._cache is None:
                for idx, value in indexed_list_matches(items):
                    row = items[idx]
                    if isinstance(row, dict):
                        apply_fields(row, value)
                return
            for issue in items:
                update_issue(issue)

        def update_severity_map(buckets: Any) -> None:
            if not isinstance(buckets, dict):
                return
            for key in dict.keys(buckets):
                update_issue_list(buckets[key])

        def update_nested_issues(container: Any) -> None:
            if not container:
                return
            if strict_identity and isinstance(container, _IndexedList) and container._cache is None:
                loaded = container._loaded
                decoder = container._decoder
                for idx, elem in enumerate(container._body):
                    nested = loaded[idx] if idx in loaded else decoder.decode(elem)
                    if not isinstance(nested, dict):
                        continue
                    raw_issues = nested.get("issues")
                    if isinstance(raw_issues, _IndexedList) and raw_issues._cache is None:
                        matches = indexed_list_matches(raw_issues)
                        if not matches:
                            continue
                        target_nested = container[idx]
                        target_issues = target_nested.get("issues")
                        for issue_idx, value in matches:
                            row = target_issues[issue_idx]
                            if isinstance(row, dict):
                                apply_fields(row, value)
                    elif isinstance(raw_issues, list) and raw_issues:
                        target_nested = container[idx]
                        update_issue_list(target_nested.get("issues"))
                return
            if strict_identity and isinstance(container, _IndexedDict) and container._cache is None:
                loaded_map = container._loaded
                fields = container._fields
                decoder = container._decoder
                for k in dict.keys(container):
                    nested = loaded_map[k] if k in loaded_map else decoder.decode(fields[k])
                    if not isinstance(nested, dict):
                        continue
                    raw_issues = nested.get("issues")
                    if isinstance(raw_issues, _IndexedList) and raw_issues._cache is None:
                        matches = indexed_list_matches(raw_issues)
                        if not matches:
                            continue
                        target_nested = container[k]
                        target_issues = target_nested.get("issues")
                        for issue_idx, value in matches:
                            row = target_issues[issue_idx]
                            if isinstance(row, dict):
                                apply_fields(row, value)
                    elif isinstance(raw_issues, list) and raw_issues:
                        target_nested = container[k]
                        update_issue_list(target_nested.get("issues"))
                return
            values = container.values() if isinstance(container, dict) else container
            for nested in values:
                if isinstance(nested, dict):
                    update_issue_list(nested.get("issues"))

        update_issue_list(report.get("issues"))
        update_severity_map(report.get("issues_by_severity"))
        update_issue_list(report.get("findings"))
        update_nested_issues(report.get("results"))
        update_nested_issues(report.get("function_results"))
        metadata = report.get("metadata")
        if isinstance(metadata, dict):
            update_issue_list(metadata.get("audit_observations"))
        update_issue_list(report.get("issues_with_needs_review"))
        update_severity_map(report.get("issues_by_severity_with_needs_review"))

        report_views = report.get("report_views")
        if isinstance(report_views, dict):
            for view_name in dict.keys(report_views):
                view = report_views[view_name]
                if not isinstance(view, dict):
                    continue
                raw_view_issues = view.get("issues")
                update_issue_list(raw_view_issues)
                has_severity = isinstance(view.get("issues_by_severity"), dict)
                if has_severity:
                    update_severity_map(view.get("issues_by_severity"))
                if not has_severity or "issue_count" not in view:
                    view_issues = [
                        issue for issue in (raw_view_issues or []) if isinstance(issue, dict)
                    ]
                    if view.get("issue_count") != len(view_issues):
                        view["issue_count"] = len(view_issues)
                    if not has_severity:
                        view["issues_by_severity"] = group_by_severity(view_issues)

            with_review = report_views.get(WITH_NEEDS_REVIEW_REPORT_VIEW)
            if isinstance(with_review, dict):
                has_top_list = isinstance(report.get("issues_with_needs_review"), list)
                has_top_sev = isinstance(
                    report.get("issues_by_severity_with_needs_review"), dict
                )
                if not has_top_list or not has_top_sev:
                    raw_with_review = with_review.get("issues")
                    raw_with_review_sev = with_review.get("issues_by_severity")
                    if not has_top_list and isinstance(raw_with_review, list):
                        report["issues_with_needs_review"] = raw_with_review
                        has_top_list = True
                    if not has_top_sev and isinstance(raw_with_review_sev, dict):
                        report["issues_by_severity_with_needs_review"] = raw_with_review_sev
                        has_top_sev = True
                    if not has_top_list or not has_top_sev:
                        with_review_issues = [
                            issue
                            for issue in (raw_with_review or [])
                            if isinstance(issue, dict)
                        ]
                        if not has_top_list:
                            report["issues_with_needs_review"] = with_review_issues
                        if not has_top_sev:
                            report["issues_by_severity_with_needs_review"] = group_by_severity(
                                with_review_issues
                            )
            summary = report_view_summary(report)
            if not isinstance(metadata, dict) or metadata.get("report_view_summary") != summary:
                report.setdefault("metadata", {})["report_view_summary"] = summary

    def apply_validation_to_snapshots(
        self,
        updates: list[Any],
        *,
        strict_identity: bool = False,
        progress: Callable[[str, int, int], None] | None = None,
    ) -> Dict[str, Any]:
        snapshot_store = self.snapshot_store
        result: Dict[str, Any] = {
            "snapshot_available": bool(snapshot_store),
            "snapshot_dir": str(getattr(snapshot_store, "snapshot_dir", "")),
            "final_reports_scanned": 0,
            "final_reports_updated": 0,
            "final_reports_conflicted": 0,
            "final_reports_failed": 0,
            "issues_updated": 0,
            "pending": False,
            "unsynced": [],
        }
        if not snapshot_store:
            return result

        key_updates = {
            ((issue_identity(issue), issue_build_context_id(issue)) if strict_identity else issue_key(issue)): normalize_validation(
                issue
            )
            for issue in updates
            if isinstance(issue, dict)
        }
        dedup_updates = {
            (str(issue.get("dedup_key")), issue_build_context_id(issue)): normalize_validation(issue)
            for issue in updates
            if isinstance(issue, dict) and issue.get("dedup_key")
        }

        def apply_to_issue(target: Any) -> bool:
            if not isinstance(target, dict):
                return False
            update = None
            key = (issue_identity(target), issue_build_context_id(target)) if strict_identity else issue_key(target)
            if key in key_updates:
                update = key_updates[key]
            elif not strict_identity:
                dedup_key = target.get("dedup_key")
                if dedup_key:
                    update = dedup_updates.get((str(dedup_key), issue_build_context_id(target)))
            if not update:
                return False
            status, reasoning, rebuttal = update
            target["validation_status"] = status
            if not strict_identity:
                target["validation_reasoning"] = reasoning
            target["user_rebuttal"] = rebuttal
            target["validation_source"] = "human"
            if status == "rejected":
                target["rejection_source"] = "user"
            return True

        def apply_to_issue_list(items: Any) -> int:
            changed = 0
            if isinstance(items, list):
                for item in items:
                    if apply_to_issue(item):
                        changed += 1
            return changed

        def apply_to_report(report: Dict[str, Any]) -> int:
            changed = apply_to_issue_list(report.get("issues"))
            changed += apply_to_issue_list(report.get("findings"))
            for nested in [
                *report.get("results", {}).values(),
                *report.get("function_results", []),
            ]:
                if isinstance(nested, dict):
                    changed += apply_to_issue_list(nested.get("issues"))
            for bucket in report.get("issues_by_severity", {}).values():
                changed += apply_to_issue_list(bucket)
            report_views = report.get("report_views")
            if isinstance(report_views, dict):
                for view in report_views.values():
                    if not isinstance(view, dict):
                        continue
                    changed += apply_to_issue_list(view.get("issues"))
                    for bucket in view.get("issues_by_severity", {}).values():
                        changed += apply_to_issue_list(bucket)
            return changed

        def pending(target: str, status: str) -> None:
            result[f"final_reports_{status}"] += 1
            result["pending"] = True
            result["unsynced"].append({"target": target, "status": status})

        snapshot_dir = getattr(snapshot_store, "snapshot_dir", None)
        if not snapshot_dir:
            return result
        if not key_updates and not dedup_updates:
            return result
        from ..reporting.json_io import read_report, write_json_atomic
        from ..snapshots.store import SnapshotStore

        errors = (OSError, ValueError, RuntimeError, TypeError, AttributeError, sqlite3.Error)
        unindexed: Dict[str, tuple[str, str]] = {}
        try:
            candidate_lookup = getattr(snapshot_store, "candidate_final_report_versions", None)
            if callable(candidate_lookup):
                matched, unindexed = candidate_lookup(updates, strict_identity=strict_identity)
                versions: Dict[str, tuple[str, str]] = {**matched, **unindexed}
            else:
                versions = getattr(snapshot_store, "final_report_versions", dict)()
            # Include all captured pointers even if their files are retired concurrently.
            standalone: set[str] = set()
            with os.scandir(snapshot_dir) as entries:
                for entry in entries:
                    entry_name = entry.name
                    if (
                        not entry_name.startswith(".")
                        and entry_name.endswith("_final.json")
                        and not SnapshotStore.is_versioned_final_report(entry_name)
                    ):
                        standalone.add(entry_name)
        except errors:
            pending("snapshot_index", "failed")
            return result
        names = sorted(versions.keys() | standalone)
        is_snapshot_store = isinstance(snapshot_store, SnapshotStore)
        backfill_batch: list[tuple[str, str, list[tuple[str, str, str]]]] = []

        def flush_backfill() -> None:
            if not backfill_batch or not is_snapshot_store:
                backfill_batch.clear()
                return
            try:
                snapshot_store.record_final_report_indices(list(backfill_batch))
            except errors:
                logger.warning(
                    "Opportunistic snapshot issue index backfill skipped count=%d",
                    len(backfill_batch),
                )
            finally:
                backfill_batch.clear()

        for index, name in enumerate(names):
            if progress:
                progress("snapshots", index, len(names))
            final_path = Path(snapshot_dir) / name
            version = versions.get(name)
            result["final_reports_scanned"] += 1
            try:
                if version:
                    report = (
                        snapshot_store.load_final_report(version[0], cache_read=False)
                        if is_snapshot_store
                        else snapshot_store.load_final_report(version[0])
                    )
                else:
                    report = read_report(final_path, indexed=True, validate_nodes=True)
                if not isinstance(report, dict):
                    pending(name, "failed")
                    continue
                changed_count = apply_to_report(report)
                if not changed_count:
                    if version and is_snapshot_store and name in unindexed:
                        backfill_batch.append(
                            (
                                version[0],
                                name,
                                snapshot_store._extract_final_report_issue_keys(report),
                            )
                        )
                        if len(backfill_batch) >= 128:
                            flush_backfill()
                    continue
                if version:
                    if not snapshot_store.save_final_report(
                        version[0], report, expected_generation=version[1], expected_final_file=name
                    ):
                        pending(name, "conflicted")
                        continue
                else:
                    # Older standalone reports have no snapshot index or cache entry.
                    write_json_atomic(final_path, report)
            except errors:
                pending(name, "failed")
                continue
            result["final_reports_updated"] += 1
            result["issues_updated"] += changed_count
        flush_backfill()
        return result

    @staticmethod
    def _feedback_targets(
        report: Dict[str, Any],
        requested: set[str],
        *,
        ref_cache: Optional[Dict[str, tuple[str, str]]] = None,
    ) -> Dict[str, Dict[str, Any]]:
        views = report.get("report_views")
        explicit = (
            isinstance(views, dict)
            and isinstance(views.get(WITH_NEEDS_REVIEW_REPORT_VIEW), dict)
            and isinstance(views.get(WITH_NEEDS_REVIEW_REPORT_VIEW, {}).get("issues"), list)
        )
        if explicit:
            assert isinstance(views, dict)
            targets: Dict[str, Dict[str, Any]] = {}

            def scan_view(view_name: str, *, reject_match: bool = False) -> None:
                section = views.get(view_name)
                raw_rows = section.get("issues") if isinstance(section, dict) else None
                if not isinstance(raw_rows, list):
                    raw_rows = findings_for_view(report, view_name)
                if not raw_rows:
                    return
                if isinstance(raw_rows, _IndexedList) and raw_rows._cache is None:
                    loaded = raw_rows._loaded
                    decoder = raw_rows._decoder
                    for idx, elem in enumerate(raw_rows._body):
                        row: Any = None
                        key: str | None = None
                        if idx in loaded:
                            row = loaded[idx]
                            if not isinstance(row, dict):
                                continue
                            key = issue_identity(row)
                        elif (
                            isinstance(elem, list)
                            and len(elem) == 2
                            and elem[0] == "ref"
                            and isinstance(elem[1], str)
                        ):
                            uid = elem[1]
                            entry = ref_cache.get(uid) if ref_cache is not None else None
                            if entry is not None:
                                key = entry[0]
                            else:
                                decoded = decoder.decode(elem)
                                if not isinstance(decoded, dict):
                                    continue
                                key = issue_identity(decoded)
                                if ref_cache is not None:
                                    ref_cache[uid] = (key, issue_build_context_id(decoded))
                                row = decoded
                        else:
                            decoded = decoder.decode(elem)
                            if not isinstance(decoded, dict):
                                continue
                            key = issue_identity(decoded)
                            row = decoded
                        if reject_match:
                            if key in targets:
                                raise ValueError("问题已抑制或身份有歧义，请刷新后核对")
                            continue
                        if key not in requested:
                            continue
                        original = raw_rows[idx] if row is None else row
                        previous = targets.setdefault(key, original)
                        if not same_issue_revision(previous, original):
                            raise ValueError("问题身份有歧义，请重新载入报告")
                    return
                for original in raw_rows:
                    if not isinstance(original, dict):
                        continue
                    key = issue_identity(original)
                    if reject_match:
                        if key in targets:
                            raise ValueError("问题已抑制或身份有歧义，请刷新后核对")
                        continue
                    if key not in requested:
                        continue
                    previous = targets.setdefault(key, original)
                    if not same_issue_revision(previous, original):
                        raise ValueError("问题身份有歧义，请重新载入报告")

            scan_view(DEFAULT_REPORT_VIEW)
            scan_view(WITH_NEEDS_REVIEW_REPORT_VIEW)
            scan_view(SUPPRESSED_REPORT_VIEW, reject_match=True)
            return targets

        default = findings_for_view(report, DEFAULT_REPORT_VIEW)
        inclusive = findings_for_view(report, WITH_NEEDS_REVIEW_REPORT_VIEW)
        originals = list(default)
        observations = (report.get("metadata") or {}).get("audit_observations") or []
        originals.extend(obs for obs in observations if isinstance(obs, dict))
        targets = {}
        for original in originals:
            key = issue_identity(original)
            if key not in requested:
                continue
            previous = targets.setdefault(key, original)
            if not same_issue_revision(previous, original):
                raise ValueError("问题身份有歧义，请重新载入报告")
        for folded in findings_for_view(report, SUPPRESSED_REPORT_VIEW):
            if issue_identity(folded) in targets:
                raise ValueError("问题已抑制或身份有歧义，请刷新后核对")

        # Older reports synthesize the inclusive view on read. Its canonical dedup_key
        # may differ from the one stored in the original finding and its snapshots.
        from ..common.issue_identity import deduplicate_issues

        missing = (requested - targets.keys()) & {issue_identity(item) for item in inclusive}
        if missing:
            for original in originals:
                canonical = deduplicate_issues([dict(original)])[0]
                alias = issue_identity(canonical)
                if alias in missing:
                    if alias in targets and (
                        issue_identity(targets[alias]) != issue_identity(original)
                        or not same_issue_revision(targets[alias], original)
                    ):
                        raise ValueError("问题身份有歧义，请重新载入报告")
                    targets[alias] = original
        return targets

    def save_validation_feedback(
        self,
        updates: list[Any],
        *,
        persist_snapshots: bool = True,
        save_scope: str = "full",
        _prepared_report: Dict[str, Any] | None = None,
        progress: Callable[[str, int, int], None] | None = None,
    ) -> Dict[str, Any]:
        with self._report_cache_lock:
            # An offline import has already checked revisions on its working
            # copy under this same lock. Use exactly that generation.
            report = _prepared_report if _prepared_report is not None else self.report_for_edit()
            # New dashboard clients send a server-issued identity. Never persist compacted
            # display fields (especially Validator text) back over the complete finding.
            identified = any(isinstance(item, dict) and item.get("issue_id") for item in updates)
            strict_identity = identified or save_scope == "offline_import"
            saved_items = []
            if identified:
                from .review_reports import report_identity

                report_id = report_identity(report, self.report_filename)
                requested = set()
                for item in updates:
                    if not isinstance(item, dict) or not item.get("issue_id"):
                        raise ValueError("缺少问题身份，请刷新报告")
                    requested.add(item["issue_id"])
                    requested.add(scoped_issue_id(item["issue_id"], issue_build_context_id(item)))
                authoritative = self._feedback_targets(
                    report, requested, ref_cache=self._ref_identities_cache()
                )
                resolved = []
                seen = set()
                for item in updates:
                    if "report_id" in item and item["report_id"] != report_id:
                        raise ValueError("报告已变化，请重新载入")
                    key = item["issue_id"]
                    current = authoritative.get(key)
                    build = item.get("build_context_id")
                    if build and (current is None or issue_build_context_id(current) != build):
                        key = scoped_issue_id(key, build)
                        current = authoritative.get(key)
                    if current is None or (build is not None and issue_build_context_id(current) != build):
                        raise ValueError("issue 不存在或构建不匹配，请刷新报告")
                    identity = issue_identity(current)
                    if identity in seen:
                        raise ValueError("同一问题与构建重复提交")
                    seen.add(identity)
                    merged = dict(current)
                    for field in ("validation_status", "user_rebuttal"):
                        if field in item:
                            merged[field] = item[field]
                    merged["validation_source"] = "human"
                    saved_items.append(
                        {
                            "issue_id": key,
                            "report_id": report_id,
                            "build_context_id": issue_build_context_id(current),
                            "validation_status": normalize_validation(merged)[0],
                            "user_rebuttal": merged.get("user_rebuttal"),
                            "validation_source": "human",
                        }
                    )
                    resolved.append(merged)
                updates = resolved
            if progress:
                progress("merge", 0, 0)
            self.apply_validation_updates(report, updates, strict_identity=strict_identity)
            if persist_snapshots:
                snapshot_result = self.apply_validation_to_snapshots(
                    updates, strict_identity=strict_identity, progress=progress
                )
            else:
                snapshot_result = {
                    "snapshot_available": bool(self.snapshot_store),
                    "snapshot_dir": str(getattr(self.snapshot_store, "snapshot_dir", "")),
                    "final_reports_scanned": 0,
                    "final_reports_updated": 0,
                    "final_reports_conflicted": 0,
                    "final_reports_failed": 0,
                    "pending": True,
                    "unsynced": [],
                    "issues_updated": 0,
                    "skipped": True,
                    "skip_reason": "persist_snapshots=false",
                }
            feedback_result = self.persist_validation_feedback(updates, progress=progress)
            if progress:
                progress("report", 0, 0)
            self._preserve_structure_on_save = True
            try:
                self.save_report(report)
            finally:
                self._preserve_structure_on_save = False
        review_items = feedback_result.get("review_memory_items", [])
        review_memory_result = {
            "recorded": bool(feedback_result.get("review_memory_records")),
            "records": feedback_result.get("review_memory_records", 0),
            "items": review_items,
            "errors": feedback_result.get("review_memory_errors", []),
        }
        if len(review_items) == 1:
            review_memory_result.update(review_items[0])
        return {
            "success": True,
            "save_scope": save_scope,
            "saved_to_report": True,
            **({"items": saved_items} if identified else {}),
            "db_persisted": bool(feedback_result.get("db_available")),
            "state_db_persisted": bool(feedback_result.get("db_available")),
            "feedback_persistence": feedback_result,
            "snapshot_persistence": snapshot_result,
            "snapshot_sync_pending": snapshot_result["pending"],
            "review_memory": review_memory_result,
        }


def strip_json_code_fence(content: str) -> str:
    stripped = content.strip()
    if not stripped.startswith("```"):
        return stripped
    lines = stripped.splitlines()
    if lines and lines[0].startswith("```"):
        lines = lines[1:]
    if lines and lines[-1].strip() == "```":
        lines = lines[:-1]
    return "\n".join(lines).strip()


def selected_report_view(path: str) -> str:
    from urllib.parse import urlparse

    parsed = urlparse(path)
    query = parse_qs(parsed.query)
    view = str((query.get("view") or [DEFAULT_REPORT_VIEW])[0] or DEFAULT_REPORT_VIEW)
    if view not in {DEFAULT_REPORT_VIEW, WITH_NEEDS_REVIEW_REPORT_VIEW, SUPPRESSED_REPORT_VIEW}:
        view = DEFAULT_REPORT_VIEW
    return view


def issue_key(issue: Dict[str, Any]) -> tuple[Any, Any, Any, Any, str]:
    return (
        issue_key_part(issue.get("id")),
        issue_key_part(issue.get("function")),
        issue_key_part(issue.get("location")),
        issue_key_part(issue.get("subcategory")),
        issue_build_context_id(issue),
    )


def issue_key_part(value: Any) -> Any:
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    except TypeError:
        return str(value)


def normalize_validation(issue: Dict[str, Any]) -> tuple[str, Any, Any]:
    status = issue.get("validation_status")
    if status not in ALLOWED_VALIDATION_STATUSES:
        status = "pending"
    reasoning = issue.get("validation_reasoning")
    # 用户反驳/复核说明独立于 validator 说明持久化，不覆盖 validation_reasoning。
    rebuttal = issue.get("user_rebuttal")
    return status, reasoning, rebuttal


def feedback_category(issue: Dict[str, Any]) -> str:
    return str(issue.get("defect_class") or issue.get("subcategory") or issue.get("category") or "")


def feedback_dedup_key(issue: Dict[str, Any]) -> str:
    explicit = issue.get("dedup_key")
    if explicit:
        return str(explicit)
    parts = [
        issue.get("defect_class") or issue.get("subcategory") or issue.get("category") or "",
        issue.get("function") or "",
        issue.get("location") or "",
        issue.get("sink") or "",
        issue.get("source") or "",
    ]
    return "|".join(str(part) for part in parts)


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def is_within(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False
    except OSError:
        return False
