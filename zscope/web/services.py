"""Service layer used by the Z-SCOPE dashboard HTTP handlers."""

from __future__ import annotations

import json
import hashlib
import os
import sqlite3
import threading
from pathlib import Path
from typing import Any, Callable, Dict, Optional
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
    findings_for_view,
    group_by_severity,
    report_view_summary,
)
from ..reporting.issue_markdown import issue_identity, same_issue_revision, scoped_issue_id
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

    def resolve_source_file(self, raw_path: str) -> Optional[Path]:
        if not raw_path:
            return None
        normalized = raw_path.replace("\\", "/").strip()
        requested = Path(normalized)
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
        try:
            raw_lines = source_path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError as exc:
            return 500, {"success": False, "error": str(exc)}
        if not raw_lines:
            return 200, {
                "success": True,
                "path": raw_path,
                "resolved_path": str(source_path),
                "lines": [],
            }
        start = max(1, start)
        end = max(start, end)
        snippet_start = max(1, start - max(context, 0))
        snippet_end = min(len(raw_lines), end + max(context, 0))
        lines = [
            {"no": number, "text": raw_lines[number - 1]}
            for number in range(snippet_start, snippet_end + 1)
        ]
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
        self._report_cache_lock = threading.RLock()
        self._report_cache_key: Optional[tuple[Any, ...]] = None
        self._report_cache: Optional[Dict[str, Any]] = None
        self._derived_cache_key: Optional[tuple[Any, ...]] = None
        self._derived_caches: Dict[str, Any] = {}

    @staticmethod
    def _report_file_stamp(report_path: Path) -> tuple[Any, ...]:
        stat = report_path.stat()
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

    def invalidate_report_cache(self) -> None:
        with self._report_cache_lock:
            self._report_cache_key = None
            self._report_cache = None
            self._derived_cache_key = None
            self._derived_caches.clear()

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

                raw_report = read_report(report_path, indexed=True)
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
        from ..reporting.json_io import write_report_atomic

        with self._report_cache_lock:
            write_report_atomic(Path(self.report_filename), report)
            self.invalidate_report_cache()

    @staticmethod
    def _lightweight_report(report: Dict[str, Any]) -> Dict[str, Any]:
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
                    key: value
                    for key, value in view.items()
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
                "entry_instances": metadata.get("entry_instances"),
                "job": metadata.get("job"),
            },
        }

    def selected_view_payload(self, path: str) -> Dict[str, Any]:
        from urllib.parse import urlparse

        view = selected_report_view(path)
        query = parse_qs(urlparse(path).query)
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
                report, self.report_filename, view=view, coverage=coverage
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
                result = self.cached_report_value("findings:" + view, project, require_report=True)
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
        if view == SUPPRESSED_REPORT_VIEW:
            # Origin reviews can change without replacing the report.
            result = {**result, "findings": [dict(item) for item in result["findings"]]}
            self.add_origin_rebuttals(result["findings"])
        return result

    def add_origin_rebuttals(self, findings: list[Dict[str, Any]]) -> None:
        if self.review_memory_store is not None:
            for item in findings:
                metadata = item.get("suppression_metadata") or {}
                origins = metadata.get("origin_review_ids") or []
                if isinstance(origins, list):
                    item["origin_rebuttals"] = [
                        str(record["user_rebuttal"])[:1600] for rid in origins[:4]
                        if (record := self.review_memory_store.get_record(rid)) and record.get("user_rebuttal")
                    ]

    @classmethod
    def project_report(
        cls,
        report: Dict[str, Any],
        report_filename: str,
        *,
        view: str = "with_needs_review",
        full_report: bool = False,
        coverage: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Project an already bound report without consulting the live file."""
        from .review_reports import report_identity, report_issue_identity

        findings = findings_for_view(report, view)
        context = report_context_for(report)
        acceptances = [acceptance_for_issue(original, context) for original in findings]
        projected = findings if full_report else cls._compact_findings(findings)
        report_id = report_identity(report, report_filename)
        projected = [
            dict(
                item, issue_id=report_issue_identity(report, original), report_id=report_id,
                build_context_id=issue_build_context_id(original),
                acceptance=acceptance,
            )
            for original, item, acceptance in zip(findings, projected, acceptances)
        ]
        return {
            "report": report if full_report else cls._lightweight_report(report),
            "findings": projected,
            "report_id": report_id,
            "coverage": coverage if coverage is not None else acceptance_coverage(report),
            "view": view,
            "views": report_view_summary(report),
        }

    @classmethod
    def _compact_findings(cls, findings: list[Any]) -> list[Dict[str, Any]]:
        return [cls._compact_issue(issue) for issue in findings if isinstance(issue, dict)]

    @classmethod
    def _compact_issue(cls, issue: Dict[str, Any], depth: int = 0) -> Dict[str, Any]:
        compact: Dict[str, Any] = {}
        truncated_fields: list[str] = []

        for key in DASHBOARD_ISSUE_FIELDS:
            if key not in issue:
                continue
            value = issue[key]
            if isinstance(value, str):
                compact_value = cls._compact_issue_text(key, value, issue)
                if compact_value != value:
                    truncated_fields.append(key)
                compact[key] = compact_value
            else:
                compact[key] = cls._compact_value(value, depth=1)

        for key in DASHBOARD_ARRAY_FIELDS:
            value = issue.get(key)
            if isinstance(value, list):
                compact[key] = cls._compact_value(value, depth=1)

        evidence_pack = issue.get("evidence_pack")
        if isinstance(evidence_pack, dict):
            compact_pack = {
                key: cls._compact_value(evidence_pack[key], depth=1)
                for key in DASHBOARD_EVIDENCE_PACK_FIELDS
                if key in evidence_pack
            }
            if compact_pack:
                compact["evidence_pack"] = compact_pack

        related = issue.get("related_needs_review_observations")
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
            list_result = [cls._compact_value(item, depth + 1) for item in value[:max_items]]
            if len(value) > max_items:
                list_result.append(f"... [truncated {len(value) - max_items} items]")
            return list_result
        if isinstance(value, dict):
            if depth >= 3:
                return cls._compact_text(json.dumps(value, ensure_ascii=False, default=str), 1200)
            entries = list(value.items())[:40]
            dict_result = {str(key): cls._compact_value(item, depth + 1) for key, item in entries}
            omitted = len(value) - len(entries)
            if omitted > 0:
                dict_result["_truncated_keys"] = omitted
            return dict_result
        return cls._compact_text(str(value), 1200)

    @staticmethod
    def _compact_text(value: str, limit: int) -> str:
        if len(value) <= limit:
            return value
        digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]
        return (
            f"{value[:limit].rstrip()}... [truncated {len(value) - limit} chars, sha256:{digest}]"
        )

    def persist_validation_feedback(self, updates: list[Any]) -> Dict[str, Any]:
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
        for issue in updates:
            if not isinstance(issue, dict):
                continue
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
                    store.upsert_finding_baseline(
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

        def update_issue(issue: Dict[str, Any]) -> None:
            if not isinstance(issue, dict):
                return
            key = (issue_identity(issue), issue_build_context_id(issue)) if strict_identity else issue_key(issue)
            if key in update_map:
                status, reasoning, rebuttal = update_map[key]
                issue["validation_status"] = status
                if not strict_identity:
                    issue["validation_reasoning"] = reasoning
                issue["user_rebuttal"] = rebuttal
                # Display provenance only: the status now reflects a human decision.
                issue["validation_source"] = "human"

        for issue in report.get("issues", []):
            update_issue(issue)
        for issues in report.get("issues_by_severity", {}).values():
            for issue in issues:
                update_issue(issue)
        for issue in report.get("findings", []):
            update_issue(issue)
        for nested in [*report.get("results", {}).values(), *report.get("function_results", [])]:
            if isinstance(nested, dict):
                for issue in nested.get("issues", []):
                    update_issue(issue)
        metadata = report.get("metadata")
        if isinstance(metadata, dict):
            for issue in metadata.get("audit_observations", []):
                update_issue(issue)
        for issue in report.get("issues_with_needs_review", []):
            update_issue(issue)

        report_views = report.get("report_views")
        if isinstance(report_views, dict):
            for view in report_views.values():
                if isinstance(view, dict):
                    for issue in view.get("issues", []):
                        update_issue(issue)
                    for issues in view.get("issues_by_severity", {}).values():
                        for issue in issues:
                            update_issue(issue)
                    view_issues = [
                        issue for issue in view.get("issues", []) if isinstance(issue, dict)
                    ]
                    view["issue_count"] = len(view_issues)
                    view["issues_by_severity"] = group_by_severity(view_issues)

            with_review = report_views.get(WITH_NEEDS_REVIEW_REPORT_VIEW)
            if isinstance(with_review, dict):
                with_review_issues = [
                    issue for issue in with_review.get("issues", []) if isinstance(issue, dict)
                ]
                report["issues_with_needs_review"] = with_review_issues
                report["issues_by_severity_with_needs_review"] = group_by_severity(
                    with_review_issues
                )
            report.setdefault("metadata", {})["report_view_summary"] = report_view_summary(report)

    def apply_validation_to_snapshots(
        self, updates: list[Any], *, strict_identity: bool = False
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
        from ..reporting.json_io import read_report, write_json_atomic
        from ..snapshots.store import SnapshotStore

        errors = (OSError, ValueError, RuntimeError, TypeError, AttributeError, sqlite3.Error)
        try:
            versions: Dict[str, tuple[str, str]] = getattr(snapshot_store, "final_report_versions", dict)()
            # Include all captured pointers even if their files are retired concurrently.
            standalone = {
                path.name for path in Path(snapshot_dir).glob("*_final.json")
                if not SnapshotStore.is_versioned_final_report(path.name)
            }
        except errors:
            pending("snapshot_index", "failed")
            return result
        for name in sorted(versions.keys() | standalone):
            final_path = Path(snapshot_dir) / name
            version = versions.get(name)
            result["final_reports_scanned"] += 1
            try:
                report = (
                    snapshot_store.load_final_report(version[0])
                    if version
                    else read_report(final_path)
                )
                if not isinstance(report, dict):
                    pending(name, "failed")
                    continue
                changed_count = apply_to_report(report)
                if not changed_count:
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
        return result

    @staticmethod
    def _feedback_targets(report: Dict[str, Any], requested: set[str]) -> Dict[str, Dict[str, Any]]:
        default = findings_for_view(report, DEFAULT_REPORT_VIEW)
        inclusive = findings_for_view(report, WITH_NEEDS_REVIEW_REPORT_VIEW)
        views = report.get("report_views")
        explicit = isinstance(views, dict) and isinstance(
            views.get(WITH_NEEDS_REVIEW_REPORT_VIEW), dict
        )
        originals = list(default)
        if explicit:
            originals.extend(inclusive)
        else:
            observations = (report.get("metadata") or {}).get("audit_observations") or []
            originals.extend(obs for obs in observations if isinstance(obs, dict))
        targets: Dict[str, Dict[str, Any]] = {}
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
        if explicit:
            return targets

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
    ) -> Dict[str, Any]:
        with self._report_cache_lock:
            # Load an isolated mutable report copy so concurrent readers never observe
            # in-place mutations before the atomic write completes.
            self.invalidate_report_cache()
            report = self.load_report()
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
                authoritative = self._feedback_targets(report, requested)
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
            self.apply_validation_updates(report, updates, strict_identity=strict_identity)
            if persist_snapshots:
                snapshot_result = self.apply_validation_to_snapshots(
                    updates, strict_identity=strict_identity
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
            feedback_result = self.persist_validation_feedback(updates)
            self.save_report(report)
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
