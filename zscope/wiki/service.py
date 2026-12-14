"""Read-only Wiki/source ProjectKnowledgeService for Validator shadow runs."""

from __future__ import annotations

import hashlib
import json
import fnmatch
import threading
from copy import deepcopy
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from ..common.issue_identity import semantic_category_family
from .context.direct_documents import DirectDocumentResolver
from .context.obligation import ConstraintObligation
from .identity import digest_json
from .models import DirectResolution
from .source_index import SourceIndex
from .schema import SchemaValidationError, validate_instance


ZERO_DIGEST = "sha256:" + "0" * 64
RUNTIME_PROJECTION_MAX_ROWS = 10_000
RUNTIME_PROJECTION_MAX_JSON_CHARS = 1024 * 1024
RUNTIME_PROJECTION_MAX_MARKDOWN_CHARS = 2 * 1024 * 1024
DEFAULT_PROJECT_KNOWLEDGE_MAX_TOKENS = 4096
MAX_WIKI_CONSTRAINTS = 20
MAX_SOURCE_EXCERPTS = 20

# Wiki obligation kinds and finding categories use different vocabularies.
_KIND_FAMILIES = {
    "input_range": "bounds", "size_contract": "bounds",
    "input_format": "input_validation", "sanitizer_or_guard": "input_validation",
    "requires_lock": "concurrency", "protects_state": "concurrency",
    "lock_order": "concurrency", "threading_contract": "concurrency",
    "ownership_acquire": "ownership", "ownership_release": "ownership",
    "ownership_transfer": "ownership", "resource_lifecycle": "ownership",
    "nullability": "nullability", "null_dereference": "nullability",
    "null_pointer_dereference": "nullability",
    "memory_release": "ownership", "memory_leak": "ownership",
    "race": "concurrency", "lock": "concurrency",
}


def _family(value: str) -> str:
    canonical = semantic_category_family(value)
    return _KIND_FAMILIES.get(value, _KIND_FAMILIES.get(canonical, canonical))


def _subject_name(value: str) -> str:
    prefix, separator, name = value.partition(":")
    if separator and prefix in {
        "api",
        "symbol",
        "module",
        "project",
        "type",
        "topic",
        "config",
        "resource",
        "lock",
        "path",
    }:
        return name
    return value


def validate_project_knowledge(value: Mapping[str, Any]) -> Dict[str, Any]:
    """Validate the public context envelope and its cross-field invariants."""

    try:
        validate_instance(value, "zscope.validator-project-knowledge.v1")
    except SchemaValidationError:
        raise
    mode = str(value.get("resolution_mode"))
    constraints = list(value.get("constraints") or ())
    sources = list(value.get("source_excerpts") or ())
    if mode == "wiki" and not value.get("wiki_revision_id"):
        raise ValueError("wiki project knowledge requires wiki_revision_id")
    if mode == "source_fallback" and (value.get("wiki_revision_id") is not None or constraints):
        raise ValueError("source_fallback cannot carry Wiki revision or constraints")
    if mode == "none" and (value.get("wiki_revision_id") is not None or constraints or sources or value.get("conflicts") or value.get("unknowns")):
        raise ValueError("none project knowledge must be empty")
    selection_value = value.get("selection")
    selection: Mapping[str, Any] = (
        selection_value if isinstance(selection_value, Mapping) else {}
    )
    max_tokens = selection.get("max_tokens")
    if max_tokens is not None and int(selection.get("estimated_tokens", 0) or 0) > int(max_tokens):
        raise ValueError("project knowledge exceeds max_tokens")
    constraint_ids = {str(item.get("constraint_id")) for item in constraints if isinstance(item, Mapping)}
    source_ids = {str(item.get("ref_id")) for item in sources if isinstance(item, Mapping)}
    if not set(selection.get("selected_constraint_ids", ())) <= constraint_ids:
        raise ValueError("selected constraint is absent from context")
    if not set(selection.get("selected_source_ref_ids", ())) <= source_ids | {str(ref) for item in constraints for ref in item.get("source_refs", ())}:
        raise ValueError("selected source ref is absent from context")
    for item in constraints:
        if item.get("status") not in {"active", "conflicted"} or item.get("authority") != "documented_contract" or not item.get("source_refs"):
            raise ValueError("only active or conflicted documented constraints with source refs may enter context")
    return dict(value)


def _tokens(text: str) -> int:
    return max(1, (len(text) + 3) // 4)


class ProjectKnowledgeService:
    """Select bounded documented context without changing Validator verdicts."""

    def __init__(
        self,
        *,
        source_index: SourceIndex,
        wiki_store: Optional[Any] = None,
        source_manifest_digest: Optional[str] = None,
        mode: str = "shadow",
        compiler_available: Optional[bool] = None,
        project_brief_enabled: bool = True,
    ) -> None:
        if mode not in {"shadow", "active"}:
            raise ValueError("Wiki context mode must be shadow or active")
        self.source_index = source_index
        self.wiki_store = wiki_store
        self.source_manifest_digest = source_manifest_digest or getattr(source_index, "source_manifest_digest", None) or ZERO_DIGEST
        self.mode = mode
        self.compiler_available = compiler_available
        self._telemetry_lock = threading.RLock()
        self._pinned_revision_id: Optional[str] = None
        self._pinned_constraints: Tuple[Dict[str, Any], ...] = ()
        self._pinned_refs: Dict[str, Dict[str, Any]] = {}
        self._pinned_compiler_kind: Optional[str] = None
        self._brief = None
        self._brief_enabled = project_brief_enabled
        if isinstance(source_index, SourceIndex):
            source_index.pin_sections()
        self._pin_active_revision()
        self._telemetry: Dict[str, Any] = {
            "resolution_count": 0,
            "wiki_resolution_count": 0,
            "source_fallback_count": 0,
            "none_count": 0,
            "knowledge_context_tokens": 0,
            "incremental_fact_count": 0,
            "selected_constraint_ids": Counter(),
            "selected_source_ref_ids": Counter(),
            "fallback_reasons": Counter(),
        }

    def _pin_active_revision(self) -> None:
        """Snapshot one immutable revision before Validator workers start."""

        if self.wiki_store is None:
            return
        active = self.wiki_store.active_revision()
        if not active or active.get("source_manifest_digest") != self.source_manifest_digest:
            return
        revision_id = str(active.get("revision_id") or "")
        if not revision_id:
            return
        from .lint import lint_revision

        linted = lint_revision(self.wiki_store, revision_id)
        if not linted.passed:
            raise ValueError(
                "Wiki revision failed runtime lint: " + ", ".join(linted.errors[:8])
            )

        store_connection = self.wiki_store.connection

        def rows(query: str):
            values = store_connection.execute(
                query + f" LIMIT {RUNTIME_PROJECTION_MAX_ROWS + 1}",
                (revision_id,),
            ).fetchall()
            if len(values) > RUNTIME_PROJECTION_MAX_ROWS:
                raise ValueError("Wiki runtime projection exceeds row limit")
            return values

        constraints = []
        for row in rows(
            "SELECT constraint_json FROM constraints WHERE revision_id=? ORDER BY constraint_id",
        ):
            raw_json = str(row["constraint_json"])
            if len(raw_json) > RUNTIME_PROJECTION_MAX_JSON_CHARS:
                raise ValueError("Wiki constraint projection exceeds size limit")
            try:
                value = json.loads(raw_json)
            except Exception:
                continue
            if isinstance(value, dict):
                constraints.append(value)

        refs: Dict[str, Dict[str, Any]] = {}
        for row in rows(
            "SELECT ref_id, ref_json FROM document_refs WHERE revision_id=? ORDER BY ref_id",
        ):
            raw_json = str(row["ref_json"])
            if len(raw_json) > RUNTIME_PROJECTION_MAX_JSON_CHARS:
                raise ValueError("Wiki ref projection exceeds size limit")
            try:
                value = json.loads(raw_json)
            except Exception:
                continue
            if isinstance(value, dict):
                refs[str(row["ref_id"])] = value

        compiler_kind = None
        try:
            revision = self.wiki_store.revision_metadata(revision_id)
            compiler = revision.get("compiler") if isinstance(revision, Mapping) else None
            if isinstance(compiler, Mapping):
                compiler_kind = str(compiler.get("kind") or "") or None
        except (AttributeError, OSError, ValueError):
            pass

        if self._brief_enabled:
            self._brief = self.wiki_store.read_project_brief(self.wiki_store.revision_metadata(revision_id), refs)
        if self._brief:
            from .compiler.project_brief import validate_brief
            validate_brief(self._brief, revision_id, self.source_manifest_digest, {
                ref: data for ref, data in refs.items() if self.source_index.knowledge_section(ref)
            })
        self._pinned_revision_id = revision_id
        self._pinned_constraints = tuple(constraints)
        self._pinned_refs = refs
        self._pinned_compiler_kind = compiler_kind

    def search_sections(self, query, *, doc_kind=None, module_hint=None, include_constraints=True):
        def matches(item):
            if doc_kind and doc_kind != item["doc_kind"]:
                return False
            if not module_hint:
                return True
            return module_hint in item["relative_path"] or any(
                isinstance(scope, str)
                and (
                    fnmatch.fnmatchcase(module_hint, scope)
                    or module_hint.rstrip("/") == scope.rstrip("/*")
                    or module_hint.startswith(scope.rstrip("/") + "/")
                )
                for scope in item["scope_paths"]
            )

        def projection(item, snippet, reasons, kind):
            return {
                **{k: v for k, v in item.items() if k != "text"},
                "snippet": snippet[:420],
                "snippet_truncated": len(snippet) > 420,
                "match_reasons": reasons,
                "item_type": kind,
            }

        results = [
            projection(item, item["text"], reasons, "section")
            for item, reasons in self.source_index.search_sections(query)
            if matches(item)
        ]
        if include_constraints:
            terms = tuple(dict.fromkeys(query.casefold().split()))
            for c in self._pinned_constraints:
                statement = str(c.get("statement", ""))
                folded = statement.casefold()
                if c.get("status") not in {"active", "conflicted"} or not any(
                    t in folded for t in terms
                ):
                    continue
                if any(
                    not self._pinned_refs.get(ref, {}).get("resolvable")
                    for ref in c.get("source_refs", ())
                ):
                    continue
                for ref in c.get("source_refs", ()):
                    item = self.source_index.knowledge_section(ref)
                    if item and matches(item):
                        results.append(
                            {
                                **projection(item, statement, ["constraint"], "constraint"),
                                "constraint_id": c["constraint_id"],
                            }
                        )
                        break
        return results

    @property
    def revision_id(self):
        return self._pinned_revision_id

    def constraints_for_review(self):
        return deepcopy(list(self._pinned_constraints))

    def get_project_brief(self):
        return deepcopy(self._brief)

    def save_human_overrides(self, items):
        if self.wiki_store is None:
            raise ValueError("Wiki store is unavailable")
        self.wiki_store.save_human_overrides(items)

    def _record_context(self, context: Mapping[str, Any]) -> Dict[str, Any]:
        with self._telemetry_lock:
            mode = str(context.get("resolution_mode", "none"))
            self._telemetry["resolution_count"] += 1
            if mode == "wiki":
                self._telemetry["wiki_resolution_count"] += 1
            elif mode == "source_fallback":
                self._telemetry["source_fallback_count"] += 1
            else:
                self._telemetry["none_count"] += 1
            selection_value = context.get("selection")
            selection: Mapping[str, Any] = (
                selection_value if isinstance(selection_value, Mapping) else {}
            )
            self._telemetry["knowledge_context_tokens"] += int(selection.get("estimated_tokens", 0) or 0)
            facts = len(context.get("constraints") or ())
            self._telemetry["incremental_fact_count"] += facts
            for key, counter_name in (("selected_constraint_ids", "selected_constraint_ids"), ("selected_source_ref_ids", "selected_source_ref_ids")):
                counter = self._telemetry[counter_name]
                for value in selection.get(key, ()):
                    counter[str(value)] += 1
            reason = selection.get("fallback_reason")
            if reason:
                self._telemetry["fallback_reasons"][str(reason)] += 1
        return dict(context)

    def telemetry_snapshot(self) -> Dict[str, Any]:
        with self._telemetry_lock:
            return {
                "effective_mode": self.mode,
                "active_effective_mode": self.mode == "active",
                "resolution_count": int(self._telemetry["resolution_count"]),
                "wiki_resolution_count": int(self._telemetry["wiki_resolution_count"]),
                "source_fallback_count": int(self._telemetry["source_fallback_count"]),
                "none_count": int(self._telemetry["none_count"]),
                "knowledge_context_tokens": int(self._telemetry["knowledge_context_tokens"]),
                "incremental_fact_count": int(self._telemetry["incremental_fact_count"]),
                "wiki_context_injected": bool(self.mode == "active" and self._telemetry["wiki_resolution_count"] > 0 and self._telemetry["incremental_fact_count"] > 0 and self._telemetry["knowledge_context_tokens"] > 0),
                "selected_constraint_ids": dict(sorted(self._telemetry["selected_constraint_ids"].items())),
                "selected_source_ref_ids": dict(sorted(self._telemetry["selected_source_ref_ids"].items())),
                "fallback_reasons": dict(sorted(self._telemetry["fallback_reasons"].items())),
            }

    @staticmethod
    def _obligation(candidate: Mapping[str, Any], evidence_pack: Optional[Mapping[str, Any]]) -> ConstraintObligation:
        evidence = evidence_pack or {}
        merged: Dict[str, Any] = dict(candidate)
        if isinstance(evidence.get("obligation"), Mapping):
            merged.update(evidence["obligation"])
        for key in ("defect_class", "defect_family", "category_family", "struct_name", "type_name"):
            if key in evidence:
                merged.setdefault(key, evidence[key])
        if "target" not in merged:
            merged["target"] = dict(merged)
        return ConstraintObligation.from_mapping(merged)

    def _active_projection(self) -> Tuple[Optional[str], Tuple[Dict[str, Any], ...], Mapping[str, Dict[str, Any]]]:
        return self._pinned_revision_id, self._pinned_constraints, self._pinned_refs

    def _constraint_matches(self, item: Mapping[str, Any], obligation: ConstraintObligation) -> int:
        if (
            item.get("status") not in {"active", "conflicted"}
            or item.get("authority") != "documented_contract"
        ):
            return 0
        scope = item.get("scope") or {}
        project = getattr(self.source_index, "project_id", None) or scope.get("project_id")
        if project and obligation.project_id and obligation.project_id != project:
            return 0
        project = project or obligation.project_id
        if scope.get("project_id") and project and scope["project_id"] != project:
            return 0
        subject = item.get("subject") or {}
        canonical = str(subject.get("canonical_id", ""))
        name = _subject_name(canonical)
        kind = subject.get("kind")
        if kind == "project" and name != project:
            return 0

        path = obligation.candidate_file
        path_subject = canonical.startswith("path:")
        if path_subject and not (path == name or path.startswith(name.rstrip("/") + "/")):
            return 0
        globs = scope.get("path_globs") or ()
        if globs and (
            not path
            or not any(
                fnmatch.fnmatchcase(path, glob) or path.startswith(glob.rstrip("/") + "/")
                for glob in globs
            )
        ):
            return 0
        paths = [path, *(_subject_name(module) for module in obligation.module_ids)]
        modules = (
            [name] if kind == "module" else [_subject_name(m) for m in scope.get("module_ids", ())]
        )
        depth = max(
            (
                module.count("/") + 1
                for module in modules
                if module
                and any(
                    candidate == module or candidate.startswith(module.rstrip("/") + "/")
                    for candidate in paths
                )
            ),
            default=0,
        )
        if modules and not depth:
            # A logical module (e.g. module:parser) need not be a filesystem directory.
            # Use it as a hard boundary when the query supplies a module or it names a path.
            if (
                kind == "module"
                or obligation.module_ids
                or any("/" in module for module in modules)
            ):
                return 0

        symbols = (
            *obligation.subject_ids,
            obligation.function_id or "",
            obligation.entry_function or "",
            *obligation.lock_ids,
            *obligation.resource_ids,
            *obligation.type_names,
            *obligation.extra_terms,
        )
        symbol_hit = kind not in {"module", "project"} and any(
            s
            and (
                canonical == s
                or name == s
                or (":" not in canonical and _subject_name(s) == name)
                or (
                    kind in {"api", "symbol"}
                    and _subject_name(s) == name
                    and s.startswith(("api:", "symbol:"))
                )
            )
            for s in symbols
        )
        exact_kind = item.get("kind") == obligation.obligation_kind
        family = _family(str(item.get("kind", "")))
        related = family and any(
            _family(k) == family for k in (obligation.obligation_kind, *obligation.defect_families)
        )
        # Named APIs/types need a local anchor when only the defect family agrees.
        # Generic topics can be relevant on the strength of the family alone.
        if not (
            symbol_hit
            or path_subject
            or depth
            or globs
            or kind == "project"
            or ((not any(symbols) or kind == "topic") and (exact_kind or related))
        ):
            return 0
        return (
            64 * int(symbol_hit)
            + (16 + min(depth, 12) if depth else 0)
            + 16 * bool(globs or path_subject)
            + 8 * exact_kind
            + 4 * bool(related)
            + int(kind == "project")
        )

    def _wiki_constraints(self, obligation: ConstraintObligation) -> Tuple[Dict[str, Any], ...]:
        rid, constraints, refs = self._active_projection()
        if rid is None:
            return ()
        ranked = []
        for item in constraints:
            source_refs = item.get("source_refs") or ()
            if not source_refs or any(
                not refs.get(ref, {}).get("resolvable") for ref in source_refs
            ):
                continue
            # Older revisions stored managed scopes only on the cited document refs.
            scope = item.get("scope") or {}
            if not scope.get("path_globs"):
                paths = sorted({path for ref in source_refs for path in refs[ref].get("scope_paths", ())})
                if paths:
                    item = {**item, "scope": {**scope, "path_globs": paths}}
            score = self._constraint_matches(item, obligation)
            if score:
                ranked.append((score, item))
        ranked.sort(key=lambda hit: (-hit[0], str(hit[1].get("constraint_id", ""))))
        return tuple(item for _, item in ranked)

    def resolve_for_candidate(
        self,
        candidate: Mapping[str, Any],
        evidence_pack: Optional[Mapping[str, Any]] = None,
        *,
        max_tokens: Optional[int] = None,
        compiler_available: Optional[bool] = None,
        fallback_reason: str = "compiler_unavailable",
    ) -> Dict[str, Any]:
        if max_tokens is None:
            max_tokens = DEFAULT_PROJECT_KNOWLEDGE_MAX_TOKENS
        if max_tokens < 256:
            raise ValueError("max_tokens must be at least 256")
        if max_tokens > DEFAULT_PROJECT_KNOWLEDGE_MAX_TOKENS:
            raise ValueError(
                f"max_tokens must not exceed {DEFAULT_PROJECT_KNOWLEDGE_MAX_TOKENS}"
            )
        obligation = self._obligation(candidate, evidence_pack)
        candidate_file = obligation.candidate_file or "unknown.md"
        target = {
            "module_ids": list(obligation.module_ids),
            "subject_ids": list(obligation.subject_ids),
            "obligation_kinds": ([obligation.obligation_kind] if obligation.obligation_kind not in {"", "unknown"} else []),
            "candidate_file": candidate_file,
        }
        if obligation.function_id:
            target["function_id"] = obligation.function_id
        if obligation.entry_function:
            target["entry_function"] = obligation.entry_function
        matched_constraints = self._wiki_constraints(obligation)
        constraints: List[Dict[str, Any]] = []
        brief = self.get_project_brief()
        if brief and brief["estimated_tokens"] > max_tokens:
            brief = None
        brief_cost = brief["estimated_tokens"] if brief else 0
        used_tokens = brief_cost
        for item in matched_constraints:
            if len(constraints) >= MAX_WIKI_CONSTRAINTS:
                break
            cost = _tokens(str(item.get("statement", "")))
            if used_tokens + cost > max_tokens:
                continue
            constraints.append(item)
            used_tokens += cost
        omitted_constraint_count = len(matched_constraints) - len(constraints)
        effective_compiler = self.compiler_available if compiler_available is None else compiler_available
        if effective_compiler is None:
            effective_compiler = self._pinned_compiler_kind in {"llm", "mixed"}
        if matched_constraints and effective_compiler:
            selected_ids = {
                str(item.get("constraint_id")) for item in constraints
                if item.get("constraint_id")
            }
            by_id = {
                str(item.get("constraint_id")): item
                for item in constraints
                if item.get("constraint_id")
            }
            # Keep conflict semantics explicit in the Validator context.  A
            # conflict is a connected group of selected competing constraints;
            # it is context for adjudication, never proof by itself.
            conflict_graph: Dict[str, Set[str]] = {
                constraint_id: set() for constraint_id in selected_ids
            }
            for item in constraints:
                constraint_id = str(item.get("constraint_id") or "")
                if item.get("status") != "conflicted" or constraint_id not in selected_ids:
                    continue
                for other_id in item.get("conflicts_with", ()) or ():
                    other_id = str(other_id)
                    if other_id in selected_ids and other_id != constraint_id:
                        conflict_graph[constraint_id].add(other_id)
                        conflict_graph[other_id].add(constraint_id)
            conflicts = []
            visited = set()
            for start in sorted(conflict_graph):
                if start in visited or not conflict_graph[start]:
                    continue
                stack = [start]
                component = set()
                while stack:
                    current = stack.pop()
                    if current in component:
                        continue
                    component.add(current)
                    stack.extend(conflict_graph[current] - component)
                visited.update(component)
                if len(component) < 2:
                    continue
                source_refs = sorted({
                    str(ref)
                    for constraint_id in component
                    for ref in by_id[constraint_id].get("source_refs", ())
                    if ref
                })
                subject_ids = sorted({
                    str((by_id[constraint_id].get("subject") or {}).get("canonical_id", ""))
                    for constraint_id in component
                    if isinstance(by_id[constraint_id].get("subject"), Mapping)
                })
                conflicts.append({
                    "subject_id": subject_ids[0] if len(subject_ids) == 1 else ", ".join(subject_ids),
                    "constraint_ids": sorted(component),
                    "reason": "Conflicting documented constraints; resolve against source and code evidence.",
                    "source_refs": source_refs,
                })
                if len(conflicts) >= 8:
                    break
            constraint_items: List[Dict[str, Any]] = []
            for item in constraints:
                subject_value = item.get("subject")
                subject: Mapping[str, Any] = (
                    subject_value if isinstance(subject_value, Mapping) else {}
                )
                constraint_items.append(
                    {
                        key: item.get(key)
                        for key in (
                            "constraint_id",
                            "kind",
                            "statement",
                            "authority",
                            "normativity",
                            "status",
                            "source_refs",
                            "conflicts_with",
                        )
                        if key in item
                    }
                    | {
                        "subject_id": str(subject.get("canonical_id", "")),
                        "subject_kind": str(subject.get("kind", "")),
                    }
                )
            selected_source_refs = list(dict.fromkeys(
                [ref for item in constraint_items for ref in item.get("source_refs", ())]
            ))
            context: Dict[str, Any] = {
                "schema_version": "zscope.validator-project-knowledge.v1",
                "resolution_mode": "wiki",
                "project_id": obligation.project_id or getattr(self.source_index, "project_id", "project"),
                "wiki_revision_id": self._pinned_revision_id,
                "source_manifest_digest": self.source_manifest_digest,
                "context_digest": ZERO_DIGEST,
                "target": target,
                **({"project_brief": brief} if brief else {}),
                "constraints": constraint_items,
                "source_excerpts": [],
                "conflicts": conflicts,
                "unknowns": [],
                "selection": {"max_tokens": max_tokens, "estimated_tokens": used_tokens, "selected_constraint_ids": [item["constraint_id"] for item in constraint_items], "omitted_constraint_count": omitted_constraint_count, "omitted_source_excerpt_count": 0, "selected_source_ref_ids": selected_source_refs, "ranking_version": "documented-constraint-rank.v3", "fallback_reason": None},
            }
            context["context_digest"] = digest_json({key: value for key, value in context.items() if key != "context_digest"})
            return self._record_context(context)
        resolution = DirectDocumentResolver(self.source_index).resolve(
            obligation,
            # Retrieve the ranked candidate set without applying the context
            # count/token budget.  Those are project_knowledge projection
            # concerns and must be accounted for by this program-owned layer.
            max_results=None,
            max_documents=None,
            max_tokens=None,
            fallback_reason=fallback_reason,
        )
        matched_excerpts = [item.to_dict() for item in resolution.source_excerpts]
        excerpts: List[Dict[str, Any]] = []
        used_tokens = brief_cost
        for item in matched_excerpts:
            if len(excerpts) >= MAX_SOURCE_EXCERPTS:
                break
            cost = _tokens(str(item.get("text", "")))
            if used_tokens + cost > max_tokens:
                continue
            excerpts.append(item)
            used_tokens += cost
        omitted_source_excerpt_count = len(matched_excerpts) - len(excerpts)
        # Preserve source_fallback when matches existed but the shared token
        # budget left no excerpt room; the omission counter explains why the
        # selected projection is empty.
        mode = "source_fallback" if matched_excerpts else ("wiki" if brief else "none")
        context = {
            "schema_version": "zscope.validator-project-knowledge.v1",
            "resolution_mode": mode,
            "project_id": obligation.project_id or getattr(self.source_index, "project_id", "project"),
            "wiki_revision_id": self._pinned_revision_id if mode == "wiki" else None,
            "source_manifest_digest": self.source_manifest_digest,
            "context_digest": ZERO_DIGEST,
            "target": target,
            "constraints": [],
            "source_excerpts": excerpts,
            **({"project_brief": brief} if brief else {}),
            "conflicts": [],
            "unknowns": [],
            "selection": {"max_tokens": max_tokens, "estimated_tokens": used_tokens, "selected_constraint_ids": [], "omitted_constraint_count": 0, "omitted_source_excerpt_count": omitted_source_excerpt_count, "selected_source_ref_ids": [item["ref_id"] for item in excerpts], "ranking_version": "source-index.v1", "fallback_reason": resolution.fallback_reason},
        }
        context["context_digest"] = digest_json({key: value for key, value in context.items() if key != "context_digest"})
        return self._record_context(context)

    resolve = resolve_for_candidate


__all__ = ["ProjectKnowledgeService", "validate_project_knowledge"]
