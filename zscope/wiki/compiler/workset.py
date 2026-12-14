"""Program-owned bounded IngestWorkset construction."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import PurePosixPath
from types import MappingProxyType
from typing import Any, Dict, Mapping, Optional, Sequence, Tuple, Union

from ..identity import stable_id
from ..models import SourceManifest
from ..schema import SchemaValidationError, validate_instance
from ..source_index import SourceIndex


@dataclass(frozen=True)
class WikiIngestPlan:
    """In-memory publication metadata for a batch of accepted documents."""

    workset_id: str
    project_id: str
    base_revision_id: Optional[str]
    source_manifest_digest: str
    added_source_ids: Tuple[str, ...]
    changed_source_ids: Tuple[str, ...]
    removed_source_ids: Tuple[str, ...]
    limits: Mapping[str, Optional[int]]
    initial: Optional[bool]
    created_at: str

    def _metadata(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "workset_id": self.workset_id,
            "project_id": self.project_id,
            "base_revision_id": self.base_revision_id,
            "source_manifest_digest": self.source_manifest_digest,
            "added_source_ids": self.added_source_ids,
            "changed_source_ids": self.changed_source_ids,
            "removed_source_ids": self.removed_source_ids,
            "limits": dict(self.limits),
            "created_at": self.created_at,
        }
        if self.initial is not None:
            result["initial"] = self.initial
        return result


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _manifest(value: Union[SourceManifest, Mapping[str, Any]]) -> SourceManifest:
    if isinstance(value, SourceManifest):
        return value
    return SourceIndex._manifest(value)  # type: ignore[arg-type]


def _section_ref_id(section: Mapping[str, Any]) -> str:
    return stable_id("docref", str(section.get("source_id", "")), str(section.get("section_id", "")))


def _ref_catalog_for_sections(
    index: SourceIndex, sections: Sequence[Mapping[str, Any]]
) -> Tuple[Dict[str, Any], ...]:
    source_ids = sorted({section["source_id"] for section in sections})
    if not source_ids:
        return ()
    placeholders = ",".join("?" for _ in source_ids)
    documents = {
        row["source_id"]: row
        for row in index.connection.execute(
            f"SELECT source_id, relative_path, content_digest FROM documents WHERE source_id IN ({placeholders})",
            source_ids,
        )
    }
    result = []
    for section in sections:
        document = documents[section["source_id"]]
        excerpt = section["excerpt"]
        item = {
            "schema_version": "zscope.document-ref.v1",
            "ref_id": _section_ref_id(section),
            "source_id": section["source_id"],
            "relative_path": document["relative_path"],
            "heading_path": section["heading_path"],
            "start_line": section["start_line"],
            "end_line": section["end_line"],
            "source_digest": document["content_digest"],
            "excerpt_digest": "sha256:" + hashlib.sha256(excerpt.encode("utf-8")).hexdigest(),
            "resolvable": True,
            "excerpt": excerpt,
        }
        for name in ("fragment_index", "fragment_count", "char_start", "char_end"):
            if name in section:
                item[name] = section[name]
        item.update(index.source_metadata(item["ref_id"]))
        result.append(item)
    return tuple(result)


# Treat declarations as opaque subject IDs. In particular a module path is
# never opened, and namespaces in C++ type names stay intact.
_DECLARED_SUBJECT = re.compile(
    r"(?<![\w:/.-])(?:module|topic|type|config|project):"
    r"[A-Za-z0-9_]+(?:(?:::|[./-])[A-Za-z0-9_]+)*(?![\w:/-]|\.[\w./-])"
)
_SYMBOL_NOISE = re.compile(r"[\x00-\x1f\x7f-\x9f$|;&=<>\"'\\*?{}\[\]]")
_SYMBOL_NAME = re.compile(r"[\w.:-]+")
_SIGNATURE = re.compile(r"[^()]+\(.*\)")
_SOURCE_SUFFIXES = (".c", ".cc", ".cpp", ".h", ".hpp", ".java")


def _allowed_subject_ids(project_id: str, sections: Sequence[Mapping[str, Any]]) -> Tuple[str, ...]:
    values: set[str] = set()

    def add(*candidates: str) -> None:
        values.update(value for value in candidates if 1 <= len(value) <= 300)

    add(f"project:{project_id}", project_id)
    for section in sections:
        for match in _DECLARED_SUBJECT.finditer(str(section.get("excerpt", ""))):
            add(match[0])
        for item in section.get("module_hints", ()):
            if isinstance(item, str) and _DECLARED_SUBJECT.fullmatch(item):
                add(item)
        for raw in section.get("symbols", ()):
            text = str(raw)
            if _SYMBOL_NOISE.search(text):
                continue
            symbol = text.strip().strip("`")
            if not any(char.isalnum() for char in symbol) or symbol.startswith("-"):
                continue
            if (
                symbol.partition(":")[0] in {"module", "topic", "type", "config", "project"}
                and ":" in symbol
            ):
                if _DECLARED_SUBJECT.fullmatch(symbol):
                    add(symbol)
                continue
            if "/" in symbol or symbol.endswith(_SOURCE_SUFFIXES):
                if (
                    not symbol.startswith("/") and ".." not in symbol and ":" not in symbol
                    and not any(char.isspace() for char in symbol)
                ):
                    add(symbol, f"path:{symbol}")
                continue
            name = symbol.split("(", 1)[0].strip()
            if _SYMBOL_NAME.fullmatch(name) and any(char.isalnum() for char in name):
                if name == symbol or _SIGNATURE.fullmatch(symbol):
                    add(name, f"api:{name}", f"symbol:{name}", symbol)
    return tuple(sorted(values))


def _sections_for_sources(index: SourceIndex, source_ids: Sequence[str]) -> Tuple[Dict[str, Any], ...]:
    """Project bounded source sections into the Compiler input envelope."""

    if not source_ids:
        return ()
    placeholders = ",".join("?" for _ in source_ids)
    rows = index.connection.execute(
        f"SELECT * FROM sections WHERE source_id IN ({placeholders}) ORDER BY source_id, start_line, section_id",
        tuple(source_ids),
    ).fetchall()
    links: Dict[str, list] = {}
    for row in index.connection.execute(
        f"SELECT source_id, target FROM links WHERE source_id IN ({placeholders}) ORDER BY source_id, target",
        tuple(source_ids),
    ).fetchall():
        links.setdefault(str(row["source_id"]), []).append(str(row["target"]))
    selected = []
    for row in rows:
        excerpt = str(row["excerpt"])
        # Keep whole sections only; truncating text would invalidate its
        # source digest and make later DocumentRef resolution ambiguous.
        item = {
                "schema_version": "zscope.document-section.v1",
                "section_id": row["section_id"],
                "source_id": row["source_id"],
                "heading_path": json.loads(row["heading_path_json"]),
                "heading_level": int(row["heading_level"]),
                "start_line": int(row["start_line"]),
                "end_line": int(row["end_line"]),
                "text_digest": row["text_digest"],
                "excerpt": excerpt,
                "symbols": json.loads(row["symbols_json"]),
                "module_hints": json.loads(row["module_hints_json"]),
                "normative_terms": json.loads(row["normative_terms_json"]),
                "link_targets": links.get(str(row["source_id"]), []),
            }
        for name in ("fragment_index", "fragment_count", "char_start", "char_end"):
            if row[name] is not None:
                item[name] = int(row[name])
        selected.append(item)
    return tuple(selected)


def build_ingest_plan(
    manifest: Union[SourceManifest, Mapping[str, Any]],
    *,
    base_revision_id: Optional[str] = None,
    added_source_ids: Sequence[str] = (),
    changed_source_ids: Sequence[str] = (),
    removed_source_ids: Sequence[str] = (),
    max_constraints: Optional[int] = None,
    max_wall_seconds: Optional[int] = None,
    initial: Optional[bool] = None,
) -> WikiIngestPlan:
    """Plan a single publication without loading source sections."""

    source_manifest = _manifest(manifest)
    accepted = {item.source_id for item in source_manifest.accepted}
    added = tuple(dict.fromkeys(str(item) for item in added_source_ids))
    changed = tuple(dict.fromkeys(str(item) for item in changed_source_ids))
    removed = tuple(dict.fromkeys(str(item) for item in removed_source_ids))
    all_changed = set(added) | set(changed) | set(removed)
    # An explicitly supplied ``initial=False`` empty delta is a real no-op:
    # callers use it for a manifest-only freshness refresh when accepted
    # Markdown did not change.  Preserve the empty sets so the deterministic
    # compiler can publish the existing Wiki content without invoking an LLM.
    # The historical default (no delta and no explicit initial marker) still
    # bootstraps all accepted sources for standalone initial worksets.
    explicit_noop = not all_changed and initial is False
    if not all_changed and not explicit_noop:
        all_changed = accepted
        added = tuple(sorted(accepted))
    # Added/changed sources must be present in the current accepted manifest.
    # Removed IDs intentionally come from the previous manifest and therefore
    # are absent from the current one; retaining them in the workset is what
    # lets the store mark their refs/constraints stale.
    if (set(added) | set(changed)) - accepted:
        unknown = sorted((set(added) | set(changed)) - accepted)
        raise ValueError(f"workset source IDs are not accepted by manifest: {unknown}")
    if set(added) & set(changed) or set(added) & set(removed) or set(changed) & set(removed):
        raise ValueError(
            "added_source_ids, changed_source_ids and removed_source_ids must be disjoint"
        )
    limits = {"max_constraints": max_constraints, "max_wall_seconds": max_wall_seconds}
    for name, limit in limits.items():
        if limit is not None and (type(limit) is not int or limit < 1):
            raise ValueError(f"invalid IngestWorkset: {name} must be a positive integer")
    return WikiIngestPlan(
        workset_id=stable_id(
            "workset",
            source_manifest.project_id,
            source_manifest.source_manifest_digest,
            base_revision_id or "none",
            *sorted(all_changed),
        ),
        project_id=source_manifest.project_id,
        base_revision_id=base_revision_id,
        source_manifest_digest=source_manifest.source_manifest_digest,
        added_source_ids=added,
        changed_source_ids=changed,
        removed_source_ids=removed,
        limits=MappingProxyType(limits),
        initial=None if initial is None else bool(initial),
        created_at=_now(),
    )


def _make_workset(
    metadata: Mapping[str, Any],
    index: SourceIndex,
    sections: Sequence[Mapping[str, Any]],
) -> Dict[str, Any]:
    catalog = _ref_catalog_for_sections(index, sections)
    result = {
        **metadata,
        "schema_version": "zscope.wiki-ingest-workset.v1",
        "added_source_ids": list(metadata["added_source_ids"]),
        "changed_source_ids": list(metadata["changed_source_ids"]),
        "removed_source_ids": list(metadata["removed_source_ids"]),
        "allowed_source_refs": [ref["ref_id"] for ref in catalog],
        "source_ref_catalog": list(catalog),
        # The wire field is a bounded projection. Compute the actual allowlist
        # from indexed features before applying the section schema limits.
        "source_sections": [
            {**section, "symbols": [s for s in section["symbols"] if 1 <= len(s) <= 240][:128]}
            for section in sections
        ],
        "allowed_subject_ids": list(_allowed_subject_ids(metadata["project_id"], sections)),
    }

    try:
        validate_instance(result, "zscope.wiki-ingest-workset.v1")
    except SchemaValidationError as exc:
        raise ValueError("invalid IngestWorkset: " + "; ".join(exc.errors)) from exc
    return result


def _document_metadata(plan: WikiIngestPlan, source_id: str) -> Dict[str, Any]:
    if source_id not in plan.added_source_ids and source_id not in plan.changed_source_ids:
        raise ValueError(f"document source is outside the ingest plan: {source_id}")
    return {
        **plan._metadata(),
        "workset_id": stable_id("workset", plan.workset_id, source_id),
        "added_source_ids": [source_id] if source_id in plan.added_source_ids else [],
        "changed_source_ids": [source_id] if source_id in plan.changed_source_ids else [],
        "removed_source_ids": [],
    }


def build_document_workset(
    plan: WikiIngestPlan, *, source_index: SourceIndex, source_id: str
) -> Dict[str, Any]:
    """Build a bounded workset for one document that fits without chunking."""
    if source_index.source_manifest_digest != plan.source_manifest_digest:
        raise ValueError("source index belongs to a different manifest")
    metadata = _document_metadata(plan, source_id)
    return _make_workset(metadata, source_index, _sections_for_sources(source_index, (source_id,)))


def build_ingest_workset(
    manifest: Union[SourceManifest, Mapping[str, Any]],
    *,
    source_index: SourceIndex,
    base_revision_id: Optional[str] = None,
    added_source_ids: Sequence[str] = (),
    changed_source_ids: Sequence[str] = (),
    removed_source_ids: Sequence[str] = (),
    target_page_ids: Optional[Sequence[str]] = None,
    allowed_existing_pages: Sequence[str] = (),
    max_constraints: Optional[int] = None,
    max_wall_seconds: Optional[int] = None,
    initial: Optional[bool] = None,
) -> Dict[str, Any]:
    """Create a fixed-schema workset from accepted source IDs only."""
    plan = build_ingest_plan(
        manifest,
        base_revision_id=base_revision_id,
        added_source_ids=added_source_ids,
        changed_source_ids=changed_source_ids,
        removed_source_ids=removed_source_ids,
        max_constraints=max_constraints,
        max_wall_seconds=max_wall_seconds,
        initial=initial,
    )
    active = tuple(sorted((*plan.added_source_ids, *plan.changed_source_ids)))
    sections = _sections_for_sources(source_index, active)
    return _make_workset(plan._metadata(), source_index, sections)


def build_llm_input_projection(workset: Mapping[str, Any]) -> Dict[str, Any]:
    """Project one document Workset into the model-facing input.

    Compiler calls are intentionally document-scoped.  The full Workset is an
    orchestration and validation envelope; it must never be serialized to the
    model.  A projection contains only the relative document path, a stable
    human title, the deterministic change kind and source excerpts.  Identity,
    allowlists and limits remain program-owned and are checked against the
    original Workset when the terminal tool is submitted.
    """

    if not isinstance(workset, Mapping):
        raise TypeError("workset must be a mapping")

    def _ids(name: str) -> list[str]:
        value = workset.get(name, ())
        if isinstance(value, str):
            value = (value,)
        if not isinstance(value, (list, tuple, set)):
            return []
        if isinstance(value, set):
            value = sorted(value, key=str)
        return list(dict.fromkeys(str(item) for item in value if str(item)))

    added = _ids("added_source_ids")
    changed = _ids("changed_source_ids")
    removed = _ids("removed_source_ids")

    active_source_ids = tuple(dict.fromkeys((*added, *changed)))
    if not active_source_ids:
        if removed:
            raise ValueError("removed sources do not enter the Wiki Compiler")
        raise ValueError("noop Worksets do not enter the Wiki Compiler")
    if len(active_source_ids) != 1:
        raise ValueError("build_llm_input_projection requires exactly one Markdown document")
    source_id = active_source_ids[0]

    # The analyzer may explicitly mark a bootstrap compilation (for example,
    # when the parent revision is only a deterministic skeleton).  Standalone
    # callers retain the base-revision fallback for compatibility.
    initial_marker = workset.get("initial")
    if initial_marker is True or (
        initial_marker is not False
        and added
        and not changed
        and not workset.get("base_revision_id")
    ):
        change = "initial"
    elif added or changed or removed:
        change = "incremental"
    else:
        change = "noop"

    catalog = {
        str(item.get("ref_id")): item
        for item in workset.get("source_ref_catalog", ())
        if isinstance(item, Mapping) and str(item.get("ref_id", ""))
    }
    sections = []
    active_source_set = {source_id}
    for raw in workset.get("source_sections", ()):
        if not isinstance(raw, Mapping):
            raise ValueError("source section must be an object")
        section_source_id = str(raw.get("source_id", ""))
        section_id = str(raw.get("section_id", ""))
        if not section_source_id or not section_id:
            raise ValueError("source section lacks source_id or section_id")
        if section_source_id not in active_source_set:
            raise ValueError(
                f"source section source_id is outside active delta: {section_source_id}"
            )
        ref_id = stable_id("docref", section_source_id, section_id)
        ref = catalog.get(ref_id)
        if ref is None:
            raise ValueError(f"source section ref is missing from catalog: {ref_id}")
        if str(ref.get("source_id", "")) != section_source_id:
            raise ValueError(f"source ref source_id mismatch: {ref_id}")
        if not str(ref.get("relative_path", "")):
            raise ValueError(f"source ref lacks relative_path: {ref_id}")
        section_projection = {
                "ref_id": ref_id,
                "heading_path": [str(item) for item in raw.get("heading_path", ())],
                "start_line": int(raw.get("start_line", 0)),
                "end_line": int(raw.get("end_line", 0)),
                "text": str(raw.get("excerpt", "")),
            }
        for name in ("fragment_index", "fragment_count", "char_start", "char_end"):
            if raw.get(name) is not None:
                section_projection[name] = int(raw[name])
        sections.append(section_projection)

    sections.sort(
        key=lambda item: (
            item["start_line"],
            item["end_line"],
            item["ref_id"],
        )
    )
    ref = next(
        (
            item
            for item in workset.get("source_ref_catalog", ())
            if isinstance(item, Mapping) and str(item.get("source_id", "")) == source_id
        ),
        None,
    )
    if ref is None:
        raise ValueError(f"source document is missing from ref catalog: {source_id}")
    file_path = str(ref.get("relative_path", "")).strip()
    if not file_path:
        raise ValueError(f"source document has no relative path: {source_id}")
    normalized_path = file_path.replace("\\", "/")
    path_obj = PurePosixPath(normalized_path)
    if (
        path_obj.is_absolute()
        or re.match(r"^[A-Za-z]:/", normalized_path)
        or ".." in path_obj.parts
        or re.search(r"[\x00-\x1f\x7f]", normalized_path)
    ):
        raise ValueError(f"source document path is not project-relative: {file_path}")
    file_path = normalized_path
    while file_path.startswith("./"):
        file_path = file_path[2:]
    if not file_path:
        raise ValueError(f"source document path is invalid: {source_id}")
    # The project title is intentionally program-owned.  Callers may provide a
    # display title in a private Workset field; project_id is the stable
    # fallback used by the normal ingestion path.
    title = str(
        workset.get("title")
        or workset.get("project_title")
        or workset.get("project_id")
        or file_path
    ).strip()
    if not title:
        title = file_path
    if len(title) > 240 or re.search(r"[\x00-\x1f\x7f]", title):
        raise ValueError("source document title is invalid")
    return {
        "file_path": file_path,
        "title": title,
        "change": change,
        "sections": sections,
    }


def split_workset_by_document(workset: Mapping[str, Any]) -> Tuple[Dict[str, Any], ...]:
    """Return one validation Workset per added/changed Markdown document.

    The parent Workset remains the publication boundary.  Child Worksets only
    narrow source/ref/subject allowlists so an individual model call cannot
    cite another document.  ``removed_source_ids`` are deliberately omitted;
    removed-only changes are handled deterministically by ``WikiCompiler``.
    """

    if not isinstance(workset, Mapping):
        raise TypeError("workset must be a mapping")

    def _ids(name: str) -> Tuple[str, ...]:
        value = workset.get(name, ())
        if isinstance(value, str):
            value = (value,)
        if not isinstance(value, (list, tuple, set)):
            return ()
        return tuple(dict.fromkeys(str(item) for item in value if str(item)))

    added = _ids("added_source_ids")
    changed = _ids("changed_source_ids")
    active = tuple(dict.fromkeys((*added, *changed)))
    if not active:
        return ()
    catalog = {
        str(item.get("ref_id")): item
        for item in workset.get("source_ref_catalog", ())
        if isinstance(item, Mapping) and str(item.get("ref_id", ""))
    }
    children = []
    from ..schema import SchemaValidationError, validate_instance

    for source_id in sorted(active):
        child = dict(workset)
        child["workset_id"] = stable_id("workset", str(workset.get("workset_id", "")), source_id)
        child["added_source_ids"] = [source_id] if source_id in added else []
        child["changed_source_ids"] = [source_id] if source_id in changed else []
        child["removed_source_ids"] = []
        refs = {
            str(ref.get("ref_id"))
            for ref in catalog.values()
            if str(ref.get("source_id", "")) == source_id
        }
        child["allowed_source_refs"] = sorted(refs)
        child["source_ref_catalog"] = [
            ref
            for ref in workset.get("source_ref_catalog", ())
            if isinstance(ref, Mapping) and str(ref.get("ref_id", "")) in refs
        ]
        child["source_sections"] = [
            section
            for section in workset.get("source_sections", ())
            if isinstance(section, Mapping) and str(section.get("source_id", "")) == source_id
        ]
        child["allowed_subject_ids"] = list(
            _allowed_subject_ids(str(workset.get("project_id", "")), child["source_sections"])
        )
        try:
            validate_instance(child, "zscope.wiki-ingest-workset.v1")
        except SchemaValidationError as exc:
            raise ValueError("invalid document Workset: " + "; ".join(exc.errors)) from exc
        children.append(child)
    return tuple(children)


# Descriptive alias for callers that prefer a builder-style API.
build_document_worksets = split_workset_by_document
