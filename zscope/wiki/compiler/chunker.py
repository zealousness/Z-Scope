"""Deterministic Markdown-to-LLM compiler chunk planning."""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Sequence, Tuple

from ..identity import stable_id
from ..source_index import SourceIndex
from .workset import (
    WikiIngestPlan,
    _allowed_subject_ids,
    _document_metadata,
    _make_workset,
    _section_ref_id,
    _sections_for_sources,
)


DEFAULT_CONTEXT_TOKENS = 32_768
WORKSET_MAX_ITEMS = 4096  # Section, ref catalog and subject caps in the Workset schema.


@dataclass(frozen=True)
class CompilerChunk:
    chunk_id: str
    source_id: str
    ordinal: int
    total: int
    primary_ref_ids: Tuple[str, ...]
    start_line: int
    end_line: int
    estimated_tokens: int
    char_count: int
    split_depth: int = 0


class CompilerChunkError(ValueError):
    pass


class CompilerChunkBudgetExceeded(CompilerChunkError):
    pass


class CompilerSectionBudgetExceeded(CompilerChunkBudgetExceeded):
    """Planning failure with safe, numeric details for the rebuild status."""

    def __init__(self, section: Mapping[str, Any], cost: int, hard: int) -> None:
        self.details = {
            "start_line": int(section.get("start_line", 1)),
            "end_line": int(section.get("end_line", section.get("start_line", 1))),
            "estimated_tokens": cost,
            "input_budget_tokens": hard,
        }
        super().__init__(
            f"source section exceeds compiler hard input budget: {section.get('section_id', '')} "
            f"({cost} estimated tokens, limit {hard})"
        )


class CompilerContextOverflow(CompilerChunkError):
    pass


class CompilerChunkInvalid(CompilerChunkError):
    pass


class CompilerChunkTimeout(CompilerChunkError):
    pass


def _tokens(value: str) -> int:
    return max(1, int(math.ceil(len(str(value)) / 4.0)))


def _budget(
    *, context_tokens: int | None, completion_tokens: int | None, system_prompt: str, tool_schema: Mapping[str, Any] | None
) -> Tuple[int, int]:
    context = int(context_tokens or DEFAULT_CONTEXT_TOKENS)
    completion = int(completion_tokens or 256)
    framing = _tokens(system_prompt) + _tokens(json.dumps(tool_schema or {}, ensure_ascii=False, sort_keys=True)) + 512
    safety = int(math.ceil(context * 0.15))
    available = max(0, context - completion - framing - safety)
    return int(available * 0.70), int(available * 0.85)


def plan_compiler_chunks(
    workset: Mapping[str, Any],
    *,
    context_tokens: int | None = None,
    completion_tokens: int | None = None,
    system_prompt: str = "",
    tool_schema: Mapping[str, Any] | None = None,
) -> Tuple[CompilerChunk, ...]:
    """Plan contiguous, non-overlapping chunks over one document's sections."""
    sections = [item for item in workset.get("source_sections", ()) if isinstance(item, Mapping)]
    if not sections:
        return ()
    source_ids = {str(item.get("source_id", "")) for item in sections}
    if len(source_ids) != 1:
        raise ValueError("compiler chunk planning requires exactly one source")
    target, hard = _budget(
        context_tokens=context_tokens,
        completion_tokens=completion_tokens,
        system_prompt=system_prompt,
        tool_schema=tool_schema,
    )
    planned = []
    current: List[Mapping[str, Any]] = []
    project_id = str(workset.get("project_id", ""))
    subjects: set[str] = set()
    used = 0
    for section in sections:
        cost = _tokens(str(section.get("excerpt", "")))
        if cost > hard:
            raise CompilerSectionBudgetExceeded(section, cost, hard)
        section_subjects = set(_allowed_subject_ids(project_id, (section,)))
        if len(section_subjects) > WORKSET_MAX_ITEMS:
            raise CompilerChunkBudgetExceeded(
                f"source section exceeds compiler subject budget: {section.get('section_id', '')}"
            )
        if current and (
            used + cost > target
            or len(current) >= WORKSET_MAX_ITEMS
            or len(subjects) + len(section_subjects - subjects) > WORKSET_MAX_ITEMS
        ):
            planned.append(current)
            current, used = [], 0
            subjects.clear()
        current.append(section)
        used += cost
        subjects.update(section_subjects)
    if current:
        planned.append(current)
    total = len(planned)
    result = []
    for ordinal, items in enumerate(planned):
        refs = tuple(_section_ref_id(item) for item in items)
        source_id = str(items[0].get("source_id", ""))
        start = min(int(item.get("start_line", 1)) for item in items)
        end = max(int(item.get("end_line", start)) for item in items)
        chars = sum(len(str(item.get("excerpt", ""))) for item in items)
        estimated = sum(_tokens(str(item.get("excerpt", ""))) for item in items)
        result.append(
            CompilerChunk(
                chunk_id=stable_id("docchunk", str(workset.get("workset_id", "")), source_id, str(ordinal), *refs),
                source_id=source_id,
                ordinal=ordinal,
                total=total,
                primary_ref_ids=refs,
                start_line=start,
                end_line=end,
                estimated_tokens=estimated,
                char_count=chars,
                split_depth=0,
            )
        )
    covered = [ref for chunk in result for ref in chunk.primary_ref_ids]
    if len(covered) != len(set(covered)):
        raise ValueError("compiler chunks overlap primary source refs")
    return tuple(result)


def build_document_chunk_worksets(
    plan: WikiIngestPlan,
    *,
    source_index: SourceIndex,
    source_id: str,
    context_tokens: int | None = None,
    completion_tokens: int | None = None,
) -> Tuple[Dict[str, Any], ...]:
    """Plan with raw sections so only the final document or chunks need to fit."""
    metadata = _document_metadata(plan, source_id)
    sections = _sections_for_sources(source_index, (source_id,))
    chunks = plan_compiler_chunks(
        {**metadata, "source_sections": sections},
        context_tokens=context_tokens,
        completion_tokens=completion_tokens,
    )
    if not chunks:
        return ()
    if len(chunks) == 1:
        return (_make_workset(metadata, source_index, sections),)

    by_ref = {_section_ref_id(section): section for section in sections}
    return tuple(
        _make_workset(
            {**metadata, "workset_id": stable_id("workset", metadata["workset_id"], chunk.chunk_id)},
            source_index,
            [by_ref[ref] for ref in chunk.primary_ref_ids],
        )
        for chunk in chunks
    )


def build_chunk_workset(workset: Mapping[str, Any], chunk: CompilerChunk) -> Dict[str, Any]:
    """Narrow a document Workset to the refs and sections in one chunk."""
    refs = set(chunk.primary_ref_ids)
    child = dict(workset)
    child["workset_id"] = stable_id("workset", str(workset.get("workset_id", "")), chunk.chunk_id)
    child["source_sections"] = [
        item for item in workset.get("source_sections", ())
        if isinstance(item, Mapping) and _section_ref_id(item) in refs
    ]
    child["source_ref_catalog"] = [
        item for item in workset.get("source_ref_catalog", ())
        if isinstance(item, Mapping) and str(item.get("ref_id", "")) in refs
    ]
    child["allowed_source_refs"] = sorted(refs)
    child["allowed_subject_ids"] = list(
        _allowed_subject_ids(str(workset.get("project_id", "")), child["source_sections"])
    )
    return child


def split_workset_in_half(
    workset: Mapping[str, Any], *, split_depth: int = 1
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Split a multi-section single-document Workset into two bounded halves."""
    sections = [item for item in workset.get("source_sections", ()) if isinstance(item, Mapping)]
    if len(sections) < 2:
        raise ValueError("cannot split a workset with fewer than two sections")
    mid = len(sections) // 2
    halves = (sections[:mid], sections[mid:])
    catalog_by_ref = {
        str(item.get("ref_id", "")): item
        for item in workset.get("source_ref_catalog", ())
        if isinstance(item, Mapping) and str(item.get("ref_id", ""))
    }
    project_id = str(workset.get("project_id", ""))
    parent_id = str(workset.get("workset_id", ""))
    out: List[Dict[str, Any]] = []
    for part, part_sections in enumerate(halves):
        refs = [_section_ref_id(item) for item in part_sections]
        ref_set = set(refs)
        child = dict(workset)
        child["workset_id"] = stable_id("workset", parent_id, f"split_{split_depth}_{part}")
        child["source_sections"] = list(part_sections)
        child["source_ref_catalog"] = [catalog_by_ref[ref] for ref in refs if ref in catalog_by_ref]
        child["allowed_source_refs"] = sorted(ref_set)
        child["allowed_subject_ids"] = list(_allowed_subject_ids(project_id, part_sections))
        out.append(child)
    return out[0], out[1]


__all__ = [
    "CompilerChunk",
    "CompilerChunkError",
    "CompilerChunkBudgetExceeded",
    "CompilerContextOverflow",
    "CompilerChunkInvalid",
    "CompilerChunkTimeout",
    "plan_compiler_chunks",
    "build_chunk_workset",
    "split_workset_in_half",
    "DEFAULT_CONTEXT_TOKENS",
]
