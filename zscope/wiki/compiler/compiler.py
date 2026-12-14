"""Wiki Compiler adapter with deterministic no-LLM degradation."""

from __future__ import annotations

import json
import logging
import re
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager
from contextvars import copy_context
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple

from ...common.cancellation import (
    CancellationError,
    CancellationToken,
    bind_cancellation_token,
    current_cancellation_token,
)
from ..source_index import SourceIndex
from .chunker import (
    CompilerChunkBudgetExceeded,
    CompilerChunkTimeout,
    CompilerSectionBudgetExceeded,
    DEFAULT_CONTEXT_TOKENS,
    build_chunk_workset,
    build_document_chunk_worksets,
    plan_compiler_chunks,
    split_workset_in_half,
)
from .changeset import validate_changeset, validate_indexed_batch_changeset
from .workset import WikiIngestPlan, split_workset_by_document

logger = logging.getLogger(__name__)
MAX_ADAPTIVE_SPLIT_DEPTH = 3


@contextmanager
def compilation_budget(workset: Mapping[str, Any] | WikiIngestPlan) -> Iterator[None]:
    """Share one cooperative deadline across documents, chunks and the brief."""
    limits = workset.limits if isinstance(workset, WikiIngestPlan) else workset.get("limits")
    seconds = limits.get("max_wall_seconds") if limits else None
    parent = current_cancellation_token()
    remaining = parent.remaining_seconds() if parent else None
    if seconds is None or (remaining is not None and remaining <= seconds):
        # A store publication or the session already owns the tighter deadline.
        yield
        return
    token = CancellationToken(parent=parent)
    token.tighten_deadline(time.monotonic() + seconds, reason="wiki_max_wall_seconds")
    with bind_cancellation_token(token):
        try:
            yield
        except CancellationError as exc:
            if token.reason == "wiki_max_wall_seconds":
                raise CompilerChunkTimeout(f"Wiki compilation exceeded max_wall_seconds={seconds}") from exc
            raise


def program_summary(
    outcome: str,
    proposal_count: int = 0,
    source_results: Sequence[Mapping[str, Any]] = (),
) -> str:
    """Return a deterministic, non-semantic compiler summary.

    The summary is a ChangeSet/report convenience field owned by the program;
    it is intentionally not accepted from the LLM and must not affect
    revision identity or Validator matching.
    """

    if outcome == "changed":
        source_count = sum(
            1
            for item in source_results
            if str(item.get("source_ref", "")).startswith("docsrc_")
        )
        noun = "source" if source_count == 1 else "sources"
        constraint_noun = "constraint" if proposal_count == 1 else "constraints"
        return (
            f"Compiled {proposal_count} documented {constraint_noun} from "
            f"{source_count} Markdown {noun}."
        )
    if outcome == "background_only":
        return "No documented constraints found."
    if outcome == "extraction_failed":
        return "Constraint compilation failed; no new content was published."
    if outcome == "source_rejected":
        return "Source was rejected; no new content was published."
    return "Constraint compilation completed."


class WikiCompiler:
    """Compile a bounded workset with document-local concurrent chunks."""

    def __init__(
        self,
        provider: Optional[Callable[[Mapping[str, Any]], Any]] = None,
        *,
        max_workers: int = 4,
    ) -> None:
        self.provider = provider
        if isinstance(max_workers, bool) or int(max_workers) <= 0:
            raise ValueError("wiki_compiler_workers must be a positive integer")
        self.max_workers = int(max_workers)
        self.planning_failure: Dict[str, Any] | None = None

    @classmethod
    def from_config(cls, config: Any, provider: Optional[Callable] = None) -> WikiCompiler:
        concurrency = getattr(config, "concurrency", None)
        return cls(provider, max_workers=getattr(concurrency, "wiki_compiler_workers", None) or 4)

    @property
    def context_tokens(self) -> int:
        client = getattr(self.provider, "llm_client", None)
        # Match LLMClient's first model, including its exact-name window override.
        models = getattr(client, "models", None)
        windows = getattr(client, "model_context_windows", None) or {}
        window = windows.get(models[0]) if models else None
        return int(window or getattr(client, "context_window", None) or DEFAULT_CONTEXT_TOKENS)

    @property
    def completion_tokens(self) -> int | None:
        tokens = getattr(self.provider, "max_tokens", None)
        if tokens is None:
            tokens = getattr(getattr(self.provider, "llm_client", None), "max_tokens", None)
        return tokens

    def compile(
        self, workset: Mapping[str, Any] | WikiIngestPlan, *, source_index: SourceIndex | None = None
    ) -> Dict[str, Any]:
        if isinstance(workset, WikiIngestPlan):
            if source_index is None:
                raise ValueError("source_index is required to compile a WikiIngestPlan")
            return self.compile_plan(workset, source_index=source_index)
        with compilation_budget(workset):
            return self._compile_workset(workset)

    def _compile_workset(self, workset: Mapping[str, Any]) -> Dict[str, Any]:
        self.planning_failure = None
        added_source_ids = list(workset.get("added_source_ids", []))
        changed_source_ids = list(workset.get("changed_source_ids", []))
        removed_source_ids = list(workset.get("removed_source_ids", []))
        source_ids = added_source_ids + changed_source_ids + removed_source_ids

        # A model invocation is scoped to exactly one Markdown document.  Keep
        # publication atomic by compiling children first and combining their
        # semantic proposals into the parent ChangeSet before returning.
        active_source_ids = tuple(dict.fromkeys((*added_source_ids, *changed_source_ids)))
        if active_source_ids and self.provider is not None:
            if len(active_source_ids) == 1 and not removed_source_ids:
                try:
                    chunks = plan_compiler_chunks(
                        workset,
                        context_tokens=self.context_tokens,
                        completion_tokens=self.completion_tokens,
                    )
                except CompilerSectionBudgetExceeded as exc:
                    self.planning_failure = {"source_id": active_source_ids[0], **exc.details}
                    return self._failed_changeset(workset, source_ids, exc)
                if len(chunks) <= 1:
                    return self._compile_one(workset, source_ids)
            children = {
                (child["added_source_ids"] or child["changed_source_ids"])[0]: child
                for child in split_workset_by_document(workset)
            }

            def worksets_for_source(source_id: str) -> Sequence[Mapping[str, Any]]:
                child = children[source_id]
                chunks = plan_compiler_chunks(
                    child, context_tokens=self.context_tokens, completion_tokens=self.completion_tokens
                )
                if len(chunks) == 1:
                    return (child,)
                return tuple(build_chunk_workset(child, chunk) for chunk in chunks)

            result = self._compile_documents(workset, active_source_ids, worksets_for_source)
        else:
            result = self._compile_deterministic(workset)
        return validate_changeset(result, workset)

    compile_workset = compile

    def compile_plan(self, plan: WikiIngestPlan, *, source_index: SourceIndex) -> Dict[str, Any]:
        """Compile one document at a time and return one batch ChangeSet."""
        with compilation_budget(plan):
            return self._compile_plan(plan, source_index)

    def _compile_plan(self, plan: WikiIngestPlan, source_index: SourceIndex) -> Dict[str, Any]:
        self.planning_failure = None
        metadata = plan._metadata()
        source_ids = (*plan.added_source_ids, *plan.changed_source_ids)
        if source_ids and self.provider is not None:
            if source_index.source_manifest_digest != plan.source_manifest_digest:
                raise ValueError("source index belongs to a different manifest")

            def worksets_for_source(source_id: str) -> Sequence[Mapping[str, Any]]:
                return build_document_chunk_worksets(
                    plan, source_index=source_index, source_id=source_id,
                    context_tokens=self.context_tokens,
                    completion_tokens=self.completion_tokens,
                )

            result = self._compile_documents(metadata, source_ids, worksets_for_source)
        else:
            result = self._compile_deterministic(metadata)
        return validate_indexed_batch_changeset(result, plan, lambda: source_index)

    @staticmethod
    def _compile_deterministic(workset: Mapping[str, Any]) -> Dict[str, Any]:
        added_source_ids = workset.get("added_source_ids", ())
        changed_source_ids = workset.get("changed_source_ids", ())
        removed_source_ids = workset.get("removed_source_ids", ())

        # A removed-only delta has no current source text and must not ask the
        # LLM to reconstruct the deleted document.
        # RevisionStore performs deterministic ref/constraint stale
        # propagation while publishing the current manifest revision.
        if removed_source_ids and not added_source_ids and not changed_source_ids:
            return {
                "schema_version": "zscope.wiki-changeset.v1",
                "workset_id": workset["workset_id"],
                "base_revision_id": workset.get("base_revision_id"),
                "outcome": "background_only",
                "source_results": [
                    {
                        "source_ref": source_id,
                        "extraction_status": "no_constraints_found",
                        "source_refs_used": [],
                        "reason": "removed_source_invalidated_deterministically",
                    }
                    for source_id in removed_source_ids
                ],
                "constraint_proposals": [],
                "summary": "Removed-only sources were handled deterministically; no content was regenerated.",
                "compiler": {
                    "kind": "deterministic",
                    "identity": "zscope.wiki.removal.v1",
                    "prompt_version": None,
                    "model": None,
                },
            }

        # A noop has no document payload and must never invoke the LLM.  It is
        # represented by the same deterministic background result as the
        # no-provider degradation path.
        source_ids = (*added_source_ids, *changed_source_ids, *removed_source_ids)
        results = [
            {
                "source_ref": source_id,
                "extraction_status": "no_constraints_found",
                "source_refs_used": [],
                "reason": "deterministic_compiler_does_not_infer_constraints",
            }
            for source_id in source_ids
        ] or [
            {
                "source_ref": "docsrc_none",
                "extraction_status": "no_constraints_found",
                "source_refs_used": [],
                "reason": "empty_workset",
            }
        ]
        return {
            "schema_version": "zscope.wiki-changeset.v1",
            "workset_id": workset["workset_id"],
            "base_revision_id": workset.get("base_revision_id"),
            "outcome": "background_only",
            "source_results": results,
            "constraint_proposals": [],
            "summary": program_summary("background_only", source_results=results),
            "compiler": {
                "kind": "deterministic",
                "identity": "zscope.wiki.deterministic.v1",
                "prompt_version": None,
                "model": None,
            },
        }

    def _compile_one(
        self,
        workset: Mapping[str, Any],
        source_ids: Sequence[str],
        *,
        split_depth: int = 0,
    ) -> Dict[str, Any]:
        try:
            token = current_cancellation_token()
            if token is not None:
                token.raise_if_cancelled()
            raw = self.provider(workset) if self.provider is not None else None
            if token is not None:
                token.raise_if_cancelled()
            if self.provider is None:
                raise ValueError("deterministic compiler does not invoke provider")
            if isinstance(raw, str):
                raw = json.loads(raw)
            if not isinstance(raw, Mapping):
                raise ValueError("provider output is not an object")
            enriched = dict(raw)
            # Summary is program-owned.  Ignore any legacy/provider-supplied
            # value and replace it after deriving the result outcome.
            enriched.pop("summary", None)
            enriched.setdefault(
                "compiler",
                {
                    "kind": "llm",
                    "identity": "zscope.wiki.provider.v1",
                    "prompt_version": None,
                    "model": None,
                },
            )
            enriched["summary"] = program_summary(
                str(enriched.get("outcome", "")),
                len(enriched.get("constraint_proposals", ()))
                if isinstance(enriched.get("constraint_proposals"), list)
                else 0,
                enriched.get("source_results", ())
                if isinstance(enriched.get("source_results"), list)
                else (),
            )
            return validate_changeset(enriched, workset)
        except CancellationError:
            raise
        except CompilerChunkBudgetExceeded as exc:
            sections = [
                item for item in workset.get("source_sections", ()) if isinstance(item, Mapping)
            ]
            active_sources = tuple(
                dict.fromkeys(
                    (*workset.get("added_source_ids", ()), *workset.get("changed_source_ids", ()))
                )
            )
            if (
                len(sections) >= 2
                and len(active_sources) == 1
                and split_depth < MAX_ADAPTIVE_SPLIT_DEPTH
            ):
                rel_path = self._workset_relative_path(workset, active_sources[0])
                logger.warning(
                    "[wiki-compile] chunk hit output/context budget for %s (%d sections, depth=%d): %s; splitting in half",
                    rel_path,
                    len(sections),
                    split_depth,
                    str(exc)[:200],
                )
                left_ws, right_ws = split_workset_in_half(workset, split_depth=split_depth + 1)
                left_res = self._compile_one(left_ws, source_ids, split_depth=split_depth + 1)
                right_res = self._compile_one(right_ws, source_ids, split_depth=split_depth + 1)
                return self._merge_split_results(workset, active_sources[0], (left_res, right_res))
            return self._failed_changeset(workset, source_ids, exc)
        except Exception as exc:
            return self._failed_changeset(workset, source_ids, exc)

    @staticmethod
    def _workset_relative_path(workset: Mapping[str, Any], source_id: str) -> str:
        for item in workset.get("source_ref_catalog", ()):
            if isinstance(item, Mapping) and str(item.get("source_id", "")) == source_id:
                path = str(item.get("relative_path", "")).strip()
                if path:
                    return path
        return source_id

    @staticmethod
    def _failed_changeset(
        workset: Mapping[str, Any], source_ids: Sequence[str], exc: Exception
    ) -> Dict[str, Any]:
        return {
            "schema_version": "zscope.wiki-changeset.v1",
            "workset_id": workset["workset_id"],
            "base_revision_id": workset.get("base_revision_id"),
            "outcome": "extraction_failed",
            "source_results": [
                {
                    "source_ref": source_ids[0] if source_ids else "docsrc_none",
                    "extraction_status": "extraction_failed",
                    "source_refs_used": [],
                    "reason": (str(exc) or type(exc).__name__)[:1000],
                }
            ],
            "constraint_proposals": [],
            "summary": program_summary("extraction_failed"),
        }

    def _merge_split_results(
        self,
        workset: Mapping[str, Any],
        source_id: str,
        results: Sequence[Mapping[str, Any]],
    ) -> Dict[str, Any]:
        used: set[str] = set()
        status = "no_constraints_found"
        reason = f"compiled {len(results)} adaptive split chunk(s)"
        proposals: List[Mapping[str, Any]] = []
        compiler_metadata: List[Mapping[str, Any]] = []
        for result in results:
            for item in result["source_results"]:
                if (
                    result["outcome"] in {"extraction_failed", "source_rejected"}
                    or item["extraction_status"] in {"extraction_failed", "source_rejected"}
                ):
                    status = "extraction_failed"
                    reason = item["reason"]
                elif item["source_ref"] != source_id:
                    status = "extraction_failed"
                    reason = "compiler returned a result for a different source"
                elif item["extraction_status"] == "constraints_found" and status != "extraction_failed":
                    status = "constraints_found"
                used.update(item["source_refs_used"])
            proposals.extend(result["constraint_proposals"])
            metadata = result.get("compiler")
            if isinstance(metadata, Mapping):
                compiler_metadata.append(metadata)
        failed = status == "extraction_failed"
        if failed:
            outcome = "extraction_failed"
            proposals = []
        else:
            proposals = self._dedupe_proposals(proposals)
            outcome = "changed" if proposals else "background_only"
        source_results = [self._source_result(source_id, status, reason, used)]
        merged: Dict[str, Any] = {
            "schema_version": "zscope.wiki-changeset.v1",
            "workset_id": workset["workset_id"],
            "base_revision_id": workset.get("base_revision_id"),
            "outcome": outcome,
            "source_results": source_results,
            "constraint_proposals": proposals,
            "summary": program_summary(outcome, len(proposals), source_results),
        }
        if compiler_metadata and not failed:
            first = dict(compiler_metadata[0])
            identities = {(item.get("identity"), item.get("kind")) for item in compiler_metadata}
            if len(identities) > 1:
                first["kind"] = "mixed"
            merged["compiler"] = first
        return validate_changeset(merged, workset)

    def _compile_documents(
        self,
        workset: Mapping[str, Any],
        source_ids: Sequence[str],
        worksets_for_source: Callable[[str], Sequence[Mapping[str, Any]]],
    ) -> Dict[str, Any]:
        source_results: List[Dict[str, Any]] = []
        proposals: List[Mapping[str, Any]] = []
        compiler_metadata: List[Mapping[str, Any]] = []

        # Plan all chunk worksets on the caller thread (SourceIndex SQLite
        # connections are thread-affine), then execute LLM chunks concurrently
        # across documents bounded by ``self.max_workers``.
        ordered_sources = sorted(set(source_ids))
        planned_chunks: Dict[str, Tuple[Mapping[str, Any], ...]] = {}
        tasks: List[Tuple[str, int, Mapping[str, Any]]] = []
        for source_id in ordered_sources:
            token = current_cancellation_token()
            if token is not None:
                token.raise_if_cancelled()
            try:
                chunks = tuple(worksets_for_source(source_id))
            except CancellationError:
                raise
            except Exception as exc:
                if isinstance(exc, CompilerSectionBudgetExceeded) and self.planning_failure is None:
                    self.planning_failure = {"source_id": source_id, **exc.details}
                logger.warning("[wiki-compile] chunk planning failed for %s: %s", source_id, str(exc)[:300])
                source_results.append(self._source_result(
                    source_id, "extraction_failed", (str(exc) or type(exc).__name__)[:1000]
                ))
                continue
            if not chunks:
                source_results.append(self._source_result(
                    source_id, "no_constraints_found", "no_source_sections"
                ))
                continue
            planned_chunks[source_id] = chunks
            for ordinal, chunk in enumerate(chunks):
                tasks.append((source_id, ordinal, chunk))

        results_by_source: Dict[str, Dict[int, Dict[str, Any]]] = {
            source_id: {} for source_id in planned_chunks
        }
        if len(tasks) == 1:
            source_id, ordinal, chunk = tasks[0]
            results_by_source[source_id][ordinal] = self._compile_one(chunk, [source_id])
        elif tasks:
            total_tasks = len(tasks)
            worker_count = min(self.max_workers, total_tasks)
            logger.info(
                "[wiki-compile] compiling %d document(s) across %d chunk(s) (workers=%d)",
                len(planned_chunks),
                total_tasks,
                worker_count,
            )
            completed = 0
            failed_chunks = 0
            with ThreadPoolExecutor(
                max_workers=worker_count,
                thread_name_prefix="zscope-wiki-chunk",
            ) as executor:
                futures = {
                    executor.submit(copy_context().run, self._compile_one, chunk, [source_id]): (
                        source_id,
                        ordinal,
                        chunk,
                    )
                    for source_id, ordinal, chunk in tasks
                }
                try:
                    for future in as_completed(futures):
                        source_id, ordinal, chunk = futures[future]
                        res = future.result()
                        results_by_source[source_id][ordinal] = res
                        completed += 1
                        if res.get("outcome") in {"extraction_failed", "source_rejected"}:
                            failed_chunks += 1
                            rel_path = self._workset_relative_path(chunk, source_id)
                            fail_reason = next(
                                (
                                    str(item.get("reason", ""))
                                    for item in res.get("source_results", ())
                                    if isinstance(item, Mapping)
                                ),
                                str(res.get("outcome", "")),
                            )
                            logger.warning(
                                "[wiki-compile] chunk failed (%d/%d) %s#%d: %s",
                                completed,
                                total_tasks,
                                rel_path,
                                ordinal,
                                fail_reason[:300],
                            )
                        elif completed == total_tasks or completed % 10 == 0:
                            logger.info(
                                "[wiki-compile] progress %d/%d chunk(s) completed (failed=%d)",
                                completed,
                                total_tasks,
                                failed_chunks,
                            )
                except CancellationError:
                    for future in futures:
                        future.cancel()
                    raise

        for source_id in ordered_sources:
            if source_id not in planned_chunks:
                continue
            chunks = planned_chunks[source_id]
            results = [results_by_source[source_id][ordinal] for ordinal in range(len(chunks))]
            used: set[str] = set()
            status = "no_constraints_found"
            reason = f"compiled {len(chunks)} compiler chunk(s)"
            for result in results:
                for item in result["source_results"]:
                    if (
                        result["outcome"] in {"extraction_failed", "source_rejected"}
                        or item["extraction_status"] in {"extraction_failed", "source_rejected"}
                    ):
                        status = "extraction_failed"
                        reason = item["reason"]
                    elif item["source_ref"] != source_id:
                        status = "extraction_failed"
                        reason = "compiler returned a result for a different source"
                    elif item["extraction_status"] == "constraints_found" and status != "extraction_failed":
                        status = "constraints_found"
                    used.update(item["source_refs_used"])
                proposals.extend(result["constraint_proposals"])
                metadata = result.get("compiler")
                if isinstance(metadata, Mapping):
                    compiler_metadata.append(metadata)
            source_results.append(self._source_result(source_id, status, reason, used))

        for source_id in sorted(set(workset.get("removed_source_ids", ()))):
            source_results.append(self._source_result(
                source_id, "no_constraints_found", "removed_source_invalidated_deterministically"
            ))
        source_results.sort(key=lambda item: item["source_ref"])

        failed = any(item["extraction_status"] == "extraction_failed" for item in source_results)
        if failed:
            outcome = "extraction_failed"
            proposals = []
        else:
            proposals = self._dedupe_proposals(proposals)
            outcome = "changed" if proposals else "background_only"

        batch = {
            "schema_version": "zscope.wiki-changeset.v1",
            "workset_id": workset["workset_id"],
            "base_revision_id": workset.get("base_revision_id"),
            "outcome": outcome,
            "source_results": source_results,
            "constraint_proposals": proposals,
            "summary": program_summary(outcome, len(proposals), source_results),
        }
        if compiler_metadata and not failed:
            first = dict(compiler_metadata[0])
            identities = {(item.get("identity"), item.get("kind")) for item in compiler_metadata}
            if len(identities) > 1:
                first["kind"] = "mixed"
            batch["compiler"] = first
        return batch

    @staticmethod
    def _source_result(
        source_id: str, status: str, reason: str, used: Sequence[str] | set[str] = ()
    ) -> Dict[str, Any]:
        return {
            "source_ref": source_id,
            "extraction_status": status,
            "source_refs_used": sorted(used),
            "reason": reason,
        }

    @staticmethod
    def _dedupe_proposals(proposals: Sequence[Mapping[str, Any]]) -> List[Mapping[str, Any]]:
        """Merge semantically identical proposals emitted by multiple chunks."""
        result: List[Mapping[str, Any]] = []
        positions: Dict[tuple[str, ...], int] = {}
        for proposal in proposals:
            statement = unicodedata.normalize("NFKC", str(proposal.get("statement", "")))
            statement = re.sub(r"\s+", " ", statement).strip()
            key = (
                str(proposal.get("subject_kind", "")),
                str(proposal.get("subject_id", "")),
                str(proposal.get("kind", "")),
                str(proposal.get("normativity", "")),
                statement,
            )
            index = positions.get(key)
            if index is None:
                item = dict(proposal)
                item["source_refs"] = sorted(set(str(ref) for ref in item.get("source_refs", ())))
                positions[key] = len(result)
                result.append(item)
                continue
            item = dict(result[index])
            item["source_refs"] = sorted(
                set(str(ref) for ref in item.get("source_refs", ()))
                | set(str(ref) for ref in proposal.get("source_refs", ()))
            )
            result[index] = item
        return result
