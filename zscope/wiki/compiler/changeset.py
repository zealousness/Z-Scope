"""Cross-field validation for constraint-only WikiChangeSet output."""

from __future__ import annotations

from functools import cache
from typing import Any, Callable, Collection, Mapping, Set

from ..identity import stable_id
from ..source_index import SourceIndex
from .workset import WikiIngestPlan, _allowed_subject_ids, _sections_for_sources


class ChangeSetValidationError(ValueError):
    pass


_OUTCOMES = {"changed", "background_only", "extraction_failed", "source_rejected"}
_STATUSES = {
    "constraints_found",
    "no_constraints_found",
    "extraction_failed",
    "source_rejected",
}
_TOP = {
    "schema_version",
    "workset_id",
    "base_revision_id",
    "outcome",
    "source_results",
    "constraint_proposals",
    "summary",
    "compiler",
}


def _ensure(condition: bool, message: str) -> None:
    if not condition:
        raise ChangeSetValidationError(message)


def _ids(values: Any) -> Set[str]:
    return {str(value) for value in values or ()}


def _validate_structure(
    value: Mapping[str, Any], workset_id: Any, base_revision_id: Any, max_constraints: Any
) -> None:
    _ensure(isinstance(value, Mapping), "WikiChangeSet must be an object")
    # Validate the materialized Draft 2020-12 contract first.  The local
    # registry has a dependency-free subset validator, so compiler output is
    # rejected consistently even when ``jsonschema`` is not installed.
    from ..schema import SchemaValidationError, validate_instance

    try:
        validate_instance(value, "zscope.wiki-changeset.v1")
    except SchemaValidationError as exc:
        raise ChangeSetValidationError(
            "WikiChangeSet schema validation failed: " + "; ".join(exc.errors)
        ) from exc
    _ensure(set(value) <= _TOP, "WikiChangeSet contains unknown fields")
    for key in _TOP - {"compiler"}:
        _ensure(key in value, f"WikiChangeSet missing {key}")
    _ensure(
        value["schema_version"] == "zscope.wiki-changeset.v1", "invalid ChangeSet schema_version"
    )
    _ensure(value["workset_id"] == workset_id, "workset_id mismatch")
    _ensure(value["base_revision_id"] == base_revision_id, "base_revision_id mismatch")
    if "compiler" in value:
        compiler = value["compiler"]
        _ensure(isinstance(compiler, Mapping), "compiler metadata must be an object")
        _ensure(
            str(compiler.get("kind")) in {"deterministic", "llm", "mixed"}, "invalid compiler kind"
        )
        _ensure(bool(str(compiler.get("identity", "")).strip()), "compiler identity is required")
    outcome = value["outcome"]
    _ensure(outcome in _OUTCOMES, f"invalid ChangeSet outcome: {outcome}")
    raw_source_results = value["source_results"]
    _ensure(
        isinstance(raw_source_results, list) and bool(raw_source_results),
        "source_results must be non-empty",
    )
    for result in value["source_results"]:
        _ensure(
            set(result)
            <= {"source_ref", "extraction_status", "source_refs_used", "reason"},
            "unknown source_result field",
        )
        for key in (
            "source_ref",
            "extraction_status",
            "source_refs_used",
            "reason",
        ):
            _ensure(key in result, f"source_result missing {key}")
        _ensure(result["extraction_status"] in _STATUSES, "invalid extraction_status")
        used = _ids(result["source_refs_used"])
        if outcome == "source_rejected":
            _ensure(
                str(result["source_ref"]).startswith("docdesc_"),
                "source_rejected requires docdesc source_ref",
            )
            _ensure(not used, "source_rejected cannot use accepted source refs")
        else:
            _ensure(
                not str(result["source_ref"]).startswith("docdesc_"),
                "docdesc source_ref is only valid for source_rejected",
            )
    proposals = value["constraint_proposals"]
    _ensure(all(isinstance(item, Mapping) for item in proposals), "invalid constraint proposal")
    _ensure(
        max_constraints is None or len(proposals) <= int(max_constraints),
        "constraint proposals exceed workset max_constraints",
    )
    for proposal in proposals:
        _ensure(
            str(proposal.get("schema_version")) == "zscope.project-constraint-proposal.v1",
            "invalid constraint schema_version",
        )
        _ensure(
            str(proposal.get("subject_kind", ""))
            in {"project", "module", "api", "symbol", "resource", "lock", "type", "configuration", "topic"},
            "invalid constraint subject_kind",
        )
    if outcome == "background_only":
        _ensure(not proposals, "background_only cannot create constraints")
        _ensure(
            all(item["extraction_status"] == "no_constraints_found" for item in value["source_results"]),
            "background_only source_results must use no_constraints_found",
        )
    elif outcome == "changed":
        _ensure(bool(proposals), "changed must contain constraint proposals")
        _ensure(
            any(item["extraction_status"] == "constraints_found" for item in value["source_results"]),
            "changed requires a successful extraction",
        )
    elif outcome == "extraction_failed":
        _ensure(not proposals, "extraction_failed cannot publish content")
        _ensure(
            any(
                item["extraction_status"] == "extraction_failed" for item in value["source_results"]
            ),
            "extraction_failed requires failed source result",
        )
    elif outcome == "source_rejected":
        _ensure(not proposals, "source_rejected cannot publish content")
        _ensure(
            all(str(item["source_ref"]).startswith("docdesc_") for item in value["source_results"]),
            "source_rejected sources must be docdesc",
        )


def validate_changeset(value: Mapping[str, Any], workset: Mapping[str, Any]) -> dict:
    """Validate a ChangeSet against the allowlists of a bounded Workset."""
    limits = workset.get("limits")
    _validate_structure(
        value, workset.get("workset_id"), workset.get("base_revision_id"),
        limits.get("max_constraints") if isinstance(limits, Mapping) else None,
    )
    allowed_refs = _ids(workset.get("allowed_source_refs"))
    changed_sources = (
        _ids(workset.get("added_source_ids"))
        | _ids(workset.get("changed_source_ids"))
        | _ids(workset.get("removed_source_ids"))
    )
    allowed_subject_ids = _ids(workset.get("allowed_subject_ids"))
    for result in value["source_results"]:
        source_ref = result["source_ref"]
        if source_ref.startswith("docsrc_") and source_ref != "docsrc_none":
            _ensure(source_ref in changed_sources, "source_result source_ref is outside workset")
        _ensure(
            _ids(result["source_refs_used"]) <= allowed_refs,
            "source_refs_used escapes workset allowlist",
        )
    bad_refs: list[str] = []
    bad_subjects: list[str] = []
    for proposal in value["constraint_proposals"]:
        escaped_refs = sorted(_ids(proposal["source_refs"]) - allowed_refs)
        if escaped_refs:
            bad_refs.extend(escaped_refs)
        subject_id = str(proposal["subject_id"])
        if subject_id not in allowed_subject_ids:
            bad_subjects.append(subject_id)
    if bad_refs:
        sample = ", ".join(repr(item) for item in sorted(set(bad_refs))[:10])
        raise ChangeSetValidationError(f"constraint source_refs escape workset: {sample}")
    if bad_subjects:
        sample = ", ".join(repr(item) for item in sorted(set(bad_subjects))[:10])
        raise ChangeSetValidationError(f"constraint subject escapes workset: {sample}")
    return dict(value)


def validate_batch_changeset(
    value: Mapping[str, Any],
    plan: WikiIngestPlan,
    *,
    ref_to_source: Mapping[str, str],
    allowed_subjects_for_source: Callable[[str], Collection[str]],
) -> dict:
    """Validate provenance against each cited document's own subject allowlist."""
    return _validate_batch_changeset(value, plan, ref_to_source.get, allowed_subjects_for_source)


def _validate_batch_changeset(
    value: Mapping[str, Any],
    plan: WikiIngestPlan,
    source_for_ref: Callable[[str], str | None],
    allowed_subjects_for_source: Callable[[str], Collection[str]],
) -> dict:
    _validate_structure(value, plan.workset_id, plan.base_revision_id, plan.limits["max_constraints"])
    active = set(plan.added_source_ids) | set(plan.changed_source_ids)
    delta = active | set(plan.removed_source_ids)
    for result in value["source_results"]:
        source_id = result["source_ref"]
        used = result["source_refs_used"]
        # Retain the schema's docdesc-only quarantine receipt and the empty
        # deterministic batch sentinel. Neither may cite accepted source refs.
        if value["outcome"] == "source_rejected":
            _ensure(
                result["extraction_status"] == "source_rejected",
                "source_rejected requires rejected source results",
            )
            continue
        _ensure(
            result["extraction_status"] != "source_rejected"
            and (result["extraction_status"] != "extraction_failed" or value["outcome"] == "extraction_failed"),
            "source_result extraction_status does not match batch outcome",
        )
        _ensure(
            source_id in delta
            or (not delta and source_id == "docsrc_none" and value["outcome"] == "background_only"),
            "source_result source_ref is outside ingest plan",
        )
        _ensure(
            not used or (source_id in active and all(source_for_ref(ref) == source_id for ref in used)),
            "source_refs_used must belong to the result's active source",
        )

    for proposal in value["constraint_proposals"]:
        cited_sources = {source_for_ref(ref) for ref in proposal["source_refs"]}
        if not (cited_sources <= active):
            bad = sorted(ref for ref in proposal["source_refs"] if source_for_ref(ref) not in active)[:10]
            raise ChangeSetValidationError(
                f"constraint source_refs escape ingest plan: {', '.join(repr(r) for r in bad)}"
            )
        subject_id = str(proposal["subject_id"])
        if not all(
            subject_id in allowed_subjects_for_source(source)
            for source in cited_sources
            if source is not None
        ):
            raise ChangeSetValidationError(
                f"constraint subject escapes a cited source's allowlist: {subject_id!r}"
            )
    return dict(value)


def validate_indexed_batch_changeset(
    value: Mapping[str, Any], plan: WikiIngestPlan, get_index: Callable[[], SourceIndex]
) -> dict:
    """Resolve provenance lazily so no-citation batches never query sections."""
    active = set(plan.added_source_ids) | set(plan.changed_source_ids)

    @cache
    def ref_to_source() -> dict[str, str]:
        return {
            stable_id("docref", row["source_id"], row["section_id"]): row["source_id"]
            for row in get_index().connection.execute("SELECT section_id, source_id FROM sections")
            if row["source_id"] in active
        }

    @cache
    def allowed_subjects(source_id: str) -> frozenset[str]:
        sections = _sections_for_sources(get_index(), (source_id,))
        return frozenset(_allowed_subject_ids(plan.project_id, sections))

    return _validate_batch_changeset(value, plan, lambda ref: ref_to_source().get(ref), allowed_subjects)
