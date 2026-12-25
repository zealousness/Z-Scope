"""Explain checkpoint matches without participating in the reuse decision."""

from __future__ import annotations

from collections import Counter
from hashlib import sha256
import json
from typing import Any

from .validation_store import ValidationKey, ValidationResult


def checkpoint_hashes(snapshot: Any, validator: str, members_hash: str) -> dict[str, str]:
    """Store only hashes. The original eight-part key remains authoritative."""
    result = {
        "validator_sha256": sha256(validator.encode()).hexdigest(),
        "members_sha256": members_hash,
        "scope_sha256": sha256(
            json.dumps(snapshot.scope.to_payload(), sort_keys=True).encode()
        ).hexdigest(),
    }
    deps = getattr(snapshot, "dependencies", None)
    if deps is not None:
        result.update(
            effective_policy_sha256=deps.effective_policy_sha256,
            business_answers_sha256=deps.business_answers_sha256,
            builtin_payload_sha256=deps.builtin_payload_sha256,
            workbook_sha256=snapshot.workbook_sha256,
            effect_sha256=sha256(snapshot.effect_payload).hexdigest(),
            advisory_sha256=sha256(snapshot.advisory_payload).hexdigest(),
            excluded_rows_sha256=sha256(
                b"".join(sha256(row).digest() for row in snapshot.excluded_rows)
            ).hexdigest(),
        )
    return result


_SEMANTIC_REASONS = {
    "effective_policy_sha256": "changed_effective_policy",
    "business_answers_sha256": "changed_business_answers",
    "workbook_sha256": "changed_workbook",
    "scope_sha256": "changed_scope",
    "builtin_payload_sha256": "changed_builtin_payload",
    "effect_sha256": "changed_effect_payload",
    "advisory_sha256": "changed_advisory_payload",
    "excluded_rows_sha256": "changed_excluded_rows",
}


def mismatch_reason(
    wanted: ValidationKey, diagnostics: dict[str, str], candidates: list[ValidationResult]
) -> str:
    """Compare the closest prior version for diagnostics only, with stable ties."""
    prior = min(
        candidates,
        key=lambda row: (sum(a != b for a, b in zip(row.key, wanted)), row.key),
    )
    old = prior.key
    if old.build_context_id != wanted.build_context_id:
        return "changed_scope"
    if old.semantics_digest != wanted.semantics_digest:
        for name, reason in _SEMANTIC_REASONS.items():
            if name in diagnostics and name in prior.diagnostics:
                if diagnostics[name] != prior.diagnostics[name]:
                    return reason
        if not _SEMANTIC_REASONS.keys() <= prior.diagnostics.keys():
            return "legacy_digest_unavailable"
        return "changed_other"
    for field in ("evidence_hash", "decision_evidence_hash", "context_signature"):
        if getattr(old, field) != getattr(wanted, field):
            return "changed_" + field
    if old.model_identity != wanted.model_identity:
        if "validator_sha256" not in prior.diagnostics:
            return "legacy_digest_unavailable"
        if prior.diagnostics["validator_sha256"] != diagnostics["validator_sha256"]:
            return "changed_model_identity"
        if prior.diagnostics.get("members_sha256") != diagnostics["members_sha256"]:
            return "changed_members"
    return "changed_other"


class ResumeSummary:
    """One primary skip reason per planned member, even for incomplete groups."""

    def __init__(self, previous: dict[str, list[ValidationResult]]) -> None:
        self.previous_results = sum(map(len, previous.values()))
        self.previous_uids = len(previous)
        self.cross_revision_matched = 0
        self.reasons: Counter[str] = Counter()

    def payload(self, matched: int) -> dict[str, Any]:
        return {
            "previous_results": self.previous_results,
            "previous_uids": self.previous_uids,
            "planned_members": matched + self.reasons.total(),
            "matched_results": matched,
            "cross_revision_matched": self.cross_revision_matched,
            "missing_members": self.reasons["missing_members"],
            "skip_reasons": dict(self.reasons),
        }
