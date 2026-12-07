from __future__ import annotations

import json
from typing import Any, Dict, List


def project_hints(hints: List[Dict[str, Any]], *, token_budget: int = 1200,
                  prior_human_rejection: Dict[str, Any] | None = None) -> Dict[str, Any]:
    selected: List[Dict[str, Any]] = []
    used_tokens = 0
    prior_human_rejection = prior_human_rejection or {}
    if prior_human_rejection:
        used_tokens = (len(json.dumps(prior_human_rejection, ensure_ascii=False)) + 3) // 4
        if used_tokens > token_budget:
            prior_human_rejection = {key: prior_human_rejection[key] for key in (
                "match_id", "baseline_id", "build_context_id", "code_drifted", "user_rebuttal"
            )}
            prior_human_rejection["user_rebuttal"] = prior_human_rejection["user_rebuttal"][:max(0, token_budget * 4 - 240)]
            used_tokens = (len(json.dumps(prior_human_rejection, ensure_ascii=False)) + 3) // 4
    if token_budget > 0:
        for hint in hints[:3]:
            estimate = max(1, (len(json.dumps(hint, ensure_ascii=False, sort_keys=True)) + 3) // 4)
            if used_tokens + estimate > token_budget:
                break
            selected.append(hint)
            used_tokens += estimate
    return {"schema_version": "zscope.validator-review-memory.v1", "authority": "advisory", "hints": selected,
            **({"prior_human_rejection": prior_human_rejection} if prior_human_rejection else {}),
            "selection": {"candidate_count": len(hints), "selected_count": len(selected), "omitted_count": max(0, len(hints) - len(selected)), "token_budget": token_budget}}


def injected_match_ids(evidence: Dict[str, Any]) -> set[str]:
    memory = evidence.get("review_memory") or {}
    ids = {hint["pattern_id"] for hint in memory.get("hints", []) if hint.get("pattern_id")}
    prior = memory.get("prior_human_rejection") or {}
    if prior.get("match_id"):
        ids.add(prior["match_id"])
    return ids
