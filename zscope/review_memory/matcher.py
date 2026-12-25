from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from ..common.issue_identity import issue_build_context_id, semantic_category_family
from .identity import RULE_AUDIT_FIELDS, candidate_projection, normalize_candidate_value

_SYMBOL_FIELDS = ("function", "canonical_source", "canonical_sink", "source_identity", "sink_identity", "resource_identity", "root_cause_key", "symbol", "api")
_TOKEN_RE = re.compile(r"[^\W_]{3,}")
_SCOPE_ALIASES = {"rule_id": ("rule_id", "rule"), "rule": ("rule", "rule_id")}


def search_tokens(*parts: Any) -> set[str]:
    return set(_TOKEN_RE.findall(" ".join(str(part)[:3000] for part in parts).casefold()))


def finding_tokens(issue: Mapping[str, Any]) -> set[str]:
    return search_tokens(*(issue.get(key, "") for key in (*_SYMBOL_FIELDS, "description", "code_snippet")))


def pattern_tokens(pattern: Mapping[str, Any]) -> set[str]:
    fields = (pattern.get("candidate_projection") or {}).get("fields") or pattern.get("candidate_snapshot") or {}
    symbols = [fields.get(key, "") for key in _SYMBOL_FIELDS]
    symbols.extend(item.get("value", "") for item in pattern.get("trigger_features", [])
                   if item.get("kind") in _SYMBOL_FIELDS and item.get("matchable"))
    return search_tokens(*symbols, pattern.get("false_positive_reason", ""), pattern.get("required_checks", []))


def _families(fields: Mapping[str, Any]) -> Tuple[str, str]:
    return (
        str(fields.get("category_family") or semantic_category_family(fields.get("category")) or ""),
        str(fields.get("defect_class") or ""),
    )


def _scope_matches(
    issue: Dict[str, Any],
    scope: Dict[str, Any],
    *,
    fields: Optional[Mapping[str, Any]] = None,
) -> bool:
    current = fields if fields is not None else candidate_projection(issue)["fields"]
    for path, expected in scope.items():
        if path in RULE_AUDIT_FIELDS or path == "build_context_id":
            continue
        if expected in (None, "", [], {}):
            continue
        keys = _SCOPE_ALIASES.get(path, (path,))
        actual = next((current.get(key) for key in keys if current.get(key) not in (None, "", [], {})), None)
        if normalize_candidate_value(actual) != normalize_candidate_value(expected):
            return False
    return True


def _predicate_matches(fields: Mapping[str, Any], predicate: Dict[str, Any]) -> bool:
    path = str(predicate.get("path") or "")
    if path not in fields:
        return False
    actual = normalize_candidate_value(fields[path])
    expected = normalize_candidate_value(predicate.get("value"))
    if str(predicate.get("operator") or "eq") == "contains":
        return expected in actual if isinstance(actual, list) else str(expected) in str(actual)
    return bool(actual == expected)


def _contract_matches(
    issue: Dict[str, Any],
    contract: Dict[str, Any],
    *,
    fields: Optional[Mapping[str, Any]] = None,
) -> Tuple[List[str], bool]:
    current = fields if fields is not None else candidate_projection(issue)["fields"]
    for group in contract.get("groups", []):
        predicates = group.get("all", []) if isinstance(group, dict) else []
        if predicates and all(_predicate_matches(current, predicate) for predicate in predicates):
            return [str(predicate.get("path")) for predicate in predicates], True
    return [], False


def _legacy_feature_value(issue: Dict[str, Any], kind: str) -> str:
    aliases = {
        "fingerprint": ("stable_fingerprint", "candidate_uid"),
        "source_context_fingerprint": ("source_context_fingerprint",),
        "ast": ("ast_fingerprint", "ast_feature_fingerprint"),
        "cfg": ("cfg_fingerprint", "cfg_feature_fingerprint"),
        "call_graph": ("call_graph_fingerprint", "call_graph_feature_fingerprint"),
        "type": ("type_fingerprint", "type_feature_fingerprint"),
        "macro": ("macro_fingerprint", "macro_feature_fingerprint"),
    }
    for key in aliases.get(kind, (kind,)):
        if issue.get(key):
            return str(issue[key])
    return ""


def _legacy_matches(issue: Dict[str, Any], pattern: Dict[str, Any]) -> List[str]:
    return [
        str(feature.get("kind"))
        for feature in pattern.get("trigger_features", [])
        if isinstance(feature, dict) and feature.get("matchable")
        and feature.get("value")
        and _legacy_feature_value(issue, str(feature.get("kind"))) == str(feature.get("value"))
    ]


def match_patterns(
    issue: Dict[str, Any],
    patterns: Iterable[Dict[str, Any]],
    *,
    project_id: str,
    limit: int = 3,
    recall_scores: Mapping[str, float] | None = None,
    pattern_tokens_map: Mapping[str, set[str]] | None = None,
) -> List[Dict[str, Any]]:
    if limit <= 0:
        return []
    results: List[Dict[str, Any]] = []
    recalled: List[Tuple[float, Dict[str, Any]]] = []
    tokens: Optional[set[str]] = None
    fields = candidate_projection(issue)["fields"]
    family, defect = _families(fields)
    build = issue_build_context_id(issue)
    for pattern in patterns:
        if pattern.get("status") != "advisory" or pattern.get("project_id") != project_id:
            continue
        if pattern.get("rebuttal_quality", "actionable") != "actionable":
            continue
        scope = pattern.get("scope") or {}
        pattern_build = str(scope.get("build_context_id") or issue_build_context_id(pattern.get("candidate_snapshot") or {}))
        if pattern_build != build:
            continue
        contract = pattern.get("match_contract")
        if isinstance(contract, dict) and contract.get("groups"):
            bases, matched = _contract_matches(issue, contract, fields=fields)
        else:
            bases = _legacy_matches(issue, pattern)
            matched = bool(bases)
            source_fingerprints = {str(value) for value in pattern.get("source_fingerprints", []) if value}
            current_source = str(issue.get("source_context_fingerprint") or "")
            if source_fingerprints and (not current_source or current_source not in source_fingerprints):
                matched = False
        hint = {
            "pattern_id": pattern.get("pattern_id"), "summary": pattern.get("false_positive_reason", ""),
            "false_positive_reason": pattern.get("false_positive_reason", ""),
            "match_basis": bases, "required_checks": pattern.get("required_checks", []),
            "counter_conditions": pattern.get("counter_conditions", []), "evidence_refs": pattern.get("evidence_refs", []),
            "authority": "advisory", "contract_digest": pattern.get("contract_digest", ""),
            "origin_review_ids": pattern.get("origin_review_ids", []),
        }
        if matched and _scope_matches(issue, scope, fields=fields):
            results.append(dict(hint, match_tier="contract"))
        else:
            other_family, other_defect = _families(scope)
            compatible = family == other_family if family and other_family else bool(defect and defect == other_defect)
            if not compatible:
                continue
            if tokens is None:
                tokens = finding_tokens(issue)
            if not tokens:
                continue
            pid = str(hint["pattern_id"] or "")
            p_tokens = (
                pattern_tokens_map[pid]
                if pattern_tokens_map is not None and pid in pattern_tokens_map
                else pattern_tokens(pattern)
            )
            overlap = tokens & p_tokens
            score = len(overlap) + (recall_scores or {}).get(pid, 0.0)
            if score > 0:
                recalled.append((score, dict(hint, match_tier="semantic_recall", match_basis=sorted(overlap)[:12])))
        if len(results) >= max(0, limit):
            break
    recalled.sort(key=lambda pair: (-pair[0], str(pair[1]["pattern_id"])))
    return results + [hint for _, hint in recalled[: max(0, limit - len(results))]]
