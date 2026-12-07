"""Same-site aggregation for canonical validation outcomes.

This module folds issues that describe the same repair site — one defect
family, one function, one structured sink anchor within a small line
tolerance — into a single display primary, unioning their CWE and category
labels so the aggregated issue keeps the full classification of every
member.  It runs after :mod:`zscope.reporting.finding_roots` and follows the
same philosophy: nothing is deleted, folded members become auditable
``deduplicated_alias`` terminal records, and text similarity or LLM prose is
never consulted.  Call chains deliberately stay out of the key: two findings
that reach the same sink statement through different entries describe the
same site responsibility.
"""

from __future__ import annotations

import hashlib
import json
import re
from copy import deepcopy
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any, Dict, List, Mapping, Sequence, Tuple

from ..common.defect_cwe_map import merge_cwes
from ..common.issue_identity import (
    issue_build_context_id,
    issue_resource_signature,
    merge_duplicate_issue,
    semantic_category_family,
    parse_issue_location_preserving_path_case,
    _issue_endpoint_location,
)
from .finding_roots import _occurrence_uids, _structured_sink_anchor, _unique_strings

ISSUE_AGGREGATION_VERSION = "zscope.issue-aggregation.v4"
_AGGREGATION_DISPOSITIONS = frozenset({"confirmed", "needs_review"})
# Maximum distance from the first sink site in a cluster; mirrors the
# ±8 same-defect-site tolerance used by issue identity deduplication.
SINK_LINE_TOLERANCE = 8
_SEVERITY_RANK = {"critical": "0", "high": "1", "medium": "2", "low": "3", "info": "4"}


@dataclass(frozen=True)
class AggregationProjection:
    items: Tuple[Dict[str, Any], ...]
    aggregation_count: int
    aggregation_alias_count: int


def project_issue_aggregation(
    outcomes: Sequence[Mapping[str, Any]], *, cross_exit_only: bool = False,
) -> AggregationProjection:
    """Fold same-site outcomes into labeled primaries without losing records."""

    copied = [deepcopy(dict(item)) for item in outcomes]
    conditional = [
        item for item in copied if item.get("analysis_scope") == "conditional_source_branch"
    ]
    copied = [item for item in copied if item.get("analysis_scope") != "conditional_source_branch"]

    wrapper_aliases = 0 if cross_exit_only else _fold_wrapper_evidence(copied)
    buckets: Dict[Tuple[str, ...], List[Dict[str, Any]]] = {}
    passthrough: List[Dict[str, Any]] = []
    for item in copied:
        if str(item.get("candidate_disposition") or "").lower() not in _AGGREGATION_DISPOSITIONS:
            passthrough.append(item)
            continue
        key = _site_bucket_key(item)
        if key is None:
            passthrough.append(item)
            continue
        buckets.setdefault(key, []).append(item)

    projected: List[Dict[str, Any]] = list(passthrough) + conditional
    alias_count = wrapper_aliases
    for key in sorted(buckets):
        for group in _cluster_by_sink_line(buckets[key], cross_exit_only=cross_exit_only):
            if len(group) < 2:
                projected.extend(group)
                continue
            ordered = sorted(group, key=_aggregation_sort_key)
            primary = ordered[0]
            signature = json.dumps(
                {
                    "version": ISSUE_AGGREGATION_VERSION,
                    "family": key[0],
                    "file": key[1],
                    "function": key[2],
                    "sink_file": key[3],
                    "build_context_id": key[4],
                    "members": sorted(
                        str(i.get("candidate_uid") or i.get("occurrence_uid") or _site_evidence(i))
                        for i in group
                    ),
                    "sink_line": _sink_anchor(ordered[0])["line"],
                },
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            )
            aggregation_uid = "AGG_" + hashlib.sha256(signature.encode("utf-8")).hexdigest()[:32]
            _apply_primary_labels(primary, ordered[1:], aggregation_uid)
            projected.append(primary)
            for alias in ordered[1:]:
                alias["candidate_disposition"] = "deduplicated_alias"
                alias["status"] = "deduplicated_alias"
                alias["validation_status"] = "deduplicated_alias"
                alias["aggregation_version"] = ISSUE_AGGREGATION_VERSION
                alias["aggregation_uid"] = aggregation_uid
                alias["aggregation_primary_candidate_uid"] = str(primary.get("candidate_uid") or "")
                projected.append(alias)
                alias_count += 1

    projected.sort(
        key=lambda item: (
            str(item.get("aggregation_uid") or ""),
            str(item.get("candidate_disposition") or ""),
            str(item.get("validation_cluster_uid") or ""),
            str(item.get("candidate_uid") or ""),
        )
    )
    aggregation_count = sum(
        1
        for item in projected
        if str(item.get("candidate_disposition") or "").lower() in _AGGREGATION_DISPOSITIONS
    )
    return AggregationProjection(tuple(projected), aggregation_count, alias_count)


def _fold_wrapper_evidence(items: List[Dict[str, Any]]) -> int:
    buckets: Dict[tuple, List[Dict[str, Any]]] = {}
    for item in items:
        build = issue_build_context_id(item)
        family = semantic_category_family(item.get("defect_class") or item.get("category"))
        source = _issue_endpoint_location(item, "source")
        if (
            build
            and source
            and family in {"format_string", "memory_leak"}
            and item.get("candidate_disposition") in _AGGREGATION_DISPOSITIONS
        ):
            buckets.setdefault((build, family, source), []).append(item)
    count = 0
    for group in buckets.values():
        for wrapper in group:
            name = wrapper.get("function")
            sink = _issue_endpoint_location(wrapper, "sink")
            if not name or not sink or wrapper["candidate_disposition"] == "deduplicated_alias":
                continue
            parents = []
            for caller in group:
                function = caller.get("function")
                if (
                    function == name
                    or caller["candidate_disposition"] not in _AGGREGATION_DISPOSITIONS
                ):
                    continue
                if (
                    caller["candidate_disposition"] == "needs_review"
                    and wrapper["candidate_disposition"] == "confirmed"
                ):
                    continue
                if not any(
                    (function, name) in zip(path, path[1:])
                    for path in (caller.get("call_path") or (), wrapper.get("call_path") or ())
                ):
                    continue
                pack = caller.get("evidence_pack") or {}
                pair = caller.get("resource_pair") or pack.get("resource_pair") or {}
                events = (pack.get("ast_cfg") or {}).get("events") or []
                if pair.get("acquire") != name and not any(
                    e.get("kind") == "format_sink" and e.get("api") == name for e in events
                ):
                    continue
                caller_site = _issue_endpoint_location(caller, "sink")
                if caller_site != sink:
                    location = _issue_endpoint_location(
                        {"sink_location": caller.get("location")}, "sink"
                    )
                    same_call = any(
                        e.get("api") == name
                        and _issue_endpoint_location(
                            {
                                "sink_location": {
                                    "file": e.get("file")
                                    or caller.get("file_path")
                                    or caller.get("file"),
                                    "line": e.get("line"),
                                }
                            },
                            "sink",
                        )
                        == caller_site
                        for e in events
                    )
                    if not caller_site or (caller_site != location and not same_call):
                        continue
                parents.append(caller)
            if parents:
                parents.sort(
                    key=lambda i: (
                        i["candidate_disposition"] != "confirmed",
                        str(i.get("candidate_uid")),
                    )
                )
                for parent in parents:
                    merge_duplicate_issue(
                        parent, wrapper, decision={"method": "wrapper_call_site", "wrapper": name}
                    )
                wrapper.update(
                    candidate_disposition="deduplicated_alias",
                    status="deduplicated_alias",
                    validation_status="deduplicated_alias",
                    aggregation_primary_candidate_uid=parents[0].get("candidate_uid"),
                )
                count += 1
    return count


def _sink_anchor(item: Mapping[str, Any]) -> Dict[str, Any]:
    obligation = item.get("security_obligation")
    obligation = obligation if isinstance(obligation, Mapping) else {}
    pack = item.get("evidence_pack")
    pack = pack if isinstance(pack, Mapping) else {}
    nested = pack.get("security_obligation")
    nested = nested if isinstance(nested, Mapping) else {}
    sink = (
        obligation.get("sink_uid")
        or nested.get("sink_uid")
        or item.get("sink_identity")
        or (pack.get("sink") if isinstance(pack.get("sink"), Mapping) else None)
    )
    anchor = _structured_sink_anchor(sink)
    if anchor:
        return anchor
    file = item.get("file_path") or item.get("file")
    line = _positive_line(item.get("line"))
    return {"file": _posix_path(str(file)), "line": line, "operation": ""} if file and line else {}


def _site_bucket_key(item: Mapping[str, Any]) -> Tuple[str, ...] | None:
    """Find comparison candidates within one build, family, function and sink file.

    The sink line joins later through tolerance clustering, so drift of a few
    lines between detectors does not split one site into two groups.
    """

    family_source = (
        item.get("defect_family")
        or item.get("defect_class")
        or item.get("category")
        or item.get("subcategory")
        or ""
    )
    family = semantic_category_family(str(family_source))
    file_path = str(item.get("file_path") or item.get("file") or "")
    if not file_path:
        file_path, _ = parse_issue_location_preserving_path_case(str(item.get("location") or ""))
    function = str(item.get("function") or item.get("function_name") or "")
    sink_anchor = _sink_anchor(item)
    if not family or not file_path or not function or not sink_anchor:
        return None
    return (
        family,
        _posix_path(file_path),
        function,
        sink_anchor["file"],
        issue_build_context_id(item),
    )


def _identity(value: Any) -> Mapping[str, Any]:
    if isinstance(value, str) and value.startswith("{"):
        try:
            value = json.loads(value)
        except ValueError:
            return {}
    return value if isinstance(value, Mapping) else {}


def _positive_line(value: Any) -> int:
    try:
        return max(0, int(value or 0))
    except (ValueError, TypeError):
        return 0


_MEMBER = r"[A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*)*"
_LINE_SUFFIX = re.compile(r"(?:\bat\s+line\s+|第\s*)(\d+)(?:\s*行)?\s*$", re.I)
_GENERIC = {
    "lock",
    "free",
    "safe_free",
    "printf",
    "memcpy",
    "malloc",
    "calloc",
    "open",
    "continue",
    "return",
    "result",
    "unknown",
    "null",
    "exit",
}


def _subject_token(expr: Any) -> str:
    text = _LINE_SUFFIX.sub("", str(expr or "")).strip().rstrip(";{ ").strip()
    if not text:
        return ""
    wrapper = re.fullmatch(
        r"(?:if|lock|free|safe_free|pthread_mutex_lock)\s*\(\s*[!&*]?\s*(" + _MEMBER + r")\s*\)",
        text,
        re.I,
    )
    if wrapper:
        text = wrapper[1]
    lhs = re.split(r"(?<![=!<>])=(?!=)", text, maxsplit=1)[0].strip()
    # Only accept a declaration, a bare lvalue or an address of that lvalue.
    declaration = (
        r"(?:(?:(?:const|volatile|struct|class|unsigned|signed|long|short)\s+)*[A-Za-z_]\w*[\s*]+)?"
    )
    match = re.fullmatch(declaration + r"[&*]?\s*(" + _MEMBER + r")", lhs)
    if not match or lhs.lower() in {
        "nested child/list field",
        "error/probe branch",
        "strchr result",
        "error return before restore",
    }:
        return ""
    token = re.sub(r"\s+", "", match[1]).replace("->", ".")
    return "" if token.lower() in _GENERIC else token


@dataclass(frozen=True)
class _RepairSite:
    subject: str
    resource: str
    lifecycle_subject: str
    function_usr: str
    source_file: str
    source_line: int
    sink_line: int
    operation: str

    def shares_source(self, other: _RepairSite) -> bool:
        return bool(
            self.source_file
            and self.source_line
            and self.source_file == other.source_file
            and self.source_line == other.source_line
        )


def _site_evidence(item: Mapping[str, Any]) -> _RepairSite:
    pack = _identity(item.get("evidence_pack"))
    obligation = _identity(item.get("security_obligation") or pack.get("security_obligation"))
    subject = item.get("subject_identity") or obligation.get("subject_uid")
    source_id = _identity(obligation.get("source_uid") or item.get("source_identity"))
    source = source_id or _identity(pack.get("source"))
    expr = _identity(subject).get("expression") or subject
    # Obligation IDs serialize case/whitespace-normalized expressions. Prefer their original
    # spelling for declarations, member names and "at line N" suffixes when available.
    raw = item.get("source") or source.get("expression")
    if isinstance(raw, str) and (
        not expr or re.sub(r"\s+", "", raw).replace("->", ".").lower() == str(expr).lower()
    ):
        expr = raw
    resource = item.get("resource_identity")
    resource_expr = _identity(resource).get("expression") or resource
    subject_token = _subject_token(expr)
    resource_token = _subject_token(resource_expr)
    if not resource_token and resource:
        resource_token = _subject_token(issue_resource_signature({"resource_identity": resource}))
    token = subject_token or resource_token
    suffix = _LINE_SUFFIX.search(str(expr or ""))
    line = (
        int(suffix[1])
        if suffix
        else _positive_line(source.get("line") or _identity(subject).get("line"))
    )
    anchor = _sink_anchor(item)
    # Emitters often put the diagnostic line on both endpoints. An anonymous
    # copy of that coordinate cannot establish a common acquisition site.
    if not suffix and line == anchor.get("line") and not token:
        line = 0
    op = anchor.get("operation", "")
    if re.match(r"return\*", op):
        op = "unaligned_deref"
    elif op.startswith(("return", "errorreturnbeforerestore")):
        op = "return"
    elif op.startswith(("while(", "continueon")):
        op = "retry_loop"
    elif op.startswith(("memcpy(", "copyusing")) or op == "memcpy":
        op = "copy"
    else:
        call = re.fullmatch(r"(\w+)(?:\(.*\))?;?", op)
        if call:
            name = call[1]
            op = "call:" + ("free" if name == "safe_free" else name)
    return _RepairSite(
        token,
        resource_token or token,
        subject_token if (
            item.get("obligation_mechanism_family") == "resource_lifecycle"
            or item.get("defect_family") == "resource_lifecycle"
        ) and issue_build_context_id(item) and subject_token.lower() not in {
            "resource", "object", "subject", "unspecified", "allocation"
        } else "",
        str(item.get("function_usr") or ""),
        str(source.get("file") or _identity(subject).get("file") or anchor.get("file", "")),
        line,
        anchor.get("line", 0),
        op,
    )


def _aligned(left: _RepairSite, right: _RepairSite, *, family: str) -> bool:
    if left.resource and right.resource and left.resource != right.resource:
        return False
    if left.subject and right.subject and left.subject != right.subject:
        return False
    if (
        family in {"memory_leak", "memory_release", "lock"}
        and left.source_line
        and right.source_line
        and left.source_line != left.sink_line
        and right.source_line != right.sink_line
        and not left.shares_source(right)
    ):
        return False
    return bool(
        (left.subject and left.subject == right.subject)
        or left.shares_source(right)
        or (
            left.sink_line
            and left.sink_line == right.sink_line
            and left.operation
            and left.operation == right.operation
        )
    )


def same_repair_site(
    left: Mapping[str, Any], right: Mapping[str, Any], *, mirror: bool = False
) -> bool:
    key = _site_bucket_key(left)
    if not key or key != _site_bucket_key(right):
        return False
    a, b = _site_evidence(left), _site_evidence(right)
    distance = abs(a.sink_line - b.sink_line)
    if mirror and not a.shares_source(b):
        def primary_line(item: Mapping[str, Any]) -> int:
            explicit = _positive_line(item.get("line"))
            if explicit:
                return explicit
            _, line = parse_issue_location_preserving_path_case(str(item.get("location") or ""))
            return line or 0

        first, second = primary_line(left), primary_line(right)
        if not first or not second or abs(first - second) > 1:
            return False
    return distance <= SINK_LINE_TOLERANCE and _aligned(a, b, family=key[0])


def _cluster_by_sink_line(
    items: List[Dict[str, Any]], *, cross_exit_only: bool = False,
) -> List[List[Dict[str, Any]]]:
    evidence = {id(item): _site_evidence(item) for item in items}
    clusters: List[List[Dict[str, Any]]] = []
    family = (_site_bucket_key(items[0]) or ("",))[0]

    def compatible(a: _RepairSite, b: _RepairSite) -> bool:
        within_window = abs(a.sink_line - b.sink_line) <= SINK_LINE_TOLERANCE
        same_acquisition = (
            bool(a.lifecycle_subject)
            and a.lifecycle_subject == b.lifecycle_subject
            and a.function_usr == b.function_usr
            and a.shares_source(b)
        )
        if cross_exit_only:
            return not within_window and same_acquisition and _aligned(a, b, family=family)
        return (within_window or same_acquisition) and _aligned(a, b, family=family)

    ordered = sorted(items, key=lambda i: (evidence[id(i)].sink_line, _aggregation_sort_key(i)))
    for item in ordered:
        site = evidence[id(item)]
        match = None
        for cluster in reversed(clusters):
            if not site.lifecycle_subject and site.sink_line - evidence[id(cluster[0])].sink_line > SINK_LINE_TOLERANCE:
                break
            if all(compatible(site, evidence[id(member)]) for member in cluster):
                match = cluster
                break
        if match is None:
            clusters.append([item])
        else:
            match.append(item)
    return clusters


def _aggregation_sort_key(item: Mapping[str, Any]) -> Tuple[str, ...]:
    # A review observation may share the exact sink site with a confirmed
    # finding.  It can contribute labels and evidence, but must never become
    # the display primary and demote the confirmed result into an alias.
    disposition = (
        "0" if str(item.get("candidate_disposition") or "").lower() == "confirmed" else "1"
    )
    proof = item.get("decision_proof")
    proof_complete = (
        "0"
        if isinstance(proof, Mapping) and str(proof.get("completeness") or "").lower() == "complete"
        else "1"
    )
    severity = str(item.get("impact_level") or item.get("default_severity") or "medium").lower()
    return (
        disposition,
        proof_complete,
        {"clang_ast_cfg": "0", "clang_native_fact": "1"}.get(
            str(item.get("candidate_source")), "2"
        ),
        _SEVERITY_RANK.get(severity, "9"),
        str(item.get("validation_cluster_uid") or ""),
        str(item.get("candidate_uid") or ""),
    )


def _category_tokens(item: Mapping[str, Any]) -> List[str]:
    tokens: List[str] = []
    for value in (
        item.get("defect_class"),
        item.get("category"),
        item.get("subcategory"),
        item.get("defect_family"),
    ):
        token = str(value or "").strip().lower()
        if token and token not in tokens:
            tokens.append(token)
    return tokens


def _apply_primary_labels(
    primary: Dict[str, Any],
    aliases: Sequence[Mapping[str, Any]],
    aggregation_uid: str,
) -> None:
    """Union member labels, occurrences, and provenance onto the primary."""

    members = [primary, *aliases]
    primary["aggregation_version"] = ISSUE_AGGREGATION_VERSION
    primary["aggregation_uid"] = aggregation_uid
    primary["aggregation_alias_uids"] = _unique_strings(
        [
            *[str(item.get("candidate_uid") or item.get("validation_cluster_uid") or "") for item in aliases],
            *[str(uid) for item in members for uid in item.get("aggregation_alias_uids", [])],
        ]
    )
    primary["aggregation_alias_count"] = len(primary["aggregation_alias_uids"]) or len(aliases)
    exits = [record for item in members for record in item.get("aggregation_exit_sites", [])]
    lines = [_sink_anchor(item)["line"] for item in members]
    if exits or max(lines) - min(lines) > SINK_LINE_TOLERANCE:
        exits.extend({"candidate_uid": item.get("candidate_uid"), **_sink_anchor(item)} for item in members)
        primary["aggregation_exit_sites"] = _unique_records(exits)
    primary["occurrence_uids"] = _unique_strings(
        [occurrence for item in members for occurrence in _occurrence_uids(item)]
    )
    primary["occurrence_count"] = len(primary["occurrence_uids"])
    primary["alias_occurrence_uids"] = _unique_strings(
        list(primary.get("alias_occurrence_uids") or [])
        + [occurrence for item in aliases for occurrence in _occurrence_uids(item)]
    )

    # CWE union: the primary's own CWE stays first so ``cwe == cwes[0]``.
    cwe_groups: List[Any] = [primary.get("cwe"), primary.get("cwes")]
    for item in aliases:
        cwe_groups.extend((item.get("cwe"), item.get("cwes")))
    primary["cwes"] = merge_cwes(*cwe_groups)
    if not primary.get("cwe") and primary["cwes"]:
        primary["cwe"] = primary["cwes"][0]

    # Category union keeps the primary's class first and records every
    # member's defect class so downstream matching sees the full set.
    categories: List[str] = list(primary.get("categories") or [])
    for item in members:
        for token in [*_category_tokens(item), *(item.get("categories") or [])]:
            if token not in categories:
                categories.append(token)
    if categories:
        primary["categories"] = categories

    primary["entry_paths"] = _unique_path_lists(
        list(primary.get("entry_paths") or [])
        + [path for item in aliases for path in (item.get("entry_paths") or [])]
    )
    primary["duplicate_sources"] = _unique_records(
        list(primary.get("duplicate_sources") or [])
        + [record for item in aliases for record in (item.get("duplicate_sources") or [])]
        + [
            {
                k: item[k]
                for k in ("candidate_uid", "candidate_source", "rule", "location")
                if item.get(k)
            }
            for item in aliases
        ]
    )

    pack = primary.get("evidence_pack")
    if isinstance(pack, dict):
        pack["cwes"] = list(primary["cwes"])
        if categories:
            pack["categories"] = list(categories)


def _unique_path_lists(paths: Sequence[Any]) -> List[List[str]]:
    seen: set[str] = set()
    result: List[List[str]] = []
    for path in paths:
        if not isinstance(path, (list, tuple)):
            continue
        key = json.dumps([str(item) for item in path], ensure_ascii=False)
        if key in seen:
            continue
        seen.add(key)
        result.append([str(item) for item in path])
    return result


def _unique_records(records: Sequence[Any]) -> List[Dict[str, Any]]:
    seen: set[str] = set()
    result: List[Dict[str, Any]] = []
    for record in records:
        if not isinstance(record, Mapping):
            continue
        key = json.dumps(record, ensure_ascii=False, sort_keys=True, default=str)
        if key in seen:
            continue
        seen.add(key)
        result.append(dict(record))
    return result


def _posix_path(value: str) -> str:
    return str(PurePosixPath(value.replace("\\", "/")))
