"""Discovery-only behaviour summaries. Hints never grant contract authority."""

from __future__ import annotations

import re
from collections import Counter, defaultdict, deque
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ..semantics.contracts import code_tokens

if TYPE_CHECKING:
    from .primitive_catalog import CatalogPlan

Key = tuple[str, str]
Row = dict[str, Any]
_HINT = re.compile(
    r"(?:^|_)(?:pool|slab|alloc|malloc|free|freelist|handle|borrow|recycle|arena|reserve|memalign)(?:_|$)",
    re.I,
)
_SHARED = {"field", "global", "static_local"}


def _argument_symbols(event: Row, arguments: list[str]) -> list[str | None]:
    objects = event.get("argument_objects") or []
    uses = event.get("argument_uses") or []
    symbols = []
    for i, arg in enumerate(arguments):
        usr = objects[i].get("usr") if i < len(objects) else None
        # For &item Clang records the address as an expression and item
        # as its operand. Never guess across two locals with the same name.
        if not usr and i < len(uses) and len(uses[i]) == 1:
            operand = uses[i][0]
            if re.sub(r"\s+", "", arg) == "&" + str(operand.get("name") or ""):
                usr = operand.get("usr")
        symbols.append(usr)
    return symbols


def behaviour(key: Key, item: Any) -> Row:
    scope, impl, facts, name, signature = item
    body: Row = next(iter(facts.get("functions", [])), {})
    params = body.get("parameters") or []
    names = [str(p.get("name") or "") for p in params]
    reads: set[str] = set()
    writes: set[str] = set()
    shared: dict[str, str] = {}
    changes = []
    changed: set[int] = set()
    returns: set[str] = set()
    calls: dict[tuple[Any, ...], Row] = {}
    assignments = []
    for e in body.get("events", []):
        kind = e.get("event_kind")
        text = str(e.get("expression") or "")
        if kind == "call":
            callee = e.get("callee") or {}
            target = str(callee.get("usr") or callee.get("referenced_usr") or "")
            args = list(e.get("arguments") or [])
            location = e.get("location") or {}
            line = location.get("line")
            column = location.get("column")
            call = calls.setdefault(
                (target, line, column, text),
                {
                    "name": callee.get("name"),
                    "field": (
                        callee.get("expression") if callee.get("value_kind") == "field" else None
                    ),
                    "usr": target,
                    "arguments": args,
                    "line": line,
                    "column": column,
                    "expression": text,
                    "argument_usrs": _argument_symbols(e, args),
                    "result_usrs": [],
                    "results": [],
                },
            )
            for d in e.get("defs", []):
                if d.get("name") and d["name"] not in call["results"]:
                    call["results"].append(d["name"])
                    call["result_usrs"].append(d.get("usr"))
        elif kind == "return":
            returns.add(str(e.get("return_value") or text.removeprefix("return")).strip())
        elif kind in {
            "assignment",
            "compound_assignment",
            "increment_decrement",
            "declaration_initializer",
        }:
            dest = str(
                e.get("assignment_target") or re.split(r"(?<![!=])=(?!=)|\+\+|--", text)[0]
            ).strip()
            value = str(e.get("assignment_value") or text.partition("=")[2]).rstrip(";")
            assignments.append((dest, value))
            location = e.get("location") or {}
            changes.append(
                {
                    "target": dest,
                    "value": value,
                    "line": location.get("line"),
                    "column": location.get("column"),
                    "usr": next(
                        (d.get("usr") for d in e.get("defs", []) if d.get("name") == dest), None
                    ),
                }
            )
            # In a->slots[i] the destination is a, not the index i.
            owner = re.match(r"[\s(*&]*([A-Za-z_]\w*)", dest)
            if owner and owner[1] in names:
                changed.add(names.index(owner[1]))
        for field, collection in (("uses", reads), ("defs", writes)):
            for obj in e.get(field, []):
                if obj.get("value_kind") in _SHARED and obj.get("usr"):
                    collection.add(obj["usr"])
                    if obj.get("value_kind") != "field" and obj.get("name"):
                        shared[obj["usr"]] = obj["name"]
        for obj in e.get("argument_objects") or []:
            if (
                obj.get("value_kind") in {"global", "static_local"}
                and obj.get("usr")
                and obj.get("name")
            ):
                shared[obj["usr"]] = obj["name"]
    if not returns and not body.get("complete"):
        returns.update(re.findall(r"\breturn\s+([^;]+);", str(impl.get("code") or "")))

    def compact(s: str) -> str:
        return re.sub(r"\s+", "", s)

    returned = [compact(value) for value in returns]
    hint = ""
    # A mutation and an outward value must refer to the same domain.
    for i in changed:
        prefix = names[i] + "->"
        stores = [(compact(d), compact(v)) for d, v in assignments if prefix in compact(d)]
        if not stores:
            continue
        if any("&" + prefix in value for value in returned):
            hint = "pool_address_and_state"
        elif any(
            d.startswith(prefix)
            and v in names
            and v != names[i]
            and (
                "[" in d
                or _HINT.search(name)
                or any(compact(a).startswith(v + "->") and compact(b) == d for a, b in assignments)
            )
            for d, v in stores
        ):
            hint = "pool_object_return"
        elif any(
            prefix in compact(v)
            and any(
                re.search(r"\b" + re.escape(ret) + r"$", d)
                for ret in returned
                if ret.isidentifier()
            )
            for d, v in assignments
        ):
            hint = "shared_head_and_return"
        elif (
            body.get("return_value_kind") == "integer"
            and "-1" in returned
            and (any("[" in d for d, _ in stores) or len(stores) >= 2)
        ):
            hint = "handle_table_transition"
        elif len(names) > 1 and any(
            "&" + prefix in compact(str(e.get("expression") or "")) for e in body.get("events", [])
        ):
            hint = "slot_address_and_state"
        if hint:
            break
    if (
        not hint
        and writes
        and any(re.match(r"&[A-Za-z_]\w*(?:\.|\[)", value) for value in returned)
    ):
        hint = "shared_storage_return"
    return {
        "build_context_id": key[0],
        "usr": key[1],
        "name": name,
        "signature": signature,
        "file": str(impl.get("file") or scope.source),
        "line": (
            (body.get("definition_start") or {}).get("line")
            if isinstance(body.get("definition_start"), dict)
            else None
        ),
        "parameters": names,
        "records": [p.get("pointee_record_usr") for p in params],
        "return_kind": body.get("return_value_kind"),
        "usage_pairs": [],
        "callback_domain": "",
        "changed_parameters": sorted(changed),
        "returns": sorted(returns),
        "reads": sorted(reads),
        "writes": sorted(writes),
        "shared_objects": shared,
        "changes": changes,
        "calls": list(calls.values()),
        "assignments": assignments,
        "resource_hint": hint,
    }


def _outward(summary: Row, call: Row, slots: set[int]) -> set[int]:
    """Map a callee's return (-1) or operand to the caller's public frame."""
    params = summary["parameters"]
    result: set[int] = set()
    for i in slots - {-1}:
        if i < len(call["arguments"]):
            words = set(code_tokens(str(call["arguments"][i])))
            # Operand forwarded via a local cast or a member alias. A call
            # producing a new local value breaks this syntactic association.
            for _ in range(2):
                for dest, value in summary["assignments"]:
                    if (
                        dest.isidentifier()
                        and dest in words
                        and not re.search(r"\b\w+\s*\(", value)
                    ):
                        words.update(code_tokens(value))
            result.update(j for j, name in enumerate(params) if name in words)
    if -1 in slots:
        origins = set(call["results"]) | {call["name"]}
        # Follow simple local aliases, including a caller-owned output slot.
        pending = True
        while pending:
            pending = False
            for dest, value in summary["assignments"]:
                if not origins.intersection(code_tokens(value)):
                    continue
                left = code_tokens(dest)
                if not left:
                    continue
                result.update(j for j, name in enumerate(params) if name in left and len(left) > 1)
                if left[-1] not in origins:
                    origins.add(left[-1])
                    pending = True
        if any(origins.intersection(code_tokens(r)) for r in summary["returns"]):
            result.add(-1)
    return result


def boundary_reasons(
    summaries: dict[Key, Row], edges: dict[Key, list[Key]], roots: dict[Key, list[Row]]
) -> dict[Key, str]:
    callers: dict[Key, list[tuple[Key, Row]]] = defaultdict(list)
    exposed: dict[Key, set[int]] = defaultdict(set)
    reasons: dict[Key, str] = {}
    for key, summary in summaries.items():
        targets = {t[1]: t for t in edges[key]}
        for call in summary["calls"]:
            if call["usr"] in targets:
                target = targets[call["usr"]]
                callers[target].append((key, call))
            for root in roots[key]:
                if root["symbol"]["name"] != call["name"]:
                    continue
                carrier = root.get("carrier") or {}
                slot = carrier.get("argument_index")
                if carrier.get("kind") == "return":
                    slots = {-1}
                elif isinstance(slot, int):
                    slots = {slot}
                else:
                    slots = set(range(len(call["arguments"])))
                exposed[key].update(_outward(summary, call, slots))
        if exposed[key]:
            reasons[key] = "public_root_effect"
        if summary["resource_hint"]:
            reasons.setdefault(key, summary["resource_hint"])
    # Opaque allocation callbacks are common in libraries. Two field
    # declarations on the same receiver are evidence for investigation only.
    callbacks: dict[tuple[str, str, str], list[Key]] = defaultdict(list)
    for key, summary in summaries.items():
        if len(summary["calls"]) != 1 or not _HINT.search(summary["name"]):
            continue
        call = summary["calls"][0]
        match = re.fullmatch(r"(\w+)(?:\.|->)\w+", str(call.get("field") or ""))
        record, _, field = call["usr"].rpartition("@FI@")
        if not match or not record or not field or match[1] in summary["parameters"]:
            continue
        if not summary["parameters"] or call["arguments"] != summary["parameters"]:
            continue
        if (summary["return_kind"] == "pointer" and -1 in _outward(summary, call, {-1})) or (
            summary["return_kind"] == "void" and "*" in summary["signature"]
        ):
            callbacks[key[0], record, match[1]].append(key)
    for (_, _, receiver), members in callbacks.items():
        if {summaries[k]["return_kind"] for k in members} == {"pointer", "void"}:
            for key in members:
                summaries[key]["callback_domain"] = receiver
                reasons.setdefault(key, "paired_callbacks")
    # A multi-layer pool may cast an opaque domain before calling its own
    # list helpers. Carry the changed formal up the resolved call edges,
    # preserving its position, and require public value flow at the endpoint.
    domains = {
        key: set(s["changed_parameters"])
        for key, s in summaries.items()
        if s["resource_hint"] and s["writes"]
    }
    pending = deque(domains)
    while pending:
        target = pending.popleft()
        for key, call in callers[target]:
            s = summaries[key]
            words: set[str] = set()
            for index in domains[target]:
                if index < len(call["arguments"]):
                    words.update(code_tokens(str(call["arguments"][index])))
            for dest, value in s["assignments"]:
                if dest in words:
                    words.update(code_tokens(value))
            mapped = {i for i, name in enumerate(s["parameters"]) if name in words}
            if not mapped or mapped <= domains.get(key, set()):
                continue
            domains.setdefault(key, set()).update(mapped)
            pending.append(key)
            if not _HINT.search(s["name"]):
                continue
            if s["return_kind"] == "pointer" and any(
                c["name"] in code_tokens(value)
                or set(c["results"]).intersection(code_tokens(value))
                for c in s["calls"]
                for value in s["returns"]
            ):
                reasons.setdefault(key, "pool_helper_result")
            elif s["return_kind"] == "void" and any(
                arg in s["parameters"] and s["parameters"].index(arg) not in mapped
                for c in s["calls"]
                for arg in c["arguments"]
            ):
                reasons.setdefault(key, "pool_helper_argument")
    queue = deque(key for key in exposed if exposed[key])
    while queue:
        callee = queue.popleft()
        for key, call in callers[callee]:
            added = _outward(summaries[key], call, exposed[callee]) - exposed[key]
            if added:
                reasons.setdefault(key, "public_callee_effect")
                exposed[key].update(added)
                queue.append(key)
    return reasons


def instance_keys(entry: Row) -> set[Key]:
    return {
        (v["build_context_id"], v["usr"])
        for v in entry.get("variants", [])
        if v.get("build_context_id") and v.get("usr")
    }


def split_for_review(
    rows: list[Row], previous: list[Row], automatic: set[Key], native: list[Row]
) -> tuple[list[Row], list[Row], list[Row]]:
    """Only current contradictory propositions and existing decisions enter YAML."""
    old = {r["id"]: r for r in previous}
    manual, optional, conflicts = [], [], []
    by_instance = defaultdict(list)
    for draft in native:
        for key in instance_keys(draft):
            by_instance[key].append(draft)
    for row in rows:
        keys = instance_keys(row)
        prior = old.get(row["id"])
        review = row.get("llm_review") or {}
        contrary = None
        if (
            prior
            and prior["status"] in {"confirmed", "rejected"}
            and (prior.get("evidence_digest") != row.get("evidence_digest"))
        ):
            contrary = prior
        elif (
            review.get("verdict") == "disagree"
            and review.get("rationale")
            and review.get("matched_source_refs")
        ):
            contrary = review
        elif row.get("proposal_origin") == "llm_source_composition":
            # Compare the same object and guard, never two unrelated effects
            # or different build variants of a similarly named function.
            for key in keys:
                for draft in by_instance[key]:
                    for a in draft.get("effects", []):
                        for b in row.get("effects", []):
                            if (
                                a.get("carrier")
                                and a["carrier"] == b.get("carrier")
                                and (
                                    (
                                        draft.get("cases") == row.get("cases")
                                        and {a.get("role"), b.get("role")}
                                        == {"allocator", "deallocator"}
                                    )
                                    or (
                                        a.get("role") == b.get("role")
                                        and any(
                                            left.get("when") == right.get("when")
                                            and left.get("when", {}).get("op") != "unknown"
                                            and {left.get("effect"), right.get("effect")}
                                            == {"applies", "no_effect"}
                                            for left in draft.get("cases", [])
                                            for right in row.get("cases", [])
                                        )
                                    )
                                )
                            ):
                                contrary = draft
        if contrary:
            conflicts.append({"id": row["id"], "current": row, "other": contrary})
        if (
            contrary
            or row.get("primitive")
            or (prior and prior.get("status") in {"confirmed", "rejected", "stale"})
        ):
            manual.append(row)
        elif row.get("selector", {}).get("kind") != "function" or not keys or not keys <= automatic:
            optional.append(row)
    # Pair closure runs before automatic/optional interfaces are split out of the
    # YAML review queue.  Keep only pair targets that will remain persisted in
    # YAML (or builtin roots) so validate_project_semantics never fails on an
    # auto-adopted or optional partner ID.
    persisted_ids = {str(r.get("id") or "") for r in manual} | {
        str(r.get("id") or "")
        for r in previous
        if r.get("primitive") is True or r.get("status") in {"confirmed", "rejected", "stale"}
    }
    for row in manual:
        pairs = row.get("pairs")
        if not pairs:
            continue
        filtered_pairs = [
            p for p in pairs if str(p).startswith("builtin:") or str(p) in persisted_ids
        ]
        if len(filtered_pairs) != len(pairs):
            row["pairs"] = filtered_pairs
    return manual, optional, conflicts


def resource_inventory(
    summaries: dict[Key, Row],
    automatic: list[Row],
    audit: Row,
    optional: list[Row],
    conflicts: list[Row],
    manual: list[Row],
    catalog: CatalogPlan | None = None,
) -> Row:
    from .primitive_catalog import verified_directory
    from .primitive_catalog_model import directory_results

    units = {(u["build_context_id"], u["usr"]): u for u in audit.get("units", [])}
    inventory: dict[tuple[str, str], Row] = {}
    by_record: dict[Key, list[Row]] = defaultdict(list)
    adopted: set[Key] = set()
    wrappers: set[Key] = set()
    reviewed: set[Key] = set()
    sources: Counter[str] = Counter()
    for entry in manual:
        reviewed.update(instance_keys(entry))
    for raw in automatic:
        symbol = raw["symbol"]
        key = symbol["build_context_id"], symbol["usr"]
        if key not in summaries or key in reviewed:
            continue
        proof = raw["verification"]
        kind = proof.get("discovery_origin", "native_wrapper")
        sources[kind] += 1
        (adopted if kind == "independent_protocol" else wrappers).add(key)
        protocol = raw.get("protocol") or {}
        resource = raw.get("resource_family") or raw["role"]
        group_key = key[0], resource
        if group_key not in inventory:
            record = proof.get("domain_record_usr")
            inventory[group_key] = {
                "build_context_id": key[0],
                "resource_family": resource,
                "protocol": protocol.get("family") or protocol.get("kind") or resource,
                "record": record,
                "interfaces": [],
            }
            if record:
                by_record[key[0], record].append(inventory[group_key])
        operation = protocol.get("operation") or raw["role"]
        if proof.get("domain_record_usr"):
            operation = {"allocator": "borrow", "deallocator": "return_to_pool"}.get(
                operation, operation
            )
        inventory[group_key]["interfaces"].append(
            {
                "name": symbol["name"],
                "usr": key[1],
                "file": summaries[key]["file"],
                "line": summaries[key]["line"],
                "operation": operation,
                "origin": kind,
                "carrier": raw.get("carrier"),
                "domain": raw.get("resource_domain"),
                "conditions": raw.get("effect_cases"),
                "protocol": protocol,
                "pairs": [p["name"] for p in raw.get("pairs", [])],
                "proof": proof.get("checker"),
                "evidence": raw.get("evidence", []),
            }
        )
    weak: list[Row] = []
    related_keys = {
        (v["build_context_id"], v["usr"])
        for g in (catalog.groups if catalog else [])
        for api in g["interfaces"]
        for v in api["variants"]
    }
    optional_by_key = defaultdict(list)
    for row in optional:
        keys = instance_keys(row)
        selector = row.get("selector") or {}
        if selector.get("kind") != "function" or not keys.intersection(summaries):
            weak.append(
                {
                    "name": selector.get("name"),
                    "file": selector.get("file"),
                    "usr": selector.get("usr"),
                    "reason": "unverified_interface",
                    "proposals": [row],
                }
            )
            continue
        for key in keys:
            optional_by_key[key].append(row)
    for key, summary in summaries.items():
        unit = units.get(key, {})
        status = unit.get("status", "no_resolved_root_path")
        summary["selection_reason"] = unit.get("selection_reason") or status
        if key in adopted or key in wrappers or key in reviewed:
            continue
        if key in related_keys:
            if not unit.get("selection_reason"):
                summary["selection_reason"] = "related_interface"
            continue
        related = False
        for record in set(summary["records"]) - {None, ""}:
            for group in by_record.get((key[0], record), []):
                name = summary["name"]
                if not summary["writes"] and summary["returns"] and summary["reads"]:
                    action = "query"
                elif (
                    re.search(r"(?:^|_)(?:init|destroy|reset|fini)$", name)
                    and summary["changed_parameters"]
                ):
                    action = name.rsplit("_", 1)[-1]
                else:
                    continue
                related = True
                group["interfaces"].append(
                    {
                        "name": name,
                        "usr": key[1],
                        "operation": action,
                        "origin": "informational",
                        "file": summary["file"],
                        "line": summary["line"],
                        "pairs": [],
                        "evidence": {"reads": summary["reads"], "writes": summary["writes"]},
                    }
                )
        if (
            key in optional_by_key
            or status
            in {
                "client_unavailable",
                "error",
                "partial",
                "packet_budget_exceeded",
                "no_contract",
                "proposed",
            }
            or (
                not related
                and status not in {"non_resource_operation", "reviewed_interface"}
                and (
                    summary.get("name_hint", _HINT.search(summary["name"]))
                    or status == "internal_root_use"
                    or (summary["resource_hint"] and summary.get("action") in {"get", "put"})
                )
            )
        ):
            reason = summary["selection_reason"]
            if reason == "no_resolved_root_path":
                reason = "name_only" if key not in optional_by_key else "unverified_interface"
                summary["selection_reason"] = reason
            weak.append(
                {
                    "name": summary["name"],
                    "file": summary["file"],
                    "line": summary["line"],
                    "build_context_id": key[0],
                    "usr": key[1],
                    "reason": reason,
                    "detail": unit.get("reason", ""),
                    "status": status,
                    "suggestion": unit.get("resource_proposal"),
                    "usage_pairs": summary["usage_pairs"],
                    "proposals": optional_by_key[key],
                }
            )
    verified = list(inventory.values())
    recommended: list[Row] = []
    if catalog:
        verified = verified_directory(verified, summaries)
        recommended, unverified = directory_results(catalog, reviewed)
        folded: dict[str, Row] = {}
        for number, clue in enumerate(weak):
            s = summaries.get((clue.get("build_context_id", ""), clue.get("usr", "")), {})
            identity = s.get("definition_id") or f"other-{number}"
            if identity not in folded:
                folded[identity] = clue
            if s:
                folded[identity].setdefault("variants", []).append(
                    {"build_context_id": s["build_context_id"], "usr": s["usr"]}
                )
        weak = [*unverified, *folded.values()]
    all_groups = verified + recommended
    users = {u for g in all_groups for u in g.pop("caller_ids", [])}
    paired = {u for g in all_groups for u in g.pop("paired_ids", [])}
    files = {f for g in all_groups for f in g.pop("caller_files", [])}
    for card in weak:
        card.pop("caller_ids", None)
        card.pop("paired_ids", None)
        card.pop("caller_files", None)
    return {
        "resource_summary": {
            "functions": len(summaries),
            "families": len(all_groups),
            "verified_families": len(verified),
            "recommended": sum(
                len(g["primary_pairs"]) + len(g["other_pairs"]) for g in recommended
            ),
            "recommended_families": len(recommended),
            "caller_coverage": len(users),
            "paired_caller_coverage": len(paired),
            "file_coverage": len(files),
            "module_coverage": len({Path(f).parent for f in files}),
            "group_sources": dict(
                Counter(
                    g["resource_family"].partition(":")[0]
                    for g in (catalog.groups if catalog else [])
                )
            ),
            "candidate_functions": audit.get("candidate_functions", 0),
            "candidate_groups": audit.get("resource_group_count", 0),
            "model_groups": audit.get("model_groups", 0),
            "group_tasks": audit.get("group_task_count", 0),
            "group_cache_hits": audit.get("group_cache_hits", 0),
            "group_requests": audit.get("group_requests", 0),
            **{
                k: audit.get(k, 0)
                for k in (
                    "prompt_tokens",
                    "completion_tokens",
                    "total_tokens",
                    "cached_prompt_tokens",
                )
            },
            "adopted": len(adopted),
            "wrappers": len(wrappers),
            "disputed": len(conflicts),
            "optional": len(weak),
            "sources": dict(sources),
            "llm_processed": sum(not r.get("cache_hit") for r in audit.get("responses", [])),
            "cache_hits": audit.get("cache_hits", 0),
            "requests": audit.get("requests", 0),
            "selection_reasons": dict(Counter(s["selection_reason"] for s in summaries.values())),
        },
        "resource_groups": verified,
        "recommended_groups": recommended,
        "optional_clues": weak,
        "review_conflicts": conflicts,
        "behaviour_summaries": list(summaries.values()),
    }
