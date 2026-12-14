"""Infer protocol selectors. Only the existing native checkers can prove an effect."""

from __future__ import annotations

import re
from collections import defaultdict, deque
from copy import deepcopy
from typing import Any, Iterator, Mapping

from .contracts import ApiContract, code_tokens, digest
from .pool_protocols import pool_pair_compatible
from .resource_protocols import single_slot_body, verify_resource_protocol

Row = dict[str, Any]
_FIELD = r"(->[A-Za-z_]\w*)"


def _handles(text: str, names: list[str]) -> Iterator[Row]:
    table = re.escape(names[0])
    if len(names) == 1:
        entries = re.findall(
            table
            + _FIELD
            + "="
            + table
            + _FIELD
            + ";"
            + table
            + _FIELD
            + r"=1;return([0-9]{1,10});",
            text,
        )
        if 2 <= len(entries) <= 4 and len({e[1] for e in entries}) == 1:
            yield {
                "kind": "bounded_handle_table",
                "operation": "open",
                "sequence_path": entries[0][1],
                "handle_slots": [
                    {"value": int(value), "object_path": obj, "live_path": live}
                    for obj, _, live, value in entries
                ],
            }
    if len(names) == 3:
        closed = re.findall(
            re.escape(names[1])
            + r"==([0-9]{1,10})&&"
            + table
            + _FIELD
            + r"\)\{"
            + table
            + r"\2=0;"
            + table
            + _FIELD
            + "=0;",
            text,
        )
        if 2 <= len(closed) <= 4:
            for failure in ("preserves", "consumes"):
                yield {
                    "kind": "bounded_handle_table",
                    "operation": "close",
                    "close_failure": failure,
                    "handle_slots": [
                        {"value": int(value), "object_path": obj, "live_path": live}
                        for value, live, obj in closed
                    ],
                }


def _selectors(body: Mapping[str, Any], text: str) -> Iterator[tuple[int, int | None, Row]]:
    parameters = body.get("parameters") or []
    names = [str(param.get("name") or "") for param in parameters]
    if not names or not all(names):
        return
    if body.get("return_value_kind") == "integer":
        for protocol in _handles(text, names):
            yield 0, None if protocol["operation"] == "open" else 1, protocol
    for index, param in enumerate(parameters):
        if not param.get("pointee_record_usr") or param.get("pointee_record_kind") != "struct":
            continue
        pool = re.escape(names[index])
        # A block returned by address or checked against the supplied pointer.
        address = re.search("&" + pool + _FIELD, text)
        writes = set(re.findall(pool + _FIELD + r"=(?!=)", text))
        if address and len(writes) == 1:
            slot = address[1]
            live = next(iter(writes))
            taking = "return&" + names[index] + slot in text
            step = re.search(pool + r"(->\w+(?:\.\w+)?)\+\+", text)
            spec: Row = {"kind": "single_slot_pool", "slot_path": slot, "live_path": live}
            if step:
                spec["generation_path" if taking else "invalid_return_path"] = step[1]
            if taking:
                yield index, None, spec
            else:
                spec["return_status"] = body.get("return_value_kind") == "integer"
                for pos in range(len(names)):
                    if pos != index:
                        yield index, pos, spec
        # Both list links must be visible. The verifier checks every branch.
        pop = re.search(pool + _FIELD + r"=(\w+)" + _FIELD + ";", text)
        if pop and "return" + pop[2] + ";" in text:
            yield index, None, {
                "kind": "intrusive_freelist",
                "head_path": pop[1],
                "link_path": pop[3],
            }
        push = re.search(r"(\w+)" + _FIELD + "=" + pool + _FIELD + ";" + pool + r"\3=\1;", text)
        if push and push[1] in names:
            yield index, names.index(push[1]), {
                "kind": "intrusive_freelist",
                "head_path": push[3],
                "link_path": push[2],
            }


def verified_resource(context: Mapping[str, Any]) -> Row | None:
    """No name dictionary, model score or inferred pairing is proof."""
    code = str(context.get("code") or "")
    if "->" not in code or "=" not in code:
        return None
    body = single_slot_body(context, [])
    if not body or (body.get("callable") or {}).get("has_attributes") is not False:
        return None
    declaration, _, source = code.partition("{")
    # A Clang canonical signature omits formal names. Parse their spelling
    # from this definition, but publish the original canonical identity.
    named = {**context, "signature": declaration}
    for domain, carrier, spec in _selectors(body, "".join(code_tokens(source))):
        proposal: Row = {
            "role": (
                "standard_operation"
                if "operation" in spec
                else ("allocator" if carrier is None else "deallocator")
            ),
            "carrier": (
                {"kind": "return"}
                if carrier is None
                else {
                    "kind": "argument",
                    "argument_index": carrier,
                }
            ),
            "resource_domain": {"kind": "argument", "argument_index": domain},
            "protocol": spec,
            "effect_cases": [{"when": {"op": "unknown"}, "effect": "applies"}],
        }
        raw = verify_resource_protocol(proposal, named)
        if not raw:
            continue
        record = body["parameters"][domain]["pointee_record_usr"]
        if spec["kind"] == "intrusive_freelist":
            # This verifier historically keyed on spelled types. Also bind
            # the native record and both field declarations, even for typedefs.
            fields = defaultdict(set)
            for event in body["events"]:
                for value in [*event.get("defs", []), *event.get("uses", [])]:
                    if value.get("value_kind") == "field" and value.get("usr"):
                        fields["->" + value["name"]].add(value["usr"])
            paths = [spec["head_path"], spec["link_path"]]
            if any(len(fields[path]) != 1 for path in paths):
                continue
            raw["protocol"]["pool_type_usr"] = record
            raw["protocol"]["field_usrs"] = [next(iter(fields[path])) for path in paths]
            raw["resource_family"] = "pool:" + digest(raw["protocol"])
        raw["symbol"]["signature"] = context.get("signature") or declaration
        raw["verification"].update(
            checker=spec["kind"] + ".v1",
            native_input_hash=digest(body),
            domain_record_usr=record,
            discovery_origin="independent_protocol",
        )
        return raw
    return None


def paired_resources(contexts: Mapping[str, Mapping[str, Any]], build: str) -> dict[str, Row]:
    families: dict[str, list[ApiContract]] = defaultdict(list)
    candidates: dict[str, Row] = {}
    for usr, context in contexts.items():
        row = verified_resource(context)
        if not row:
            continue
        contract = ApiContract.from_row({"contract": row})
        if (
            not contract
            or contract.symbol.usr != usr
            or not build
            or contract.symbol.build_context_id != build
            or not contract.effects_trusted
        ):
            continue
        families[contract.resource_family].append(contract)
        candidates[usr] = row
    result: dict[str, Row] = {}
    for family in families.values():
        for acquire in family:
            for release in family:
                handles = (
                    acquire.protocol.get("family")
                    == release.protocol.get("family")
                    == "bounded_handle_table"
                    and acquire.protocol.get("operation") == "open"
                    and release.protocol.get("operation") == "close"
                    and acquire.protocol.get("table_identity")
                    == release.protocol.get("table_identity")
                )
                if not handles and not pool_pair_compatible(acquire, release):
                    continue
                for item, peer in ((acquire, release), (release, acquire)):
                    row = candidates[item.symbol.usr]
                    other = candidates[peer.symbol.usr]
                    row["pairs"].append(other["symbol"].copy())
                    row["verification"].setdefault("protocol_peers", {})[peer.symbol.usr] = other[
                        "verification"
                    ]["native_input_hash"]
                    result[item.symbol.usr] = row
    return result


def transparent_resources(
    contexts: Mapping[str, Mapping[str, Any]],
    dependents: Mapping[str, set[str]],
    resources: dict[str, Row],
) -> None:
    """Propagate only identity calls. Never remap the domain or status predicate."""
    from .contract_review import proof_key

    todo = deque(sorted(resources))
    while todo:
        target = todo.popleft()
        base = resources[target]
        for usr in sorted(dependents.get(target, set())):
            if usr in resources:
                continue
            context = contexts[usr]
            body = single_slot_body(context, [])
            if (
                not body
                or body["owner"]["usr"] != usr
                or (body.get("callable") or {}).get("has_attributes") is not False
                or context.get("program_facts", {}).get("build_context_id")
                != base["symbol"]["build_context_id"]
            ):
                continue
            events = body["events"]
            if any(
                e.get("contains_macro")
                or e.get("event_kind") not in {"call", "return", "statement"}
                for e in events
            ):
                continue
            calls = [e for e in events if e.get("event_kind") == "call"]
            if not calls:
                continue
            callee = calls[0].get("callee") or {}
            signature = context.get("signature")
            params = [p.get("name") for p in body.get("parameters", [])]
            if (
                not signature
                or signature != callee.get("canonical_signature")
                or signature != base["symbol"]["signature"]
                or not all(params)
                or any(
                    (e.get("callee") or {}).get("usr") != target or e.get("arguments") != params
                    for e in calls
                )
            ):
                continue
            code = str(context["code"])
            direct = base["symbol"]["name"] + "(" + ",".join(params) + ");}"
            if not signature.startswith("void ("):
                direct = "return" + direct
            if "".join(code_tokens(code.partition("{")[2])) != direct:
                continue
            parsed = ApiContract.from_row({"contract": base})
            if not parsed or not parsed.effects_trusted:
                continue
            raw = deepcopy(base)
            raw["symbol"].update(usr=usr, name=context["func_name"], file_path=context["file_path"])
            raw["delegates"] = [{"symbol": base["symbol"].copy(), "transparent": True}]
            raw["evidence"] = [{"event_id": calls[0]["event_id"], "operation": "forward"}]
            proof = raw["verification"]
            proof.pop("protocol_peers", None)
            proof.update(
                method="source_composition",
                checker="native_resource_forwarder.v1",
                discovery_origin="protocol_wrapper",
                proof_dependencies=[proof_key(parsed)],
                source_hash=digest(code_tokens(code)),
                native_input_hash=digest(body),
            )
            resources[usr] = raw
            todo.append(usr)
