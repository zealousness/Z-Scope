"""Bounded C pool effects checked against source and current native facts.

The slot has logical acquire/return obligations, never heap-free semantics.
Release guards refer to caller state before the call. Unknown membership or
availability cannot discharge an obligation, even for a compatible API pair.
"""

from __future__ import annotations

from dataclasses import asdict
import re
from typing import Any, Mapping

from .build_scope import context_build_id
from .resource_protocols import (
    observed_macro_constants,
    protocol_event_tokens,
    supported_protocol_event,
    protocol_log,
    protocol_matches,
    single_slot_body,
)
from .contract_conditions import compare, conjunction, negate
from .contracts import (
    ApiContract,
    CONTRACT_COMPILER_VERSION,
    ObjectBinding,
    SymbolIdentity,
    code_tokens,
    digest,
)


def verify_single_slot_pool(
    raw: Mapping[str, Any], context: Mapping[str, Any], *, reasons: list[str] | None = None
) -> dict[str, Any] | None:
    from .contract_compiler import closing, parameter_names, parameter_opening, split_tokens

    proposal = raw.get("protocol")
    if not isinstance(proposal, dict) or proposal.get("kind") != "single_slot_pool":
        return None
    reasons = [] if reasons is None else reasons
    body = single_slot_body(context, reasons)
    if body is None:
        return None
    name = str(context.get("func_name") or "")
    events = [e for e in body.get("events", ()) if not protocol_log(e)]
    constants = observed_macro_constants(body)
    if not events or any(
        not event.get("event_id")
        or event.get("event_kind") in {"call", "implicit_release", "compound_assignment"}
        or not supported_protocol_event(event, constants)
        for event in events
    ):
        return None
    contract = ApiContract.from_row({"contract": dict(raw), "symbol_name": name})
    if not contract or contract.role not in {"allocator", "deallocator"}:
        return None
    return_status = proposal.get("return_status", False)
    if not isinstance(return_status, bool) or (
        return_status
        and (
            contract.role != "deallocator"
            or body.get("return_value_kind") != "integer"
            or body.get("return_integer_bits") != 32
        )
    ):
        return None
    domain, carrier = contract.resource_domain, contract.carrier
    if not domain or domain.kind != "argument" or domain.member_path or domain.address_of:
        return None
    parameters = parameter_names(context)
    index = domain.argument_index
    if index is None or not 0 <= index < len(parameters):
        return None
    native_parameters = body.get("parameters") or []
    pool_parameters = [p for p in native_parameters if p.get("index") == index]
    if (
        len(pool_parameters) != 1
        or pool_parameters[0].get("pointee_record_kind") != "struct"
        or not pool_parameters[0].get("pointee_record_usr")
    ):
        return None
    paths = {
        key: str(proposal.get(key) or "")
        for key in ("slot_path", "live_path", "generation_path", "invalid_return_path")
    }
    if not all(re.fullmatch(r"->[A-Za-z_]\w*", paths[key]) for key in ("slot_path", "live_path")):
        return None
    if paths["slot_path"] == paths["live_path"]:
        return None
    for key in ("generation_path", "invalid_return_path"):
        path = paths[key]
        pattern = (
            r"->[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?" if key == "generation_path" else r"->[A-Za-z_]\w*"
        )
        if path and (
            not re.fullmatch(pattern, path) or path in {paths["slot_path"], paths["live_path"]}
        ):
            return None
    tokens = code_tokens(str(context.get("code") or ""))
    try:
        opening = parameter_opening(tokens, name)
        if opening < 0:
            return None
        end = closing(tokens, opening)
        declarations = split_tokens(tokens[opening + 1 : end])
        declaration = declarations[index]
        if declaration.count("*") != 1 or declaration[-1] != parameters[index]:
            return None
    except (ValueError, IndexError):
        return None
    pool = parameters[index]
    slot, live = pool + paths["slot_path"], pool + paths["live_path"]
    actions: list[dict[str, Any]]
    increments: list[str] = []
    if contract.role == "allocator":
        if carrier != ObjectBinding("return"):
            return None
        increment = pool + paths["generation_path"] + "++" if paths["generation_path"] else ""
        null_return = next(
            (
                event
                for event in events
                if event.get("event_kind") == "return"
                and event.get("null_pointer_constant") is True
            ),
            None,
        )
        if not null_return:
            return None
        null = "".join(protocol_event_tokens(null_return, constants)[1:])
        expected_returns = {"return" + null, "return&" + slot}
        if not any(
            protocol_matches(
                context,
                f"{{ if ({guard}) return {null}; {live} = 1; "
                + (increment + ";" if increment else "")
                + f"return &{slot}; }}",
                failure_returns=(null,),
            )
            for guard in (live, live + "!=0")
        ):
            reasons.append("unsupported_pool_acquire_implementation")
            return None
        assignment = live + "=1"
        applied = compare({"kind": "return"}, "!=", None)
        actions = [
            {
                "kind": "acquire_pool_slot",
                "object": asdict(carrier),
                "new": asdict(
                    ObjectBinding("argument", index, paths["slot_path"], address_of=True)
                ),
            }
        ]
        if increment:
            increments.append(increment)
            actions.append(
                {
                    "kind": "advance_generation",
                    "object": asdict(ObjectBinding("argument", index, paths["generation_path"])),
                }
            )
    else:
        node_index = carrier.argument_index
        if (
            carrier.kind != "argument"
            or carrier.member_path
            or carrier.address_of
            or node_index is None
            or not 0 <= node_index < len(parameters)
            or node_index == index
        ):
            return None
        if declarations[node_index].count("*") != 1:
            return None
        node = parameters[node_index]
        invalid = (
            pool + paths["invalid_return_path"] + "++;" if paths["invalid_return_path"] else ""
        )
        mismatch, idle = node + "!=&" + slot, "!" + live
        failure_return = "return 0" if return_status else "return"
        failure = invalid + failure_return + ";"
        branches = ["{" + failure + "}"]
        if not invalid:
            branches.append(failure)
        tail = live + "=0;" + ("return 1;}" if return_status else "}")
        if not any(
            protocol_matches(
                context,
                "{if(" + guard + ")" + branch + tail,
                failure_returns=("0" if return_status else "",),
            )
            for guard in (mismatch + "||" + idle, idle + "||" + mismatch)
            for branch in branches
        ):
            reasons.append("unsupported_pool_return_implementation")
            return None
        expected_returns = {"return0", "return1"} if return_status else {"return"}
        assignment = live + "=0"
        if invalid:
            increments.append(invalid[:-1])
        membership = {
            "op": "compare",
            "left": {"kind": "argument", "index": node_index},
            "operator": "==",
            "right": {
                "kind": "argument",
                "index": index,
                "member_path": paths["slot_path"],
                "address_of": True,
            },
        }
        applied = conjunction(
            [
                membership,
                compare(
                    {"kind": "argument", "index": index, "member_path": paths["live_path"]}, "!=", 0
                ),
            ]
        )
        actions = [{"kind": "release_pool_slot", "object": asdict(carrier)}]
    by_kind: dict[str, list[str]] = {}
    for event in events:
        by_kind.setdefault(str(event.get("event_kind")), []).append(
            "".join(protocol_event_tokens(event, constants))
        )
    from .contract_compiler import unparen

    def canonical_event(expression):
        words = code_tokens(expression)
        if words[:1] in (["++"], ["--"]):
            return "".join(words[1:] + words[:1])
        if expression.startswith("return"):
            return "return" + "".join(unparen(code_tokens(expression[6:])))
        return expression

    if (
        by_kind.get("assignment") != [assignment]
        or sorted(map(canonical_event, by_kind.get("increment_decrement", [])))
        != sorted(increments)
        or set(map(canonical_event, by_kind.get("return", []))) != expected_returns
    ):
        return None
    identity = {
        "pool_type_usr": pool_parameters[0]["pointee_record_usr"],
        "slot_path": paths["slot_path"],
        "live_path": paths["live_path"],
    }
    return {
        "symbol": asdict(
            SymbolIdentity.from_value(
                {},
                name=name,
                file_path=context.get("file_path"),
                signature=context.get("signature"),
                build_context_id=context_build_id(context),
                # The verified native owner identity of the checked body;
                # consumers can pin this exact symbol and reject publications
                # whose USR was blanked or forged.
                usr=body["owner"]["usr"],
            )
        ),
        "role": contract.role,
        "carrier": asdict(carrier),
        "resource_domain": asdict(domain),
        "resource_family": "pool:" + digest(identity),
        "protocol": {
            "kind": "standard_api_effects",
            "family": "single_slot_pool",
            "pool_identity": identity,
            "pool_type": " ".join(declaration[:-1]),
            "storage": "embedded_slot",
            "generation_uniqueness": "unproven",
            **({"return_status": {"success": 1, "failure": 0}} if return_status else {}),
            "transitions": [{"when": applied, "actions": actions}],
        },
        "preconditions": {"op": "true"},
        "effect_cases": [
            {"when": applied, "effect": "applies"},
            {"when": negate(applied), "effect": "no_effect"},
        ],
        "conditions": [],
        "pairs": [],
        "proposed_pairs": [asdict(pair) for pair in contract.pairs],
        "source": "inferred:semantic_modeling",
        "evidence": [
            {"event_id": event["event_id"], "operation": event["event_kind"]}
            for event in events
            if event["event_kind"] in {"assignment", "increment_decrement", "return"}
        ],
        "verification": {
            "method": "source_protocol",
            "compiler_version": CONTRACT_COMPILER_VERSION,
            "source_hash": digest(tokens),
            "effect_strength": "must_under_guard",
            "proof_authority": False,
        },
    }
