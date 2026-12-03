"""Verify bounded retained-reference effects without inventing ownership rules.

A stored pointer proves retention, not who must eventually release its resource.
Discovery supplies the proposed carrier and slot; current native facts and the
complete implementation must independently agree before effects are published.
"""

from __future__ import annotations

from dataclasses import asdict
import re
from typing import Any, Mapping

from .build_scope import context_build_id
from .resource_protocols import single_slot_body
from .resource_protocols import verify_resource_protocol as verify_resource_protocol
from .contract_conditions import compare
from .contracts import (
    ApiContract,
    CONTRACT_COMPILER_VERSION,
    ObjectBinding,
    SymbolIdentity,
    code_tokens,
    digest,
)


def verify_retention_contract(
    raw: Mapping[str, Any], context: Mapping[str, Any], *, reasons: list[str] | None = None
) -> dict[str, Any] | None:
    from .contract_compiler import closing, parameter_names, parameter_opening, split_tokens

    protocol = raw.get("protocol")
    if not isinstance(protocol, dict) or protocol.get("kind") != "single_slot_retention":
        return None
    reasons = [] if reasons is None else reasons
    body = single_slot_body(context, reasons)
    if body is None:
        return None
    name = str(context.get("func_name") or "")
    events = body.get("events") or []
    if not events or any(
        event.get("contains_macro") is not False or event.get("event_kind") == "call"
        for event in events
    ):
        return None
    contract = ApiContract.from_row({"contract": dict(raw), "symbol_name": name})
    if not contract or contract.role not in {"reference_retention", "ownership_transfer"}:
        return None
    carrier, domain = contract.carrier, contract.resource_domain
    if not domain or any(
        binding.kind != "argument" or binding.member_path or binding.address_of
        for binding in (carrier, domain)
    ):
        return None
    parameters = parameter_names(context)
    if any(
        binding.argument_index is None or not 0 <= binding.argument_index < len(parameters)
        for binding in (carrier, domain)
    ):
        return None
    if carrier.argument_index == domain.argument_index:
        return None
    receivers = [p for p in body.get("parameters", []) if p.get("index") == domain.argument_index]
    if (
        len(receivers) != 1
        or receivers[0].get("pointee_record_kind") != "struct"
        or not receivers[0].get("pointee_record_usr")
    ):
        reasons.append("retention_receiver_not_verified_struct")
        return None
    bits = body.get("return_integer_bits")
    unsigned = body.get("return_integer_unsigned")
    if (
        body.get("return_value_kind") != "integer"
        or not isinstance(bits, int)
        or not 32 <= bits <= 64
        or not isinstance(unsigned, bool)
    ):
        reasons.append("unsupported_retention_return_type")
        return None
    slot_path = str(protocol.get("slot_path") or "")
    if not re.fullmatch(r"->[A-Za-z_]\w*", slot_path):
        return None
    tokens = code_tokens(str(context.get("code") or ""))
    try:
        opening = parameter_opening(tokens, name)
        if opening < 0:
            return None
        end = closing(tokens, opening)
        declarations = split_tokens(tokens[opening + 1 : end])
        for binding in (carrier, domain):
            assert binding.argument_index is not None
            if declarations[binding.argument_index].count("*") != 1:
                return None
        implementation = "".join(tokens[end + 1 :])
        assert domain.argument_index is not None and carrier.argument_index is not None
        slot = parameters[domain.argument_index] + slot_path
        node = parameters[carrier.argument_index]
    except (ValueError, IndexError):
        return None
    # One conditional early return followed by a single pointer store and a
    # distinct success result. Unsupported control flow remains a proposal.
    pattern = (
        r"\{if\((?P<guard>[^(){};]+)\)(?:\{return(?P<braced>-?\d+);\}|return(?P<plain>-?\d+);)"
        + re.escape(slot + "=" + node + ";")
        + r"return(?P<success>-?\d+);\}"
    )
    match = re.fullmatch(pattern, implementation)
    if not match:
        reasons.append("unsupported_retention_implementation")
        return None
    guard = match["guard"]
    allowed_guards = {slot}
    for parameter in parameters:
        if parameter not in {parameters[domain.argument_index], node}:
            allowed_guards.update({parameter + "||" + slot, slot + "||" + parameter})
    statuses = (match["braced"] or match["plain"], match["success"])
    if any(len(value.lstrip("-")) > 20 for value in statuses):
        reasons.append("retention_status_requires_conversion")
        return None
    failure, success = map(int, statuses)
    lower, upper = (0, (1 << bits) - 1) if unsigned else (-(1 << (bits - 1)), (1 << (bits - 1)) - 1)
    if not all(lower <= value <= upper for value in (failure, success)):
        reasons.append("retention_status_requires_conversion")
        return None
    if guard not in allowed_guards or failure == success:
        reasons.append("unsupported_retention_guard_or_status")
        return None
    stores = [event for event in events if event.get("event_kind") == "assignment"]
    if (
        len(stores) != 1
        or not stores[0].get("event_id")
        or "".join(code_tokens(str(stores[0].get("expression") or ""))) != slot + "=" + node
    ):
        return None
    returns = {
        "".join(code_tokens(str(event.get("expression") or "")))
        for event in events
        if event.get("event_kind") == "return"
    }
    if returns != {"return" + str(failure), "return" + str(success)}:
        return None
    applied = compare({"kind": "return"}, "==", success)
    unchanged = compare({"kind": "return"}, "==", failure)
    slot_binding = ObjectBinding("argument", domain.argument_index, member_path=slot_path)
    return {
        "symbol": asdict(
            SymbolIdentity.from_value(
                {},
                name=name,
                file_path=context.get("file_path"),
                signature=context.get("signature"),
                build_context_id=context_build_id(context),
                # The verified native owner identity of the checked body;
                # consumers pin this exact symbol and reject publications
                # whose USR was blanked or forged.
                usr=body["owner"]["usr"],
            )
        ),
        "role": "reference_retention",
        "carrier": asdict(carrier),
        "resource_domain": asdict(domain),
        "resource_family": "retained_reference",
        "protocol": {
            "kind": "standard_api_effects",
            "family": "single_slot_retention",
            "slot_path": slot_path,
            "success_value": success,
            "release_responsibility": "unresolved",
            "transitions": [
                {
                    "when": applied,
                    "actions": [
                        {
                            "kind": "retain_reference",
                            "object": asdict(carrier),
                            "new": asdict(slot_binding),
                        }
                    ],
                },
                {
                    "when": unchanged,
                    "actions": [
                        {
                            "kind": "retention_unchanged",
                            "object": asdict(carrier),
                            "new": asdict(slot_binding),
                        }
                    ],
                },
            ],
        },
        "preconditions": {"op": "true"},
        "effect_cases": [
            {"when": applied, "effect": "applies"},
            {"when": unchanged, "effect": "no_effect"},
        ],
        "conditions": [],
        "pairs": [],
        "source": "inferred:semantic_modeling",
        "evidence": [{"event_id": stores[0].get("event_id"), "operation": "retain_reference"}],
        "verification": {
            "method": "source_protocol",
            "compiler_version": CONTRACT_COMPILER_VERSION,
            "source_hash": digest(tokens),
            "effect_strength": "must_under_guard",
            "proof_authority": False,
        },
    }
