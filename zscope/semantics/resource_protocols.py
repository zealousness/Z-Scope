"""Native receipts and publication for source-verified resource protocols."""

import re
from typing import Any, Mapping

from .build_scope import context_build_id, context_symbol_usr, source_scope_problem


def observed_protocol_actions(
    context: Mapping[str, Any], code: str
) -> list[tuple[str, str]] | None:
    """Read writes, returns and calls together with their controlling predicates."""
    from .contract_compiler import read_source_facts, split_tokens, unparen
    from .contracts import ContractRegistry, code_tokens, digest

    actions: list[tuple[str, str]] = []
    bodies = (context.get("program_facts") or {}).get("functions") or []
    events = bodies[0].get("events", ()) if len(bodies) == 1 else ()
    logging = {tuple(code_tokens(e.get("expression") or "")) for e in events if protocol_log(e)}

    def observe(words, guard):
        if tuple(words) in logging:
            return
        if words[0] == "return":
            action = "return " + "".join(unparen(words[1:]))
        elif words[0] in {"++", "--"}:
            action = "".join(words[1:] + words[:1])
        else:
            parts = split_tokens(words, "=")
            if (
                len(parts) == 2
                and len(parts[0]) > 1
                and parts[0][0].isidentifier()
                and not {"volatile", "static", "extern", "_Atomic"}.intersection(parts[0])
                and all(t.isidentifier() or t == "*" for t in parts[0])
            ):
                # A pure local initializer is represented by its next reads.
                if all(t.isidentifier() or t.isdigit() or t in {".", "->"} for t in parts[1]):
                    return
            action = "".join(words)
        actions.append((digest(guard), action))

    facts = read_source_facts(
        dict(context, code=code), ContractRegistry(), observe_statement=observe
    )
    return actions if facts.complete else None


def observed_macro_constants(body: Mapping[str, Any]) -> dict[str, str]:
    constants: dict[str, set[str]] = {}

    def visit(value: Any) -> None:
        if isinstance(value, Mapping):
            name, number = value.get("macro_name"), value.get("constant")
            if number is None and value.get("null_pointer_constant") is True:
                number = "0"
            if name and number is not None:
                constants.setdefault(str(name), set()).add(str(number))
            for item in value.values():
                visit(item)
        elif isinstance(value, list):
            for item in value:
                visit(item)

    visit(body.get("memory_bounds") or {})
    return {name: next(iter(values)) for name, values in constants.items() if len(values) == 1}


def protocol_event_tokens(event: Mapping[str, Any], constants: Mapping[str, str]) -> list[str]:
    from .contracts import code_tokens

    return [constants.get(word, word) for word in code_tokens(str(event.get("expression") or ""))]


def supported_protocol_event(event: Mapping[str, Any], constants: Mapping[str, str]) -> bool:
    from .contracts import code_tokens

    if event.get("contains_macro") is False:
        return True
    if event.get("contains_macro") is not True:
        return False
    words = code_tokens(str(event.get("expression") or ""))
    if event.get("null_pointer_constant") is True and words in (["NULL"], ["return", "NULL"]):
        return True
    return bool(constants.keys() & set(words))


def protocol_log(event: Mapping[str, Any]) -> bool:
    """A system logging call with only literal text cannot modify protocol storage."""
    from .contracts import code_tokens

    callee = event.get("callee") or {}
    args = event.get("arguments") or []
    if (
        event.get("event_kind") != "call"
        or not callee.get("is_system_header")
        or callee.get("name") not in {"puts", "printf"}
        or len(args) != 1
    ):
        return False
    tokens = code_tokens(args[0])
    return len(tokens) == 1 and tokens[0].startswith('"') and "%" not in tokens[0]


def protocol_matches(
    context: Mapping[str, Any], expected_body: str, *, failure_returns: tuple[str, ...] = ()
) -> bool:
    from .contract_compiler import closing, parameter_opening
    from .contracts import code_tokens

    source = str(context.get("code") or "")
    tokens = code_tokens(source)
    opening = parameter_opening(tokens, str(context.get("func_name") or ""))
    if opening < 0:
        return False
    end = closing(tokens, opening) + 1
    header = " ".join(tokens[:end])
    bodies = (context.get("program_facts") or {}).get("functions") or []
    body = bodies[0] if len(bodies) == 1 else {}
    constants = observed_macro_constants(body)
    tokens = [constants.get(token, token) for token in tokens]
    # A null input that exits with the documented failure status changes no
    # protocol state. All writes and successful returns still need to match.
    from .contract_compiler import split_tokens, unparen

    pointer_params = {
        group[-1]
        for group in split_tokens(tokens[opening + 1 : end - 1])
        if "*" in group and group[-1].isidentifier()
    }
    cursor = end + 1
    while failure_returns and tokens[cursor : cursor + 2] == ["if", "("]:
        close = closing(tokens, cursor + 1)

        def is_null_test(words: list[str]) -> bool:
            words = unparen(words)
            for operator in ("||", "&&"):
                parts = split_tokens(words, operator)
                if len(parts) > 1:
                    return all(is_null_test(part) for part in parts)
            for param in pointer_params:
                if words[:1] == ["!"] and unparen(words[1:]) == [param]:
                    return True
                sides = split_tokens(words, "==")
                if len(sides) == 2:
                    left, right = ("".join(unparen(side)) for side in sides)
                    if (left == param and right in {"NULL", "nullptr", "0"}) or (
                        right == param and left in {"NULL", "nullptr", "0"}
                    ):
                        return True
            return False

        if not is_null_test(tokens[cursor + 2 : close]):
            break
        start = close + 1
        braced = tokens[start : start + 1] == ["{"]
        start += int(braced)
        if tokens[start : start + 1] != ["return"] or ";" not in tokens[start + 1 :]:
            break
        stop = tokens.index(";", start + 1)
        if "".join(unparen(tokens[start + 1 : stop])) not in {
            constants.get(value, value) for value in failure_returns
        }:
            break
        if braced and tokens[stop + 1 : stop + 2] != ["}"]:
            break
        cursor = stop + 1 + int(braced)
    source = " ".join(tokens[: end + 1] + tokens[cursor:])
    expected = observed_protocol_actions(context, header + " " + expected_body)
    actual = observed_protocol_actions(context, source)
    return expected is not None and actual == expected


def single_slot_body(context: Mapping[str, Any], reasons: list[str]) -> dict[str, Any] | None:
    scope_problem = source_scope_problem(context)
    if scope_problem:
        reasons.append(scope_problem)
        return None
    facts = context.get("program_facts") or {}
    bodies = facts.get("functions") or []
    if not facts.get("complete") or not context_build_id(context) or len(bodies) != 1:
        reasons.append("incomplete_protocol_body")
        return None
    body = bodies[0]
    if not isinstance(body, dict):
        reasons.append("incomplete_protocol_body")
        return None
    owner = body.get("owner") or {}
    if (
        not body.get("complete")
        or body.get("fact_version") != "zscope.program-events.v7"
        or body.get("resource_protocol_facts_version") != "zscope.resource-protocol-facts.v1"
        or owner.get("name") != context.get("func_name")
        or not owner.get("usr")
        or owner["usr"] != context_symbol_usr(context)
    ):
        reasons.append("missing_or_mismatched_protocol_receipt")
        return None
    return body


def verify_resource_protocol(
    raw: Mapping[str, Any], context: Mapping[str, Any], *, reasons: list[str] | None = None
) -> dict[str, Any] | None:
    from .handle_protocols import verify_handle_contract
    from .pool_protocols import verify_pool_contract
    from .refcount_protocols import verify_refcount_contract
    from .retention_protocols import verify_retention_contract
    from .single_slot_pool import verify_single_slot_pool

    reasons = [] if reasons is None else reasons
    protocol = raw.get("protocol")
    kind = protocol.get("kind") if isinstance(protocol, dict) else None
    if kind == "single_slot_pool":
        verified = verify_single_slot_pool(raw, context, reasons=reasons)
    elif kind == "single_slot_retention":
        verified = verify_retention_contract(raw, context, reasons=reasons)
    else:
        verified = (
            verify_pool_contract(raw, context)
            or verify_refcount_contract(raw, context)
            or verify_handle_contract(raw, context)
        )
    if verified is None:
        if not reasons:
            reasons.append("protocol_shape_or_native_evidence_unverified")
        return None
    symbol = verified["symbol"]
    owner_usr = context_symbol_usr(context)
    if symbol.get("usr") and symbol["usr"] != owner_usr:
        reasons.append("protocol_owner_usr_mismatch")
        return None
    if owner_usr and not symbol.get("usr"):
        verified = {**verified, "symbol": {**symbol, "usr": owner_usr}}
    return verified
