"""Native receipts and publication for source-verified resource protocols."""

from pathlib import PurePath
from typing import Any, Mapping

from .build_scope import context_build_id, context_symbol_usr, source_scope_problem


def single_slot_body(context: Mapping[str, Any], reasons: list[str]) -> dict[str, Any] | None:
    scope_problem = source_scope_problem(context)
    if scope_problem or PurePath(str(context.get("file_path") or "")).suffix != ".c":
        reasons.append(scope_problem or "not_c_source")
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
