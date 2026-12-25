"""Candidate normalization and evidence-merge helpers."""

from __future__ import annotations

import json
import re
import uuid
from typing import Any, Dict, List, Mapping, Optional, Set, Tuple, cast

from ...common.issue_identity import (
    issue_build_context_id,
    issue_call_path_signature,
    issue_resource_signature,
    issue_sink_signature,
)


def _as_dict(value: Any) -> Dict[str, Any]:
    """Narrow untyped evidence payloads without copying their contents."""
    return cast(Dict[str, Any], value) if isinstance(value, dict) else {}


def clang_tooling_matcher_candidates_from_evidence(
    func_name: str,
    file_path: str,
    tooling_evidence: Dict[str, Any],
    *,
    allowed_skills: Optional[List[str]] = None,
    rule_policy: Optional[Any] = None,
    program_facts: Optional[Mapping[str, Any]] = None,
    contracts: Optional[Any] = None,
) -> List[Dict[str, Any]]:
    ast_dump = tooling_evidence.get("ast_dump") if isinstance(tooling_evidence, dict) else {}
    ast_summary = ast_dump.get("summary") if isinstance(ast_dump, dict) else {}
    target = ast_summary.get("target_function") if isinstance(ast_summary, dict) else {}
    facts = target.get("matcher_facts") if isinstance(target, dict) else []
    if not isinstance(facts, list):
        return []
    allowed = set(allowed_skills) if allowed_skills is not None else None
    issues: List[Dict[str, Any]] = []
    for fact in facts:
        if not isinstance(fact, dict):
            continue
        rule_id = str(fact.get("rule_id") or "")
        if program_facts and rule_id == "clang_ast_format_string_control":
            callee = str(fact.get("callee") or "")
            line = int(fact.get("line") or 0)
            calls = [e for e in program_facts.get("events", ()) if e.get("event_kind") == "call"
                     and e["location"]["line"] == line and e.get("callee", {}).get("name") == callee]
            if len(calls) == 1:
                slot = calls[0]["callee"].get("printf_format_slot")
                args = calls[0].get("arguments") or []
                if isinstance(slot, int) and 0 <= slot < len(args):
                    if closed_literal_forward(
                        program_facts, line, callee, slot, args[slot]
                    ) or variadic_format_forward(
                        program_facts, line, callee, slot, args[slot], contracts=contracts
                    ):
                        continue
                    fact = {**fact, "format_operand": args[slot]}
        if rule_policy is not None:
            effective = getattr(rule_policy, "effective", None)
            state_for = getattr(effective, "state_for", None)
            state = state_for(rule_id) if callable(state_for) else None
            if state is not None and str(getattr(state, "state", "")) != "enabled":
                continue
            if state is None and not callable(state_for) and not rule_policy.is_enabled(rule_id):
                continue
        defect_class = defect_class_from_clang_matcher_fact(fact)
        if not defect_class:
            continue
        if rule_policy is not None and state is not None:
            skill = str(rule_policy.descriptor(rule_id).skill)
        else:
            skill = skill_for_matcher_defect(defect_class)
        if allowed is not None and skill not in allowed:
            continue
        issues.append(
            clang_matcher_fact_to_candidate(
                func_name,
                file_path,
                fact,
                defect_class,
                tooling_evidence,
            )
        )
    return issues


def closed_literal_forward(
    program: Mapping[str, Any], line: int, callee: str, slot: int, expression: str,
) -> bool:
    bodies = program.get("functions") or []
    if not program.get("complete") or not program.get("build_context_id") or len(bodies) != 1:
        return False
    body = bodies[0]
    params = {
        p["usr"] for p in body.get("parameters", ())
        if p.get("usr") and p.get("all_direct_arguments_literal") is True
    }
    if not params or (body.get("incoming_calls") or {}).get("complete") is not True:
        return False
    calls = [
        event for event in body.get("events", ())
        if event.get("event_kind") == "call" and event["location"]["line"] == line
        and (event.get("callee") or {}).get("name") == callee
    ]
    return bool(calls) and all(
        0 <= slot < len(call.get("argument_objects", ()))
        and call["argument_objects"][slot].get("usr") in params
        and call["arguments"][slot] == expression
        and call["argument_objects"][slot].get("name") == expression
        for call in calls
    )


_VA_LIST_FORMAT_SINKS = frozenset(
    {
        "vprintf",
        "vfprintf",
        "vsprintf",
        "vsnprintf",
        "vdprintf",
        "vasprintf",
        "vsyslog",
        "vwprintf",
        "vfwprintf",
        "vswprintf",
        "_vsnprintf",
        "vsnprintf_s",
    }
)
_VA_START_CALLEES = frozenset({"va_start", "__builtin_va_start"})
_VA_COPY_CALLEES = frozenset({"va_copy", "__builtin_va_copy"})


def _event_pos(event: Mapping[str, Any]) -> Tuple[int, int]:
    loc = event.get("location") or {}
    return (int(loc.get("line") or 0), int(loc.get("offset") or 0))


def variadic_format_forward(
    program: Optional[Mapping[str, Any]],
    line: int,
    callee: str,
    slot: int,
    expression: str,
    *,
    contracts: Optional[Any] = None,
) -> bool:
    """Return True only when compiled current-build facts prove a ``v*printf``/``vsyslog``
    sink forwards an unmodified format parameter together with its paired ``va_list``
    (``va_start(ap, fmt)`` or a ``va_list`` parameter) inside a variadic or
    ``va_list``-forwarding wrapper whose enclosing function already carries a trusted
    caller-side ``format_sink`` contract at that exact format parameter index.

    Requiring the enclosing function's trusted ``format_sink`` contract guarantees that
    callers passing non-literal arguments to the wrapper are checked at call sites,
    while unmodeled wrappers whose callers are not checked keep their candidates.
    Without complete current-build compiler facts this returns False.
    """
    if callee not in _VA_LIST_FORMAT_SINKS or contracts is None:
        return False
    expr = str(expression or "").strip()
    if not re.fullmatch(r"[A-Za-z_]\w*", expr):
        return False
    bodies = (program or {}).get("functions") or []
    if (
        not program
        or not program.get("complete")
        or not program.get("build_context_id")
        or len(bodies) != 1
    ):
        return False
    body = bodies[0]
    if body.get("complete") is False:
        return False
    owner = body.get("owner") or {}
    callable_info = body.get("callable") or {}
    owner_name = str(owner.get("name") or callable_info.get("name") or "")
    owner_usr = str(owner.get("usr") or callable_info.get("usr") or "")
    if not owner_name or not owner_usr:
        return False
    signature = str(
        callable_info.get("canonical_signature") or callable_info.get("signature") or ""
    )
    find_for_call = getattr(contracts, "find_for_call", None)
    if not callable(find_for_call):
        return False
    wrapper_contracts = find_for_call(
        owner_name,
        usr=owner_usr,
        build_context_id=str(program.get("build_context_id") or ""),
    )
    delegated_slots = {
        c.carrier.argument_index
        for c in wrapper_contracts
        if getattr(c, "role", "") == "format_sink"
        and getattr(c, "effects_trusted", False)
        and getattr(c, "source", "") != "builtin_defaults"
        and getattr(getattr(c, "carrier", None), "kind", "") == "argument"
        and isinstance(getattr(getattr(c, "carrier", None), "argument_index", None), int)
    }
    if not delegated_slots:
        return False
    events = body.get("events") or ()
    calls = [
        event
        for event in events
        if event.get("event_kind") == "call"
        and (event.get("location") or {}).get("line") == line
        and (event.get("callee") or {}).get("name") == callee
    ]
    if not calls:
        return False
    params_by_usr = {
        p["usr"]: p for p in body.get("parameters", ()) if isinstance(p, dict) and p.get("usr")
    }
    if not params_by_usr:
        return False
    memory = body.get("memory_bounds") or {}
    modified_usrs: Set[str] = {
        str(a["target_usr"])
        for a in memory.get("assignments", ())
        if isinstance(a, dict) and a.get("target_usr")
    }
    for call_item in memory.get("calls", ()):
        if not isinstance(call_item, dict):
            continue
        for arg in call_item.get("arguments", ()):
            if isinstance(arg, dict) and arg.get("op") == "&" and arg.get("operand_usr"):
                modified_usrs.add(str(arg["operand_usr"]))
    for eff in memory.get("scalar_effects") or ():
        if isinstance(eff, dict) and eff.get("usr") and eff.get("kind") != "read":
            modified_usrs.add(str(eff["usr"]))
    for event in events:
        if event.get("assignment_target") == expr:
            # Conservative: any direct assignment to `expr` disqualifies forwarding.
            for p_usr, param in params_by_usr.items():
                if param.get("name") == expr:
                    modified_usrs.add(p_usr)
        for d in event.get("defs", ()):
            if isinstance(d, dict) and d.get("usr") in params_by_usr:
                modified_usrs.add(str(d["usr"]))

    is_variadic = "..." in signature
    has_va_list_sig = "va_list" in signature or "__va_list" in signature

    # Collect (va_usr -> list of (pos, fmt_usr)) from va_start and va_copy events.
    va_start_bindings: Dict[str, List[Tuple[Tuple[int, int], str]]] = {}
    va_copy_edges: List[Tuple[Tuple[int, int], str, str]] = []
    for event in events:
        if event.get("event_kind") != "call":
            continue
        cname = str((event.get("callee") or {}).get("name") or "")
        objs = list(event.get("argument_objects") or ())
        if len(objs) < 2:
            continue
        first_usr = str((objs[0] or {}).get("usr") or "")
        second_usr = str((objs[1] or {}).get("usr") or "")
        if not first_usr or not second_usr:
            continue
        pos = _event_pos(event)
        if cname in _VA_START_CALLEES:
            va_start_bindings.setdefault(first_usr, []).append((pos, second_usr))
        elif cname in _VA_COPY_CALLEES:
            va_copy_edges.append((pos, first_usr, second_usr))

    def _va_copied_from_param(va_usr: str, before_pos: Tuple[int, int], fmt_index: int) -> bool:
        seen: Set[str] = {va_usr}
        queue: List[Tuple[str, Tuple[int, int]]] = [(va_usr, before_pos)]
        while queue:
            cur_usr, limit = queue.pop()
            param = params_by_usr.get(cur_usr)
            if (
                param is not None
                and int(param.get("index", -1)) > fmt_index
                and cur_usr not in modified_usrs
                and (has_va_list_sig or "va_list" in str(param))
            ):
                return True
            for edge_pos, dst_usr, src_usr in va_copy_edges:
                if dst_usr == cur_usr and edge_pos < limit and src_usr not in seen:
                    seen.add(src_usr)
                    queue.append((src_usr, edge_pos))
        return False

    def _va_started_from_fmt(va_usr: str, fmt_usr: str, before_pos: Tuple[int, int]) -> bool:
        seen: Set[str] = {va_usr}
        queue: List[Tuple[str, Tuple[int, int]]] = [(va_usr, before_pos)]
        while queue:
            cur_usr, limit = queue.pop()
            for start_pos, bound_fmt in va_start_bindings.get(cur_usr, ()):
                if bound_fmt == fmt_usr and start_pos < limit:
                    return True
            for edge_pos, dst_usr, src_usr in va_copy_edges:
                if dst_usr == cur_usr and edge_pos < limit and src_usr not in seen:
                    seen.add(src_usr)
                    queue.append((src_usr, edge_pos))
        return False

    for call in calls:
        objs = list(call.get("argument_objects") or ())
        args = list(call.get("arguments") or ())
        if slot < 0 or slot + 1 >= len(objs) or slot >= len(args):
            return False
        fmt_obj = objs[slot] or {}
        va_obj = objs[slot + 1] or {}
        fmt_usr = str(fmt_obj.get("usr") or "")
        va_usr = str(va_obj.get("usr") or "")
        if (
            not fmt_usr
            or not va_usr
            or str(args[slot]).strip() != expr
            or fmt_obj.get("name") != expr
            or fmt_usr not in params_by_usr
            or fmt_usr in modified_usrs
        ):
            return False
        sink_pos = _event_pos(call)
        fmt_index = int(params_by_usr[fmt_usr].get("index", -1))
        if fmt_index not in delegated_slots:
            return False
        variadic_ok = is_variadic and _va_started_from_fmt(va_usr, fmt_usr, sink_pos)
        va_param_ok = _va_copied_from_param(va_usr, sink_pos, fmt_index)
        if not (variadic_ok or va_param_ok):
            return False
    return True


def clang_native_matcher_candidates_from_program_facts(
    func_name: str,
    file_path: str,
    program_facts: Mapping[str, Any],
    semantics: Any,
    *,
    allowed_skills: Optional[List[str]] = None,
    rule_policy: Optional[Any] = None,
    restrict_to_semantics: bool = False,
) -> List[Dict[str, Any]]:
    """Generate governed candidates from calls in one compiled function."""
    bodies = program_facts.get("functions") or []
    if len(bodies) != 1 or not program_facts.get("complete"):
        return []
    body = bodies[0]
    events = body.get("events") or []
    memory = body.get("memory_bounds") or {}
    typed_calls = {(c["location"]["offset"], c["callee_usr"]): c for c in memory.get("calls", ())}
    from .cpp_domains.native_memory import NativeMemoryFacts

    def argument_id(event, index):
        objects = event.get("argument_objects") or []
        if index >= len(objects):
            return ()
        obj = objects[index]
        key = (event.get("location", {}).get("offset"), (event.get("callee") or {}).get("usr"))
        typed_args = typed_calls.get(key, {}).get("arguments") or []
        if index < len(typed_args):
            return NativeMemoryFacts._object(typed_args[index])
        if (
            obj.get("usr")
            and obj.get("value_kind") != "field"
            and obj.get("identity_complete") is not False
        ):
            return (obj["usr"],)
        return ()

    by_block: Dict[int, List[Dict[str, Any]]] = {}
    successors: Dict[int, List[int]] = {}
    for edge in body.get("cfg_edges", ()):
        successors.setdefault(edge["from"], []).append(edge["to"])
    matcher_facts: List[Dict[str, Any]] = []
    releases = []
    acquires = {}
    model = NativeMemoryFacts(body) if memory.get("schema") and "cfg_entry" in body else None
    seen_calls = set()
    for event in events:
        block = event.get("block")
        if block is None:
            continue
        if event.get("event_kind") != "call":
            by_block.setdefault(block, []).append(event)
            continue
        callee = event.get("callee") or {}
        name, usr = callee.get("name"), callee.get("usr")
        loc = event["location"]
        key = (loc.get("offset"), usr)
        if not name or not usr or key in seen_calls:
            continue
        seen_calls.add(key)
        position = len(by_block.setdefault(block, []))
        by_block[block].append(event)
        args = event.get("arguments", [])
        contracts = [
            c
            for c in semantics.contracts.find_for_call(name, usr=usr)
            if c.effects_trusted
            and (c.source != "builtin_defaults" or callee.get("is_system_header"))
            and c.applicability(args, str(event.get("return_value") or ""), event)
            != "does_not_apply"
        ]
        typed = typed_calls.get(key, {})
        operands = typed.get("arguments", [])
        base = {
            "line": loc.get("line", 0),
            "call_offset": loc.get("offset"),
            "callee": name,
            "callee_usr": usr,
            "block": block,
            "event_id": event.get("event_id"),
            "argument_count": len(args),
        }
        roles = {c.role for c in contracts}
        for contract in contracts:
            slot = contract.carrier.argument_index
            objects = event.get("argument_objects") or []
            if contract.role == "deallocator" and slot is not None and slot < len(objects):
                obj = objects[slot]
                identity = argument_id(event, slot)
                if identity:
                    releases.append((block, position, identity, base, obj.get("name")))
        # A direct returned acquisition transfers the value to the caller.
        if (
            roles & {"allocator", "reallocator", "calloc"}
            and typed.get("context", {}).get("kind") != "return"
        ):
            acquires[key] = base
        if not typed:
            continue
        system = callee.get("is_system_header") and (not restrict_to_semantics or bool(roles))
        copy_sink = system and (
            not restrict_to_semantics or bool(roles & {"copy", "format_sink", "recv_source"})
        )
        sizes = memory.get("array_decls", {})
        if copy_sink and name in {"strcpy", "strcat", "sprintf", "gets"}:
            if name == "strcpy" and len(operands) == 2:
                capacity = sizes.get(operands[0].get("usr"), {}).get("byte_size")
                literal_size = operands[1].get("literal_bytes")
                if capacity is not None and literal_size is not None and literal_size <= capacity:
                    continue
            matcher_facts.append(
                {**base, "rule_id": "clang_ast_unbounded_copy_sink", "category": "bounds"}
            )
        if (copy_sink or "copy" in roles) and name in {"memcpy", "memmove", "strncpy", "snprintf"}:
            slot = 1 if name == "snprintf" else 2
            buffers = operands[:1] if name == "snprintf" else operands[:2]
            capacities = [
                sizes.get(arg.get("usr"), {}).get("byte_size", arg.get("literal_bytes"))
                for arg in buffers
            ]
            if (
                name == "strncpy"
                and len(buffers) == 2
                and buffers[1].get("literal_bytes") is not None
            ):
                capacities = capacities[:1]  # a terminated source is padded, not overread
            known = [n for n in capacities if n is not None]
            if model and model.copy_length_risk(typed, slot, min(known, default=None)):

                def operand_text(index: int) -> str:
                    if index < len(args) and isinstance(args[index], str) and args[index].strip():
                        return str(args[index]).strip()
                    operand = operands[index] if index < len(operands) else {}
                    return str(
                        operand.get("expr") or operand.get("text") or operand.get("name") or ""
                    )

                matcher_facts.append(
                    {
                        **base,
                        "rule_id": "clang_ast_copy_size_relation",
                        "category": "bounds",
                        "copy_destination": operand_text(0),
                        "copy_length": operand_text(slot),
                        "copy_length_slot": slot,
                    }
                )
        for role, descriptor in (
            (
                "format_sink",
                {"rule_id": "clang_ast_format_string_control", "category": "format_string"},
            ),
            (
                "command_sink",
                {"rule_id": "clang_ast_command_string_control", "category": "command_injection"},
            ),
        ):
            slots = {
                c.carrier.argument_index
                for c in contracts
                if c.role == role and c.carrier.kind == "argument"
            }
            if role == "format_sink" and system and isinstance(callee.get("printf_format_slot"), int):
                slots.add(callee["printf_format_slot"])
            if (
                system
                and role == "format_sink"
                and name in {"printf", "fprintf", "sprintf", "snprintf", "syslog"}
            ):
                slots.add({"printf": 0, "snprintf": 2}.get(name, 1))
            if (
                system
                and role == "command_sink"
                and name in {"system", "popen", "execl", "execlp", "execle", "execv", "execvp"}
            ):
                slots.add(0)
            for i in sorted(slot for slot in slots if slot is not None):
                if i >= len(operands) or operands[i].get("kind") == "StringLiteral":
                    continue
                if role == "format_sink" and i < len(args):
                    from ...semantics.call_operands import is_literal_string

                    if (
                        is_literal_string(args[i])
                        or closed_literal_forward(program_facts, loc["line"], name, i, args[i])
                        or variadic_format_forward(
                            program_facts,
                            loc["line"],
                            name,
                            i,
                            args[i],
                            contracts=semantics.contracts,
                        )
                    ):
                        continue
                    matcher_facts.append({**base, **descriptor, "format_operand": args[i]})
                else:
                    matcher_facts.append({**base, **descriptor})
                break
    if model and acquires:
        for kind, origin, _ in model.closed_memory_witnesses():
            acquire = acquires.get(
                (origin["location"]["offset"], (origin.get("callee") or {}).get("usr"))
            )
            if kind == "exit_leak" and acquire:
                matcher_facts.append(
                    {
                        **acquire,
                        "rule_id": "clang_ast_resource_balance_summary",
                        "resource_usr": origin["subject_usr"],
                        "acquire_call_count": 1,
                        "release_call_count": 0,
                    }
                )
    release_sites = {(b, pos, uid) for b, pos, uid, _, _ in releases}
    for block, pos, uid, release, symbol in releases:
        work = [(block, pos + 1)]
        visited = set()
        while work:
            b, start = work.pop()
            if (b, start) in visited:
                continue
            visited.add((b, start))
            for j, event in enumerate(by_block.get(b, [])[start:], start):
                if event.get("event_kind") == "call":
                    objects = event.get("argument_objects") or []
                    repeated = (b, j, uid) in release_sites
                    used = any(argument_id(event, i) == uid for i in range(len(objects)))
                    if repeated or used:
                        location = event["location"]
                        fact = {
                            **release,
                            "line": location["line"],
                            "resource_usr": uid[-1],
                            "resource_path": list(uid),
                            "resource_symbol": symbol,
                            "callee": event["callee"].get("name"),
                            "first_release_line": release["line"],
                            "first_event_id": release["event_id"],
                            "second_event_id": event.get("event_id"),
                        }
                        if repeated:
                            matcher_facts.append(
                                {
                                    **fact,
                                    "rule_id": "clang_ast_same_argument_released_twice",
                                    "category": "double_free",
                                    "second_release_line": location["line"],
                                }
                            )
                        else:
                            matcher_facts.append(
                                {
                                    **fact,
                                    "rule_id": "clang_ast_release_then_call_argument_use",
                                    "category": "use_after_free",
                                    "use_line": location["line"],
                                }
                            )
                        break
                if any(d.get("usr") in uid for d in event.get("defs", ())):
                    break
            else:
                work.extend((dest, 0) for dest in successors.get(b, ()))

    if not matcher_facts:
        return []
    first_line = min(int(fact.get("line") or 0) for fact in matcher_facts)
    evidence = {
        "schema": "zscope.clang-native-matcher-evidence.v1",
        "status": "current",
        "execution_enabled": True,
        "compile_command_found": True,
        "range": {"start_line": first_line},
        "ast_dump": {
            "summary": {
                "target_function": {
                    "name": func_name,
                    "line": first_line,
                    "matcher_facts": matcher_facts,
                }
            }
        },
        "cfg_dump": {"summary": {"parse_ok": True}},
    }
    issues = clang_tooling_matcher_candidates_from_evidence(
        func_name,
        file_path,
        evidence,
        allowed_skills=allowed_skills,
        rule_policy=rule_policy,
    )
    build_context_id = str(program_facts.get("build_context_id") or "")
    for issue in issues:
        issue["candidate_source"] = "clang_native_fact"
        issue["finding_kind"] = "clang_native_fact_candidate"
        issue["evidence_checker"] = "clang_native_fact_checker"
        issue["candidate_priority_group"] = "semantic_suspicious_point"
        issue["validation_budget_class"] = "exact"
        issue["validation_required"] = True
        issue["must_validate"] = True
        issue["confidence"] = 0.82
        issue["rule_confidence"] = 0.82
        pack = _as_dict(issue.get("evidence_pack"))
        if build_context_id:
            issue["build_context_id"] = build_context_id
            pack["build_context_id"] = build_context_id
        pack["candidate_source"] = "clang_native_fact"
        pack["checker"] = "clang_native_fact_checker"
        pack["candidate_priority_group"] = "semantic_suspicious_point"
        pack["validation_budget_class"] = "exact"
        pack["validation_required"] = True
        pack["rule_confidence"] = 0.82
        pack["native_matcher_evidence"] = evidence
        path = _as_dict(pack.get("path"))
        path["backend"] = "current native AST call/object identities"
        path["complete_in_function"] = False
    return issues


def defect_class_from_clang_matcher_fact(fact: Dict[str, Any]) -> str:
    rule = str(fact.get("rule_id") or "")
    category = str(fact.get("category") or "")
    if rule == "clang_ast_resource_balance_summary":
        acquires = int(fact.get("acquire_call_count") or 0)
        releases = int(fact.get("release_call_count") or 0)
        return "memory_leak" if acquires > releases else ""
    if category in {"double_free", "use_after_free"}:
        return category
    if category in {"bounds", "format_string", "command_injection"}:
        return category
    return ""


def skill_for_matcher_defect(defect_class: str) -> str:
    return {
        "bounds": "bounds_and_integer",
        "format_string": "string_and_format",
        "command_injection": "string_and_format",
        "memory_leak": "resource_lifecycle",
        "double_free": "temporal_memory",
        "use_after_free": "temporal_memory",
    }.get(defect_class, "resource_lifecycle")


def clang_matcher_fact_to_candidate(
    func_name: str,
    file_path: str,
    fact: Dict[str, Any],
    defect_class: str,
    tooling_evidence: Dict[str, Any],
) -> Dict[str, Any]:
    rule = str(fact.get("rule_id") or "clang_ast_matcher_fact")
    line = int(fact.get("line") or 0)
    if not line:
        line = int(
            (
                (tooling_evidence.get("range") or {}) if isinstance(tooling_evidence, dict) else {}
            ).get("start_line")
            or 0
        )
    callee = str(fact.get("callee") or fact.get("resource_symbol") or rule)
    candidate_id = f"CLANG_AST_MATCHER_{defect_class.upper()}_{func_name}_{line}_{uuid.uuid5(uuid.NAMESPACE_URL, rule + callee).hex[:8]}"
    location = f"{file_path}:{line}" if file_path else f"{func_name}:{line}"
    sink = callee
    source = str(fact.get("format_operand") or callee)
    if rule == "clang_ast_copy_size_relation":
        length = fact.get("copy_length")
        destination = fact.get("copy_destination")
        source = length or callee
        if length and destination:
            arguments = (
                f"{destination}, {length}, ..."
                if fact.get("copy_length_slot") == 1
                else f"{destination}, ..., {length}"
            )
            sink = f"{callee}({arguments})"
    positive = [
        f"Clang AST matcher fact `{rule}` matched `{callee}` in `{func_name}` at {location}",
    ]
    if rule == "clang_ast_resource_balance_summary":
        positive.append(
            f"Resource balance summary: acquire={fact.get('acquire_call_count', 0)}, "
            f"release={fact.get('release_call_count', 0)}"
        )
    if fact.get("resource_symbol"):
        positive.append(f"Resource symbol involved: `{fact.get('resource_symbol')}`")
    negative = [
        "AST matcher evidence is syntactic; Validator must confirm data/control feasibility and semantic ownership.",
    ]
    evidence = {
        "candidate_id": candidate_id,
        "candidate_source": "clang_ast_matcher",
        "checker": "clang_ast_matcher_checker",
        "defect_class": defect_class,
        "rule": rule,
        "source": {"expression": source, "file": file_path, "line": line},
        "sink": {"operation": sink, "file": file_path, "line": line},
        "path": {
            "function": func_name,
            "backend": "Clang AST matcher facts",
            "complete_in_function": False,
            "path_constraints": [
                "AST matcher fact is path-insensitive",
                "validator must check guards, ownership transfer, aliases, and reachability",
            ],
        },
        "clang_matcher_fact": fact,
        "clang_tooling": compact_clang_tooling_evidence(tooling_evidence),
        "positive_evidence": positive,
        "negative_evidence": negative,
        "evidence_refs": [],
    }
    return {
        "id": candidate_id,
        "candidate_id": candidate_id,
        "function": func_name,
        "location": location,
        "category": defect_class,
        "subcategory": defect_class,
        "defect_class": defect_class,
        "finding_kind": "clang_ast_matcher_candidate",
        "candidate_source": "clang_ast_matcher",
        "evidence_checker": "clang_ast_matcher_checker",
        "rule": rule,
        "description": f"Clang AST 匹配器事实 `{rule}` 在 `{func_name}` 中识别出 `{callee}`。",
        "root_cause": "Clang AST 工具生成了一个待语义验证的语法层匹配器事实。",
        "suggested_fix": "在修改代码之前，请结合具体的数据流/控制流验证该事实。",
        "confidence": 0.64 if defect_class != "memory_leak" else 0.58,
        "rule_confidence": 0.64 if defect_class != "memory_leak" else 0.58,
        "impact_level": (
            "high"
            if defect_class in {"command_injection", "double_free", "use_after_free"}
            else "medium"
        ),
        "reasoning": "Clang AST 匹配器事实已归一化为仅含证据的候选对象，供 Validator 复核。",
        "source": source,
        "sink": sink,
        "dedup_key": "|".join(
            [defect_class, file_path.replace("\\", "/").lower(), str(line), rule, callee]
        ),
        "positive_evidence": positive,
        "negative_evidence": negative,
        "evidence_pack": evidence,
        "evidence_refs": [],
    }


def compact_clang_tooling_evidence(tooling_evidence: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(tooling_evidence, dict):
        return {}
    ast_dump = _as_dict(tooling_evidence.get("ast_dump"))
    cfg_dump = _as_dict(tooling_evidence.get("cfg_dump"))
    ast_summary = _as_dict(ast_dump.get("summary"))
    cfg_summary = _as_dict(cfg_dump.get("summary"))
    target = _as_dict(ast_summary.get("target_function"))
    return {
        "schema": tooling_evidence.get("schema"),
        "status": tooling_evidence.get("status"),
        "execution_enabled": tooling_evidence.get("execution_enabled"),
        "compile_command_found": tooling_evidence.get("compile_command_found"),
        "range": tooling_evidence.get("range"),
        "ast_target_function": {
            "name": target.get("name"),
            "line": target.get("line"),
            "type": target.get("type"),
            "matcher_facts": target.get("matcher_facts", [])[:16],
            # Which call produced which value: a member store such as
            # ``zone->addr = _safe_malloc(16)`` only means something to the
            # validator when the target keeps its full access path.
            "call_assignments": [
                {
                    "target": call.get("target"),
                    "callee": call.get("callee"),
                    "line": call.get("line"),
                    "result_type": call.get("result_type"),
                }
                for call in (target.get("call_assignments") or [])[:8]
                if isinstance(call, dict)
            ],
        },
        "cfg_summary": {
            "parse_ok": cfg_summary.get("parse_ok"),
            "block_count": cfg_summary.get("block_count"),
            "edge_count": cfg_summary.get("edge_count"),
            "entry_blocks": cfg_summary.get("entry_blocks", []),
            "exit_blocks": cfg_summary.get("exit_blocks", []),
        },
    }


def _native_call_site_key(issue: Dict[str, Any]) -> Optional[Tuple[str, str, str, int, int, str]]:
    """Return exact compiler ``CallExpr`` identity when present on native copy/size candidates."""
    pack = _as_dict(issue.get("evidence_pack"))
    build_id = issue_build_context_id(issue)
    file_path, _line = candidate_file_line(issue)
    func = str(issue.get("function") or "")
    if not file_path:
        return None
    call_site = pack.get("native_call_site")
    if isinstance(call_site, dict) and call_site.get("offset") is not None:
        return (
            build_id,
            file_path,
            func,
            int(call_site.get("line") or 0),
            int(call_site["offset"]),
            str(call_site.get("callee_usr") or ""),
        )
    matcher_fact = pack.get("clang_matcher_fact")
    if isinstance(matcher_fact, dict) and matcher_fact.get("call_offset") is not None:
        return (
            build_id,
            file_path,
            func,
            int(matcher_fact.get("line") or 0),
            int(matcher_fact["call_offset"]),
            str(matcher_fact.get("callee_usr") or ""),
        )
    return None


def _attach_companion_size_evidence(
    primary: Dict[str, Any], secondary: Dict[str, Any], secondary_rule: str
) -> None:
    merge_rule_candidate_duplicate(primary, secondary)
    companions = primary.setdefault("companion_rules", [])
    if isinstance(companions, list) and secondary_rule not in companions:
        companions.append(secondary_rule)
    primary_pack = _as_dict(primary.get("evidence_pack"))
    if not primary_pack:
        primary["evidence_pack"] = primary_pack
    primary_pack["companion_rules"] = list(companions)
    secondary_pack = _as_dict(secondary.get("evidence_pack"))
    if secondary_pack.get("ast_cfg") and not primary_pack.get("ast_cfg"):
        primary_pack["ast_cfg"] = secondary_pack["ast_cfg"]
    if secondary_pack.get("native_memory_witness"):
        primary_pack.setdefault(
            "companion_native_memory_witness",
            secondary_pack["native_memory_witness"],
        )
    if secondary_rule == "clang_cfg_negative_length_cast_to_size_t":
        note = (
            f"Signed-to-unsigned length cast (`{secondary.get('source') or ''}`) also feeds "
            f"this copy size argument; Validator must verify both negative-length wraparound "
            f"and upper-bound buffer capacity."
        )
    else:
        note = (
            f"Size arithmetic (`{secondary.get('source') or ''}`) also feeds this call's size "
            f"argument; Validator must verify overflow/wraparound together with buffer bounds."
        )
    pos = primary.setdefault("positive_evidence", [])
    if isinstance(pos, list) and note not in pos:
        pos.append(note)


def _merge_companion_copy_length_candidates(
    issues: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Merge companion size/bounds rules attached to the exact same ``CallExpr`` site.

    ``NativeMemoryFacts.copy_length_risk()`` reuses ``integer_sinks()``, so a single
    ``memcpy(dst, src, len * sizeof(T))`` (including multi-line calls where the call
    expression starts on line L and the length argument is on line L+1) often emits
    ``clang_ast_copy_size_relation``, ``clang_cfg_negative_length_cast_to_size_t``,
    and ``clang_cfg_allocation_size_arithmetic_without_overflow_guard`` together.
    Consolidate them into one comprehensive validation obligation while preserving
    all companion rules and structured witnesses so recall stays 100% intact.
    """
    copy_by_site: Dict[Tuple[str, str, int, str], Dict[str, Any]] = {}
    copy_by_call: Dict[Tuple[str, str, str, int, int, str], Dict[str, Any]] = {}
    for issue in issues:
        if str(issue.get("rule") or "") == "clang_ast_copy_size_relation":
            file_path, line = candidate_file_line(issue)
            if file_path and line:
                key = (
                    issue_build_context_id(issue),
                    file_path,
                    line,
                    str(issue.get("function") or ""),
                )
                copy_by_site.setdefault(key, issue)
            call_key = _native_call_site_key(issue)
            if call_key is not None:
                copy_by_call.setdefault(call_key, issue)

    # Pass 1: absorb negative_length & allocation_size_arithmetic into same-call copy_size_relation.
    after_copy_merge: List[Dict[str, Any]] = []
    companion_to_copy = {
        "clang_cfg_negative_length_cast_to_size_t",
        "clang_cfg_allocation_size_arithmetic_without_overflow_guard",
    }
    for issue in issues:
        rule = str(issue.get("rule") or "")
        if rule in companion_to_copy and (copy_by_site or copy_by_call):
            primary = None
            call_key = _native_call_site_key(issue)
            if call_key is not None:
                primary = copy_by_call.get(call_key)
            if primary is None:
                file_path, line = candidate_file_line(issue)
                if file_path and line:
                    primary = copy_by_site.get(
                        (
                            issue_build_context_id(issue),
                            file_path,
                            line,
                            str(issue.get("function") or ""),
                        )
                    )
            if primary is not None:
                _attach_companion_size_evidence(primary, issue, rule)
                continue
        after_copy_merge.append(issue)

    # Pass 2: for remaining calls without copy_size_relation (e.g., `memset(p, 0, len * sizeof(T))`),
    # absorb `allocation_size_arithmetic` into the same-call `negative_length_cast_to_size_t`.
    neg_by_site: Dict[Tuple[str, str, int, str], Dict[str, Any]] = {}
    neg_by_call: Dict[Tuple[str, str, str, int, int, str], Dict[str, Any]] = {}
    for issue in after_copy_merge:
        if str(issue.get("rule") or "") == "clang_cfg_negative_length_cast_to_size_t":
            file_path, line = candidate_file_line(issue)
            if file_path and line:
                neg_by_site.setdefault(
                    (
                        issue_build_context_id(issue),
                        file_path,
                        line,
                        str(issue.get("function") or ""),
                    ),
                    issue,
                )
            call_key = _native_call_site_key(issue)
            if call_key is not None:
                neg_by_call.setdefault(call_key, issue)
    if not neg_by_site and not neg_by_call:
        return after_copy_merge

    result: List[Dict[str, Any]] = []
    for issue in after_copy_merge:
        rule = str(issue.get("rule") or "")
        if rule == "clang_cfg_allocation_size_arithmetic_without_overflow_guard":
            primary = None
            call_key = _native_call_site_key(issue)
            if call_key is not None:
                primary = neg_by_call.get(call_key)
            if primary is None:
                file_path, line = candidate_file_line(issue)
                if file_path and line:
                    primary = neg_by_site.get(
                        (
                            issue_build_context_id(issue),
                            file_path,
                            line,
                            str(issue.get("function") or ""),
                        )
                    )
            if primary is not None:
                _attach_companion_size_evidence(primary, issue, rule)
                continue
        result.append(issue)
    return result


_CROSS_ENGINE_SAME_SITE_PRECEDENCE: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("clang_cfg_return_with_lock_held", ("return_while_lock_held",)),
    ("clang_cfg_unchecked_strchr_result", ("unchecked_strchr_result",)),
    ("clang_cfg_unbounded_vla_or_stack_array", ("unbounded_vla_or_stack_array",)),
    (
        "clang_ast_format_string_control",
        ("clang_cfg_nonliteral_format_string", "nonliteral_format_string"),
    ),
    ("clang_cfg_nonliteral_format_string", ("nonliteral_format_string",)),
    (
        "zscope.c_cpp.cpp_clang_cfg.typed_resource_leak",
        ("clang_cfg_acquire_without_release_on_exit",),
    ),
    (
        "clang_cfg_external_length_field_reaches_copy",
        ("external_length_field_reaches_copy",),
    ),
    (
        "clang_cfg_unbounded_count_indexes_fixed_array",
        ("caller_limit_indexes_fixed_local_array",),
    ),
    (
        "clang_cfg_container_unlink_without_release",
        ("container_unlink_without_release",),
    ),
)


def _merge_cross_engine_same_site_overlaps(
    issues: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Collapse exact same-site regex/AST/CFG duplicate emissions into the stronger rule."""
    if len(issues) < 2:
        return issues
    by_rule_site: Dict[Tuple[str, str, str, int, str], Dict[str, Any]] = {}
    for issue in issues:
        rule = str(issue.get("rule") or "")
        file_path, line = candidate_file_line(issue)
        if not rule or not file_path or not line:
            continue
        site = (
            rule,
            issue_build_context_id(issue),
            file_path,
            line,
            str(issue.get("function") or ""),
        )
        by_rule_site.setdefault(site, issue)

    absorbed: Set[int] = set()
    for preferred_rule, secondary_rules in _CROSS_ENGINE_SAME_SITE_PRECEDENCE:
        for issue in issues:
            if id(issue) in absorbed:
                continue
            rule = str(issue.get("rule") or "")
            if rule not in secondary_rules:
                continue
            file_path, line = candidate_file_line(issue)
            if not file_path or not line:
                continue
            primary = by_rule_site.get(
                (
                    preferred_rule,
                    issue_build_context_id(issue),
                    file_path,
                    line,
                    str(issue.get("function") or ""),
                )
            )
            if primary is None or primary is issue or id(primary) in absorbed:
                continue
            merge_rule_candidate_duplicate(primary, issue)
            companions = primary.setdefault("companion_rules", [])
            if isinstance(companions, list) and rule not in companions:
                companions.append(rule)
            absorbed.add(id(issue))
    if not absorbed:
        return issues
    return [issue for issue in issues if id(issue) not in absorbed]


def dedupe_rule_candidates(issues: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    deduped: Dict[str, Dict[str, Any]] = {}
    for issue in issues:
        key = rule_candidate_dedup_key(issue)
        existing = deduped.get(key)
        if existing is None:
            deduped[key] = issue
        else:
            merge_rule_candidate_duplicate(existing, issue)
    return _merge_cross_engine_same_site_overlaps(
        _merge_companion_copy_length_candidates(list(deduped.values()))
    )


def rule_candidate_dedup_key(issue: Dict[str, Any]) -> str:
    evidence = _as_dict(issue.get("evidence_pack"))
    if issue.get("internal_sink_lifted") or evidence.get("internal_sink_lifted"):
        sink_func = str(evidence.get("sink_function") or issue.get("function") or "")
        location = str(issue.get("location") or "").replace("\\", "/").lower()
        return "|".join(
            [
                "lifted_internal_sink",
                str(issue.get("defect_class") or issue.get("category") or ""),
                sink_func,
                location,
                str(issue.get("rule") or ""),
                str(issue.get("source") or ""),
                str(issue.get("sink") or ""),
            ]
        )
    return str(
        issue.get("dedup_key")
        or issue.get("candidate_id")
        or issue.get("id")
        or (
            issue.get("function"),
            issue.get("defect_class"),
            issue.get("rule"),
            issue.get("file") or issue.get("file_path"),
            issue.get("line"),
        )
    )


def merge_rule_candidate_duplicate(primary: Dict[str, Any], duplicate: Dict[str, Any]) -> None:
    primary_sources = primary.setdefault("duplicate_sources", [])
    if not isinstance(primary_sources, list):
        primary_sources = []
        primary["duplicate_sources"] = primary_sources
    entry = {
        "candidate_id": duplicate.get("candidate_id") or duplicate.get("id"),
        "entry_function": duplicate.get("entry_function") or duplicate.get("analyzed_from"),
        "analyzed_from": duplicate.get("analyzed_from"),
        "call_path": duplicate.get("call_path") or [],
        "location": duplicate.get("location"),
        "candidate_source": duplicate.get("candidate_source"),
    }
    if entry not in primary_sources:
        primary_sources.append(entry)

    for field in ("positive_evidence", "negative_evidence", "evidence_refs"):
        current = primary.setdefault(field, [])
        incoming = duplicate.get(field) or []
        if not isinstance(current, list) or not isinstance(incoming, list):
            continue
        for item in incoming:
            if item not in current:
                current.append(item)

    primary_path = primary.get("call_path")
    duplicate_path = duplicate.get("call_path")
    if duplicate_path and primary_path != duplicate_path:
        paths = primary.setdefault("call_paths", [])
        if isinstance(paths, list):
            if primary_path and primary_path not in paths:
                paths.append(primary_path)
            if duplicate_path not in paths:
                paths.append(duplicate_path)

    primary_pack = _as_dict(primary.get("evidence_pack"))
    duplicate_pack = _as_dict(duplicate.get("evidence_pack"))
    if not primary_pack:
        primary["evidence_pack"] = primary_pack
    if duplicate_pack:
        pack_sources = primary_pack.setdefault("duplicate_sources", [])
        if isinstance(pack_sources, list) and entry not in pack_sources:
            pack_sources.append(entry)
        duplicate_edges = duplicate_pack.get("call_path_edges") or []
        if duplicate_edges:
            edge_sets = primary_pack.setdefault("duplicate_call_path_edges", [])
            if isinstance(edge_sets, list) and duplicate_edges not in edge_sets:
                edge_sets.append(duplicate_edges)


_UNIFIED_CLANG_SOURCES = frozenset(
    {
        "clang_ast_cfg",
        "clang_ast_matcher",
        "clang_native_fact",
        "clang_knowledgedb_call_edges",
    }
)


def merge_unified_evidence_candidates(
    candidates: List[Dict[str, Any]], *, enabled: bool
) -> List[Dict[str, Any]]:
    """Merge Clang and SVF evidence for the same issue in unified mode."""
    if not enabled:
        return candidates
    merged: List[Dict[str, Any]] = []
    # Bucket merged items by (build_context_id, role_group, file_path) so SVF
    # candidates only compare against Clang candidates in the same build/file
    # (plus empty-file wildcards) instead of scanning all merged items O(C^2).
    buckets: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = {}
    for candidate in candidates:
        source = candidate_source_name(candidate)
        if source == "svf_value_flow":
            own_group, peer_group = "svf", "clang"
        elif source in _UNIFIED_CLANG_SOURCES:
            own_group, peer_group = "clang", "svf"
        else:
            merged.append(candidate)
            continue
        build = issue_build_context_id(candidate)
        file_path, _line = candidate_file_line(candidate)
        match = None
        if file_path:
            peer_lists = (
                buckets.get((build, peer_group, file_path), ()),
                buckets.get((build, peer_group, ""), ()),
            )
            for peer_list in peer_lists:
                for existing in peer_list:
                    if unified_candidates_may_refer_same_issue(existing, candidate):
                        match = existing
                        break
                if match is not None:
                    break
        else:
            for (b_build, b_group, _b_file), peer_list in buckets.items():
                if b_build != build or b_group != peer_group:
                    continue
                for existing in peer_list:
                    if unified_candidates_may_refer_same_issue(existing, candidate):
                        match = existing
                        break
                if match is not None:
                    break
        if match is None:
            merged.append(candidate)
            buckets.setdefault((build, own_group, file_path), []).append(candidate)
            continue
        attach_unified_secondary_evidence(match, candidate)
    return merged


def unified_candidates_may_refer_same_issue(
    left: Dict[str, Any],
    right: Dict[str, Any],
) -> bool:
    left_source = candidate_source_name(left)
    right_source = candidate_source_name(right)
    if not {left_source, right_source} & {"svf_value_flow"}:
        return False
    if not (
        {left_source, right_source}
        & {
            "clang_ast_cfg",
            "clang_ast_matcher",
            "clang_native_fact",
            "clang_knowledgedb_call_edges",
        }
    ):
        return False
    if not defect_classes_compatible(left, right):
        return False
    left_uid = str(left.get("candidate_uid") or "")
    right_uid = str(right.get("candidate_uid") or "")
    if issue_build_context_id(left) != issue_build_context_id(right):
        return False
    if left_uid and left_uid == right_uid:
        return True

    left_file, left_line = candidate_file_line(left)
    right_file, right_line = candidate_file_line(right)
    if left_file and right_file and left_file != right_file:
        return False

    left_resource = issue_resource_signature(left)
    right_resource = issue_resource_signature(right)
    left_sink = issue_sink_signature(left)
    right_sink = issue_sink_signature(right)
    if left_file and left_file == right_file and left_line and left_line == right_line:
        return not (left_resource and right_resource and left_resource != right_resource)
    if not (
        left_resource
        and right_resource
        and left_resource == right_resource
        and left_sink
        and right_sink
        and left_sink == right_sink
    ):
        return False

    # Matching concrete object + sink + detector function is a structured
    # cross-engine root even when one engine reports the first event and the
    # other reports the terminal event on a different line.  A shared entry,
    # nearby lines, or text-token overlap alone remain insufficient.
    left_function = str(left.get("function") or "")
    right_function = str(right.get("function") or "")
    if left_function and left_function == right_function:
        return True
    if left_line and right_line:
        return left_line == right_line
    left_path = issue_call_path_signature(left)
    right_path = issue_call_path_signature(right)
    return bool(left_path and right_path and left_path == right_path)


def candidate_source_name(issue: Dict[str, Any]) -> str:
    pack = _as_dict(issue.get("evidence_pack"))
    return str(
        pack.get("candidate_source")
        or issue.get("candidate_source")
        or issue.get("finding_kind")
        or ""
    )


def defect_classes_compatible(left: Dict[str, Any], right: Dict[str, Any]) -> bool:
    left_cls = str(left.get("defect_class") or left.get("category") or "")
    right_cls = str(right.get("defect_class") or right.get("category") or "")
    if left_cls == right_cls:
        return True
    return "memory_safety" in {left_cls, right_cls} and bool(left_cls and right_cls)


def candidate_file_line(issue: Dict[str, Any]) -> tuple[str, int]:
    file_path, line = parse_location_file_line(str(issue.get("location") or ""))
    pack = _as_dict(issue.get("evidence_pack"))
    for key in ("source_path", "value_flow", "path"):
        data = _as_dict(pack.get(key))
        reported = _as_dict(data.get("reported_location"))
        if not file_path:
            file_path = str(data.get("file") or reported.get("file") or "")
        if not line:
            line = int(data.get("line") or reported.get("line") or 0)
    return file_path.replace("\\", "/").lower(), line


def parse_location_file_line(location: str) -> tuple[str, int]:
    match = re.match(r"^(?P<file>.*?):(?P<line>\d+)(?:-\d+)?$", str(location or ""))
    if not match:
        return "", 0
    return match.group("file").replace("\\", "/").lower(), int(match.group("line"))


def candidate_function_names(issue: Dict[str, Any]) -> Set[str]:
    names = {
        str(issue.get("function") or ""),
        str(issue.get("source_function") or ""),
        str(issue.get("sink_function") or ""),
        str(issue.get("target_function") or ""),
    }
    pack = _as_dict(issue.get("evidence_pack"))
    for key in ("path", "source_path", "value_flow"):
        data = _as_dict(pack.get(key))
        names.update(
            str(data.get(field) or "")
            for field in (
                "function",
                "target_function",
                "source_function",
                "source_func",
                "sink_function",
                "sink_func",
            )
        )
    return {name for name in names if name}


def candidate_symbols(issue: Dict[str, Any]) -> Set[str]:
    fields = [
        issue.get("source"),
        issue.get("sink"),
        issue.get("description"),
        issue.get("root_cause"),
        issue.get("positive_evidence"),
        issue.get("evidence_pack"),
    ]
    text = "\n".join(
        json.dumps(field, ensure_ascii=False, default=str) for field in fields if field
    )
    tokens = {
        token
        for token in re.findall(r"[A-Za-z_]\w*", text)
        if len(token) >= 3
        and token.lower()
        not in {
            "src",
            "line",
            "file",
            "candidate",
            "source",
            "sink",
            "function",
            "validator",
            "clang",
            "saber",
            "value",
            "flow",
        }
    }
    return tokens


def attach_unified_secondary_evidence(primary: Dict[str, Any], secondary: Dict[str, Any]) -> None:
    primary_pack = _as_dict(primary.get("evidence_pack"))
    if not primary_pack:
        primary["evidence_pack"] = primary_pack
    secondary_pack = _as_dict(secondary.get("evidence_pack"))
    compact = {
        "candidate_id": secondary.get("candidate_id") or secondary.get("id"),
        "candidate_source": candidate_source_name(secondary),
        "checker": secondary.get("evidence_checker") or secondary_pack.get("checker"),
        "function": secondary.get("function"),
        "location": secondary.get("location"),
        "defect_class": secondary.get("defect_class") or secondary.get("category"),
        "rule": secondary.get("rule"),
        "source": secondary.get("source"),
        "sink": secondary.get("sink"),
        "evidence_pack": secondary_pack,
    }
    merged = primary_pack.setdefault("merged_backend_evidence", [])
    if isinstance(merged, list) and compact not in merged:
        merged.append(compact)
    sources = primary.setdefault("merged_candidate_sources", [])
    if isinstance(sources, list):
        for source in (candidate_source_name(primary), compact["candidate_source"]):
            if source and source not in sources:
                sources.append(source)
    primary_pack["merged_candidate_sources"] = list(primary.get("merged_candidate_sources") or [])
    primary_pack["unified_backend_components"] = ["clang", "svf"]
    primary["unified_evidence_merged"] = True
    primary["validation_required"] = True
    primary["must_validate"] = True

    for field in ("positive_evidence", "negative_evidence", "evidence_refs"):
        current = primary.setdefault(field, [])
        incoming = secondary.get(field) or []
        if not isinstance(current, list) or not isinstance(incoming, list):
            continue
        for item in incoming:
            if item not in current:
                current.append(item)
    note = (
        f"Unified evidence merge attached `{compact['candidate_source']}` "
        f"candidate `{compact['candidate_id']}` for Validator correlation."
    )
    positive = primary.setdefault("positive_evidence", [])
    if isinstance(positive, list) and note not in positive:
        positive.append(note)
