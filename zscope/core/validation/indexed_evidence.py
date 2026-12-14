"""Current compilation evidence for a typed Validator request."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
from typing import Any, Mapping

from ...common.issue_identity import issue_build_context_id
from ...rules.validation_obligations import binding_for_issue

TARGETED_KINDS = frozenset({"caller_contract", "value_range", "cleanup_coverage", "guard_dominance", "lockset"})
FORMAT_RULES = {"nonliteral_format_string", "clang_ast_format_string_control", "clang_cfg_nonliteral_format_string"}
UNLINK_RULES = {"container_unlink_free_after_unlock", "clang_cfg_registry_unlink_free_after_unlock"}


def requires_object_scope(issue: Mapping[str, Any]) -> bool:
    binding = binding_for_issue(issue)
    return bool(binding and binding.profile.mechanism_family == "concurrency") or (
        issue.get("defect_class") in {"signal_deadlock", "signal_race", "global_mode_race", "object_publication"}
        or (issue.get("rule_id") or issue.get("rule")) in UNLINK_RULES
        or (issue.get("skill") == "concurrency_lock_order" and issue.get("defect_class") == "deadlock")
        or (issue.get("rule_id") or issue.get("rule")) in {
            "global_callback_context_borrowed_under_lock", "clang_cfg_global_callback_stores_borrowed_object",
        }
    )


def _program(index: Any, build: str, function: str, filename: str) -> dict[str, Any]:
    get = getattr(index, "get_function_program_facts", None)
    if not build or getattr(index, "pinned_build_context_id", "") != build or not callable(get):
        return {}
    result = get(function, filename, build_context_id=build) or {}
    bodies = result.get("functions") or []
    identity = result.get("function_identity") or {}
    if (not result.get("complete") or result.get("build_context_id") != build or len(bodies) != 1
            or not identity.get("usr") or identity["usr"] != bodies[0].get("owner", {}).get("usr")):
        return {}
    return dict(result)


def format_call_site(issue: Mapping[str, Any], index: Any) -> tuple[Any, ...]:
    filename, _, line = str(issue.get("location") or "").rpartition(":")
    filename = str(issue.get("file_path") or issue.get("file") or filename)
    line = str(issue.get("line") or line)
    if not filename or not line.isdigit():
        return ()
    build = issue_build_context_id(issue)
    name = str(issue.get("function_usr") or issue.get("function") or "")
    program = _program(index, build, name, filename)
    calls = [e for e in program.get("events", ()) if e.get("event_kind") == "call"
             and e["location"]["line"] == int(line)]
    if len(calls) != 1:
        return ()
    call = calls[0]
    operand = str(issue.get("source") or "")
    callee = call.get("callee") or {}
    arguments = call.get("arguments") or []
    slots = [i for i, arg in enumerate(arguments) if arg == operand]
    if len(slots) != 1 or not callee.get("usr") or "offset" not in call["location"]:
        return ()
    return (build, program["function_identity"]["usr"], call["location"]["file"],
            call["location"]["offset"], callee["usr"], slots[0])


def _reachable(edges: list[dict[str, Any]], start: int, omit: Any = None) -> set[int]:
    pending = [start]
    visited: set[int] = set()
    while pending:
        block = pending.pop()
        if block not in visited:
            visited.add(block)
            pending.extend(e["to"] for e in edges if e["from"] == block and e is not omit)
    return visited


def _conflicting_sites(sites: list[dict[str, Any]], anchor: Mapping[str, Any]) -> tuple[dict, ...]:
    for origin in sites:
        if origin.get("lockset") != []:
            continue
        callbacks = {cb["usr"] for cb in origin.get("active_callbacks", ())}
        for peer in sites:
            if (peer.get("lockset") == [] and peer["owner"].get("usr") in callbacks
                    and peer["owner"].get("usr") != origin["owner"].get("usr")
                    and anchor in (origin["location"], peer["location"])
                    and "write" in {origin["access"], peer["access"]}):
                return origin, peer
    return ()


def _display_name(value: str, limit: int = 120) -> str:
    if len(value) <= limit:
        return value
    return "…" + value[-(limit - 12):] + "#" + hashlib.sha256(value.encode()).hexdigest()[:8]


def _key_site(site: Mapping[str, Any], peer_usr: str) -> dict[str, Any]:
    location = site["location"]
    locks = site.get("lockset")
    compact = {"file": _display_name(location["file"], 240), "line": location["line"],
               "owner": _display_name(site["owner"].get("name") or site["owner"].get("usr") or ""),
               "access": site["access"], "lockset": None if locks is None else
               [_display_name(lock) for lock in sorted(set(locks))[:4]]}
    callbacks = sorted(site.get("active_callbacks", ()), key=lambda cb: cb["usr"] != peer_usr)
    if callbacks:
        compact["callbacks"] = [
            {"target": _display_name(cb["usr"]), "line": cb["location"]["line"]} for cb in callbacks[:3]
        ]
    registrations = site.get("registrations") or []
    if registrations:
        compact["registrations"] = [
            {"api": reg["api"], "owner": _display_name(reg["owner"].get("name") or ""),
             "file": _display_name(reg["location"]["file"], 240), "line": reg["location"]["line"]}
            for reg in registrations[:3]
        ]
    return compact


def indexed_ref(fact: Mapping[str, Any]) -> dict[str, Any]:
    return {"fact_uid": fact["fact_uid"], "fact_kind": fact["fact_kind"]}


def is_indexed_fact(fact: Any) -> bool:
    return (isinstance(fact, Mapping) and str(fact.get("fact_uid", "")).startswith("FACT_INDEX_")
            and str(fact.get("fact_kind", "")).startswith("indexed_"))


def indexed_receipt(fact: Mapping[str, Any]) -> dict[str, Any]:
    """Project raw compiler sites once. Decisions and the UID cover the entire input."""
    sites = fact.get("sites")
    if not isinstance(sites, list):
        return dict(fact)
    anchor = fact["location"]
    pair = _conflicting_sites(sites, anchor) if fact.get("unordered_conflict") else ()
    preferred = [s for s in sites if s["location"] == anchor][:1] + list(pair)
    for predicate in (
        lambda s: s.get("escaping_borrow") or s.get("unlocked_borrow_entry"),
        lambda s: s.get("active_callbacks"), lambda s: s.get("registrations"),
        lambda s: s.get("access") == "write", lambda s: s.get("access") == "read",
        lambda s: s.get("lockset") is None,
    ):
        witness = next((site for site in sites if predicate(site)), None)
        if witness is not None:
            preferred.append(witness)
    examples = {id(s): s for s in [*preferred, *sites]}
    locksets = [set(s.get("lockset") or ()) for s in sites]
    return {
        **{k: v for k, v in fact.items() if k != "sites"},
        "site_count": len(sites), "writer_count": sum(s["access"] == "write" for s in sites),
        "reader_count": sum(s["access"] == "read" for s in sites),
        "distinct_owner_count": len({s["owner"]["usr"] for s in sites if s["owner"].get("usr")}),
        "known_lockset_count": sum(isinstance(s.get("lockset"), list) for s in sites),
        "shared_locks": [_display_name(lock) for lock in sorted(set.intersection(*locksets) if locksets else ())[:4]],
        "key_sites": [_key_site(s, pair[1]["owner"]["usr"] if pair else "") for s in list(examples.values())[:8]],
    }


def _local_counter_observation(issue: Mapping[str, Any], body: dict[str, Any], line: int) -> list[dict[str, Any]]:
    """Disprove an alleged local event/path using positive, located CFG records."""
    if not body.get("complete") or not issue.get("candidate_uid") or issue.get("analysis_scope") == "conditional_source_branch":
        return []
    pack = issue.get("evidence_pack") or {}
    events = (pack.get("ast_cfg") or {}).get("events") or []
    filename = (body.get("location") or {}).get("file")
    edges = body.get("cfg_edges") or []
    entry = body.get("cfg_entry", -1)
    if entry < 0 or not edges or not filename:
        return []

    def exact_event(anchor: Mapping[str, Any]) -> dict[str, Any]:
        expression = str(anchor.get("expression") or "").strip().rstrip(";")
        matches = [e for e in body.get("events", ()) if expression
                   and e["location"].get("file") == filename and e["location"].get("line") == anchor.get("line")
                   and str(e.get("expression") or "").strip().rstrip(";") == expression]
        if len(matches) == 1 and matches[0].get("block", -1) >= 0 and matches[0].get("ordinal", -1) >= 0:
            return dict(matches[0])
        return {}

    unlink = (issue.get("rule_id") or issue.get("rule")) in UNLINK_RULES
    releases = [e for e in events if unlink and e.get("kind") == "post_unlock_release"]
    sink_line = (pack.get("path") or {}).get("sink_line") or line
    sink_expression = str(issue.get("sink") or "").strip().rstrip(";")
    if releases and (len(releases) != 1 or releases[0].get("line") != sink_line
                     or str(releases[0].get("expression") or "").strip().rstrip(";") != sink_expression):
        return []
    sink = exact_event({"line": sink_line, "expression": sink_expression})
    if not sink:
        return []
    observation = {"location": sink["location"], "sink_event": sink["event_id"],
                   "sink_expression": sink["expression"], "candidate_uid": issue["candidate_uid"]}
    if sink["block"] not in _reachable(edges, entry):
        return [{**observation, "refuted_premise": "sink_reachable", "entry_block": entry}]
    unlocks = [e for e in events if unlink and e.get("kind") == "registry_unlock"]
    unlock = exact_event(unlocks[0]) if len(unlocks) == 1 else {}
    if not unlock or unlock.get("event_kind") != "call" or sink.get("event_kind") != "call":
        return []
    # Check paths of positive length too: a back edge can order the two events
    # across iterations even when their ordinals have the opposite order.
    block = unlock["block"]
    successors = {e["to"] for e in edges if e["from"] == block}
    if ((block == sink["block"] and unlock["ordinal"] < sink["ordinal"])
            or any(sink["block"] in _reachable(edges, start) for start in successors)):
        return []
    return [{**observation, "refuted_premise": "reported_unlock_precedes_release",
             "unlock_location": unlock["location"], "unlock_event": unlock["event_id"],
             "unlock_expression": unlock["expression"]}]


def _arithmetic_layout(issue: Mapping, program: Mapping, body: Mapping, line: int) -> list[dict]:
    """Bind promoted operand/result types to the exact reported arithmetic expression."""
    memory = body.get("memory_bounds") or {}
    filename = body["owner"].get("file")
    if not filename or not body.get("complete") or memory.get("schema") != "zscope.memory-bounds-facts.v1":
        return []
    sites = [op for op in memory.get("arith_ops") or ()
             if op.get("location", {}).get("file") == filename
             and op["location"].get("line") == line and op.get("end", {}).get("file") == filename]
    if not sites:
        return []
    dependency = (program.get("build_context") or {}).get("dependencies", {}).get(filename)
    if not dependency:
        return []
    try:
        content = Path(filename).read_bytes()
    except OSError:
        return []
    if hashlib.sha256(content).hexdigest() != dependency:
        return []
    source = str(issue.get("source") or "").strip()
    matches = []
    for op in sites:
        start, end = op["location"].get("offset"), op["end"].get("offset")
        if not (type(start) is int and type(end) is int and 0 <= start <= end < len(content)):
            continue
        token = re.compile(rb"[A-Za-z_0-9]+|[^\s]").match(content, end)
        if not token:
            continue
        expression = content[start:token.end()].decode("utf-8", errors="replace")
        if expression.strip() != source and not (
            len(sites) == 1 and source and source == op.get("left", {}).get("usr")
            and any(event.get("location") == op["location"] and event.get("op") == op["op"]
                    for event in (issue.get("evidence_pack") or {}).get("ast_cfg", {}).get("events", ()))
        ):
            continue
        types = {role: {key: op.get(role, {}).get(key) for key in ("type", "bits", "is_unsigned")}
                 for role in ("left", "right", "result")}
        if all(t["type"] and type(t["bits"]) is int and t["bits"] > 0
               and type(t["is_unsigned"]) is bool for t in types.values()):
            matches.append({"location": op["location"], "expression": expression, **types,
                            "satisfies_fact_kinds": ["type_layout"]})
    return matches if len(matches) == 1 else []


def indexed_facts(issue: Mapping[str, Any], index: Any, kind: str) -> list[dict[str, Any]]:
    """Return observations, never an absence proof inferred from an empty query."""
    location = str(issue.get("location") or "").rpartition(":")
    filename = str(issue.get("file_path") or issue.get("file") or location[0])
    line = issue.get("line") or issue.get("start_line") or location[2]
    if not str(line).isdigit() or not filename:
        return []
    line = int(line)
    build = issue_build_context_id(issue)
    program = _program(index, build, str(issue.get("function_usr") or issue.get("function") or ""), filename)
    if not program:
        return []
    body = program["functions"][0]
    usr = body["owner"]["usr"]
    if issue.get("function_usr") and issue["function_usr"] != usr:
        return []
    memory = body.get("memory_bounds") or {}
    edges = body.get("cfg_edges") or []
    anchor_blocks = {e["block"] for e in body.get("events", ())
                     if e.get("location", {}).get("line") == line and "block" in e}
    rows: list[dict[str, Any]] = []
    if kind == "type_layout":
        rows = _arithmetic_layout(issue, program, body, line)
    elif kind == "local_premise":
        rows = _local_counter_observation(issue, body, line)
    elif kind == "caller_contract":
        incoming = body.get("incoming_calls") or {}
        direct_sites = incoming.get("direct_sites") or []
        for call in direct_sites[:12]:
            site, caller = call["site"], call["caller"]
            if not caller.get("usr") or not caller.get("file"):
                continue
            parent = _program(index, build, caller["usr"], caller["file"])
            if (parent.get("function_identity") or {}).get("usr") != caller["usr"]:
                continue
            for event in parent.get("events", ()):
                if ((event.get("callee") or {}).get("usr") == usr and event["location"] == site):
                    rows.append({"location": site, "caller_usr": caller["usr"], "callee_usr": usr,
                                 "arguments": event.get("arguments", []), "block": event["block"],
                                 "indexed_direct_site_count": len(direct_sites),
                                 "incoming_reference_scan_complete": incoming.get("complete") is True})
    elif kind == "value_range":
        for site in memory.get("calls", ()):
            if site["location"]["line"] == line:
                for slot, arg in enumerate(site.get("arguments", ())):
                    if "constant" in arg or "literal_bytes" in arg or arg.get("bits"):
                        rows.append({"location": site["location"], "callee_usr": site["callee_usr"],
                                     "slot": slot, "type": arg.get("type"), "bits": arg.get("bits"),
                                     "unsigned": arg.get("is_unsigned"), "value": arg.get("constant"),
                                     "literal_bytes": arg.get("literal_bytes")})
    elif kind == "guard_dominance":
        entry = body.get("cfg_entry", -1)
        if not anchor_blocks or not anchor_blocks <= _reachable(edges, entry):
            return []
        for edge in edges:
            loc = edge.get("condition_location") or {}
            if not loc or not edge.get("condition") or edge.get("branch") not in {"true", "false"}:
                continue
            if not anchor_blocks.intersection(_reachable(edges, entry, omit=edge)):
                rows.append({"location": loc, "condition": edge["condition"], "branch": edge["branch"],
                             "from": edge["from"], "to": edge["to"], "dominates_blocks": sorted(anchor_blocks)})
    elif kind == "cleanup_coverage":
        reachable = {b for start in anchor_blocks for b in _reachable(edges, start)}
        for event in body.get("events", ()):
            if event.get("event_kind") == "return" and event["block"] in reachable:
                rows.append({"location": event["location"], "return_block": event["block"],
                             "exit_block": body.get("cfg_exit"), "return_value": event.get("return_value")})
    elif kind == "lockset":
        pack = issue.get("evidence_pack") or {}
        ast = pack.get("ast_cfg") or {}
        unlink = (issue.get("rule") or issue.get("rule_id")) in UNLINK_RULES
        source_line = (pack.get("path") or {}).get("source_line")
        if unlink:
            source_line = next((e.get("line") for e in ast.get("events", ())
                                if e.get("kind") == "registry_unlink"), source_line)
        anchor = int(source_line or line) if unlink else line
        scopes = {(row["object_usr"], row.get("receiver_usr")): row for row in program.get("object_scopes", ())}
        accesses = [a for a in program.get("accesses", ()) if a["location"]["line"] == anchor
                    and (not unlink or a.get("access_kind") == "write")]
        for access in accesses:
            scope = scopes.get((access.get("target", {}).get("usr"), access.get("receiver", {}).get("usr")), {})
            if (not scope.get("sites") or scope.get("object_usr") != access.get("target", {}).get("usr")
                    or scope.get("receiver_usr") and scope["receiver_usr"] != access.get("receiver", {}).get("usr")):
                continue
            sites = scope["sites"]
            # Only a single scalar object at the candidate anchor can establish lock coverage.
            locks = [set(s.get("lockset") or ()) for s in sites]
            shared_lock = bool(issue.get("defect_class") in {"unsynchronized_shared_state", "race", "global_mode_race"}
                               and not unlink and scope.get("complete") and not scope.get("pointer") and len(accesses) == 1
                               and locks and set.intersection(*locks))
            concurrent = (not access.get("atomic") and len(accesses) == 1
                          and bool(_conflicting_sites(sites, access["location"])))
            # A slot conflict can close a single-object race obligation. It
            # remains a lead for compound publication, lifetime and lock-order claims.
            subjects = {access["expression"]} if access.get("expression") else set()
            for event in body.get("events", ()):
                if (event["location"]["line"] == anchor and event.get("expression")
                        and any(d.get("usr") == scope["object_usr"] for d in
                                [*event.get("defs", ()), *event.get("uses", ())])):
                    subjects.add(event["expression"].strip().rstrip(";"))
            same_subject = all(str(issue.get(role) or "").strip().rstrip(";") in subjects
                               for role in ("source", "sink"))
            shared_lock = shared_lock and same_subject
            closes_race = (concurrent and same_subject and issue.get("defect_class") in
                           {"race", "shared_memory_race", "unsynchronized_shared_state", "global_mode_race"})
            removals = [s for s in sites if s["location"] == access["location"]]
            readers = [s for s in sites if s["owner"].get("usr") != usr]
            loaded = any(s.get("removes_loaded_node") for s in removals)
            published = any(s.get("removes_published_node") for s in removals)
            borrow = loaded and (concurrent or any(s.get("escaping_borrow") for s in readers))
            borrow |= published and any(s.get("unlocked_borrow_entry") for s in readers)
            rows.append({"unordered_conflict": concurrent, "closes_race_obligation": closes_race, "location": access["location"], "object_usr": scope["object_usr"],
                         "receiver_usr": scope.get("receiver_usr"), "complete": scope["complete"], "sites": sites,
                         "same_lock_covers_all_accesses": shared_lock,
                         "borrow_witness": bool(unlink and borrow)})
    dependencies = (program.get("build_context") or {}).get("dependencies") or {}
    result = []
    seen: set[str] = set()
    for row in rows:
        code_hash = dependencies.get(row["location"]["file"])
        if not code_hash:
            continue
        encoded = json.dumps([build, usr, kind, row], sort_keys=True, separators=(",", ":"))
        uid = "FACT_INDEX_" + hashlib.sha256(encoded.encode()).hexdigest()[:32]
        if uid in seen:
            continue
        seen.add(uid)
        result.append({"fact_uid": uid, "fact_kind": "indexed_" + kind, "build_context_id": build,
                       "dependency_code_hash": code_hash, "producer_engine": "clang_program_events", "function_usr": usr, **indexed_receipt(row)})
        if len(result) == 12:
            break
    return result


def current_local_premises(issue: Mapping[str, Any]) -> set[str]:
    """Candidate-specific CFG contradictions available to a cited V3 counterexample."""
    decision = issue.get("decision_fact_slice") or {}
    build = issue_build_context_id(issue)
    candidate = issue.get("candidate_uid")
    if not build or not candidate:
        return set()
    ids = set(decision.get("fact_uids") or ())
    hashes = set(decision.get("dependency_code_hashes") or ())
    return {
        fact["fact_uid"] for fact in decision.get("facts") or ()
        if is_indexed_fact(fact) and fact.get("fact_kind") == "indexed_local_premise"
        and fact.get("producer_engine") == "clang_program_events"
        and fact.get("refuted_premise") in {"sink_reachable", "reported_unlock_precedes_release"}
        and fact.get("build_context_id") == build and fact.get("candidate_uid") == candidate
        and (not issue.get("function_usr") or fact.get("function_usr") == issue["function_usr"])
        and fact.get("fact_uid") in ids and fact.get("dependency_code_hash") in hashes
    }


def current_scope(issue: Mapping[str, Any]) -> list[dict[str, Any]]:
    fact_slice = issue.get("decision_fact_slice") or {}
    hashes = set(fact_slice.get("dependency_code_hashes") or ())
    ids = set(fact_slice.get("fact_uids") or ())
    payloads = {f["fact_uid"]: f for f in fact_slice.get("facts") or ()
                if isinstance(f, dict) and f.get("fact_uid")}
    result = []
    build = issue_build_context_id(issue)
    candidate = issue.get("candidate_uid")
    for row in issue.get("object_access_evidence") or ():
        uid = row.get("fact_uid")
        fact = payloads.get(uid)
        if (not build or not candidate or row.get("candidate_uid") != candidate or uid not in ids
                or not fact or fact.get("producer_engine") != "clang_program_events"
                or fact.get("build_context_id") != build or fact.get("dependency_code_hash") not in hashes
                or not fact.get("object_usr") or fact["object_usr"] != row.get("object_usr")
                or fact.get("receiver_usr") != row.get("receiver_usr")
                or (issue.get("function_usr") and fact.get("function_usr") != issue["function_usr"])):
            continue
        result.append(fact)
    return result
