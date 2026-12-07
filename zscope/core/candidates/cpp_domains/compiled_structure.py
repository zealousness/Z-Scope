"""Interpret current-build CFG operations for candidate generation."""
from __future__ import annotations

from collections import defaultdict
import json
from typing import Any, Mapping

from ....semantics.build_scope import bind_build_scope
from ....semantics.contracts import ObjectBinding, code_tokens


def structure_body(facts: dict) -> dict:
    bodies = facts.get("functions") or []
    if facts.get("build_context_id") and facts.get("complete") and len(bodies) == 1 and bodies[0].get("complete"):
        return dict(bodies[0])
    return {}


def waits_by_line(facts: dict) -> dict[int, dict]:
    body = structure_body(facts)
    return {op["location"]["line"]: op for op in body.get("candidate_structure", {}).get("operations", ())
            if op["kind"] == "wait_if"}


def concurrent_accesses(facts: dict, contracts=None, *, managed: set | None = None):
    body = structure_body(facts)
    owner = body.get("owner", {}).get("usr")
    by_subject = {(a.get("target", {}).get("usr"), a.get("receiver", {}).get("usr"), a["location"]["offset"])
                  for a in facts.get("accesses", ()) if not a.get("atomic") and not a.get("const")
                  and a.get("storage_class") != "thread_local"}
    scopes: dict[tuple, list] = defaultdict(list)
    for scope in (*facts.get("object_scopes", ()), *facts.get("linked_access_scopes", ())):
        rows = scope.get("sites", ())
        if scope.get("link_target_ids"):
            rows = [dict(row, link_target_ids=scope["link_target_ids"]) for row in rows]
        scopes[(scope["object_usr"], scope.get("receiver_usr"))].extend(rows)
    for (subject, receiver), sites in scopes.items():
        scope = {"object_usr": subject, "receiver_usr": receiver}
        windows = []
        for row in sites:
            source = row.get("concurrency_window") or {}
            if (managed is not None and row["owner"]["usr"] == owner and not row.get("peer_build_context_id")
                    and (source.get("known") is False or source.get("steps") or source.get("prefixes", [[]]) != [[]])):
                managed.add((subject, row["location"]["offset"]))
            build = row.get("peer_build_context_id") or facts.get("build_context_id")
            for window in _access_windows(row, contracts, build, facts.get("window_effects", {}).get(build)):
                windows.append((row, window))
        for site, window in windows:
            key = (subject, receiver, site["location"]["offset"])
            if site.get("peer_build_context_id") or site["owner"]["usr"] != owner or key not in by_subject:
                continue
            if site["access"] == "unknown":
                continue
            for peer, other in windows:
                if (peer["access"] == "unknown" or "write" not in (site["access"], peer["access"])
                        or set(window["locks"]).intersection(other["locks"])):
                    continue
                peer_owner = peer["owner"]["usr"]
                same_owner = peer_owner == owner
                if same_owner:
                    if (site["location"] == peer["location"] or peer.get("peer_build_context_id")
                            or window.get("joined") or other.get("joined")
                            or set(window["locks"]) == set(other["locks"])):
                        continue
                else:
                    roots = set(window.get("entry_roots", ()))
                    peer_roots = set(other.get("entry_roots", ()))
                    independent = (window.get("independent_entry") and other.get("independent_entry")
                                   and (not roots or not peer_roots or len(roots | peer_roots) > 1))
                    overlap = (peer_owner in window["workers"] or owner in other["workers"]
                               or roots.intersection(other["workers"]) or peer_roots.intersection(window["workers"]))
                    if not (independent or overlap):
                        continue
                yield scope, dict(site, concurrency_window=window), dict(peer, concurrency_window=other)
                break
            else:
                if (window.get("no_op") and window.get("bracketed") and not window["locks"]
                        and site["access"] == "write" and (window.get("entry_roots") or window["workers"])):
                    yield scope, dict(site, concurrency_window=window), None


def _contract_signature(call: dict) -> str:
    return " ".join(code_tokens(call["signature"]))


def _contract_lock_effect(step: dict, contracts, file_path: str, *, exact: bool = False):
    call = step["call"]
    if contracts is None:
        return None
    args = call["arguments"]
    effects = set()
    for match in contracts.match_call(call["name"], "", args, usr=call["usr"],
                                      signature=_contract_signature(call), file_path=file_path):
        if match.role not in {"lock", "unlock"} or match.applicability == "does_not_apply":
            continue
        if (not match.effects_trusted or match.applicability != "applies"
                or match.verification.get("effect_strength") == "may"
                or (exact and match.symbol.usr != call["usr"])):
            return None
        slots = {slot for i, slot in step["slots"].items()
                 if ObjectBinding(kind="argument", argument_index=int(i)).resolve(args) == match.object}
        action = "unlock" if match.role == "unlock" else match.lock_mode
        if len(slots) != 1 or action not in {"exclusive", "shared", "unlock"}:
            return None
        effects.add((slots.pop(), action))
    if len(effects) == 1:
        return effects.pop()
    if not effects and _pure_log_call(call, contracts, file_path, exact=exact):
        return ("", "neutral")
    return None


def _call_key(step: dict) -> str:
    call = step["call"]
    loc = call["location"]
    return json.dumps([loc["file"], loc["offset"], call["usr"], call["arguments"], step["slots"]], sort_keys=True)


def bind_window_effects(facts: Mapping, linked_scopes: list, callees: Any,
                        registries: Mapping) -> tuple[dict, set[str]]:
    """Bind each call in its own TU. A definition in another TU needs a current link receipt."""
    bindings: dict[str, dict] = {}
    targets: set[str] = set()
    for scope in (*facts.get("object_scopes", ()), *linked_scopes):
        for site in scope["sites"]:
            window = site.get("concurrency_window") or {}
            build = site.get("peer_build_context_id") or facts["build_context_id"]
            steps = [*window.get("steps", ()), *(s for p in window.get("prefixes", ()) for s in p)]
            while steps:
                step = steps.pop()
                if "balanced" in step:
                    steps.extend(step["balanced"])
                    continue
                call = step.get("call")
                if not call:
                    continue
                rows = bindings.setdefault(build, {})
                key = _call_key(step)
                if key in rows:
                    continue
                registry = registries[build]
                with bind_build_scope({"build_context_id": build}):
                    local = registry.find_for_call(call["name"], usr=call["usr"], signature=_contract_signature(call),
                                                   file_path=call["declaration_file"])
                    effect = _contract_lock_effect(step, registry, call["declaration_file"])
                rows[key] = effect
                if local:
                    continue
                target = callees.resolve(build, call["usr"])
                if target is None:
                    continue
                # Link membership is also a dependency when a wrapper changes
                # from an unknown effect to an acquisition, or vice versa.
                targets.update(target.target_ids)
                registry = registries[target.callee_build_context_id]
                with bind_build_scope({"build_context_id": target.callee_build_context_id}):
                    declared = registry.find_for_call(call["name"], usr=call["usr"], signature=_contract_signature(call))
                    if declared:
                        # The verified definition USR and build select the implementation,
                        # including contracts whose file is the definition rather than the header.
                        if all(c.symbol.usr == call["usr"] for c in declared):
                            rows[key] = _contract_lock_effect(step, registry, "", exact=True)
                        continue
                structure = structure_body(target.summary.program_facts).get("candidate_structure", {})
                if structure.get("lock_neutral_body"):
                    rows[key] = ("", "neutral")
                forwarder = structure.get("lock_forwarder")
                if forwarder:
                    slot = step["slots"].get(str(forwarder["argument"]))
                    if slot:
                        rows[key] = (slot, forwarder["action"])
    return bindings, targets


def _replay_lock_steps(steps: list, held: dict, contracts, bindings: dict) -> bool:
    for step in steps:
        if "balanced" in step:
            after = held.copy()
            if not _replay_lock_steps(step["balanced"], after, contracts, bindings) or after != held:
                return False
            continue
        if "call" in step:
            call = step["call"]
            key = _call_key(step)
            effect = bindings[key] if key in bindings else _contract_lock_effect(step, contracts, call["declaration_file"])
            if effect is None:
                return False
            slot, action = effect
        else:
            slot, action = step["slot"], step["action"]
        if action == "neutral":
            continue
        if action == "unlock":
            if slot not in held:
                return False
            del held[slot]
        elif slot in held:
            return False
        else:
            held[slot] = action
    return True


def _access_windows(site: dict, contracts, build, bindings=None):
    bindings = bindings or {}
    window = site.get("concurrency_window")
    if isinstance(window, dict):
        if window.get("known") is False:
            return
        if "prefixes" in window:
            with bind_build_scope({"build_context_id": build}):
                variants = set()
                for path in window["prefixes"]:
                    held: dict[str, str] = {}
                    if (_replay_lock_steps(path, held, contracts, bindings)
                            and _replay_lock_steps(window["steps"], held, contracts, bindings)):
                        # A read lock cannot protect a write.
                        variants.add(tuple(sorted(k for k, mode in held.items()
                                                  if mode == "exclusive" or site["access"] == "read")))
            for locks in sorted(variants):
                yield dict(window, locks=list(locks))
            return
        if "locks" in window:
            yield window
            return
    if isinstance(site.get("lockset"), list):
        yield {"locks": site["lockset"], "workers": [c["usr"] for c in site.get("active_callbacks", ())]}


class OperationPaths:
    """Reachability between ordered operations, with specified operations blocking a path."""

    def __init__(self, body: dict):
        self.successors: dict[int, set[int]] = defaultdict(set)
        for edge in body.get("cfg_edges", ()):
            self.successors[edge["from"]].add(edge["to"])

    def permits(self, start: dict, end: dict, barriers: list[dict]) -> bool:
        pending = [(start["block"], start["ordinal"])]
        visited = set()
        while pending:
            block, after = pending.pop()
            if (block, after) in visited:
                continue
            visited.add((block, after))
            limit = min((op["ordinal"] for op in barriers if op["block"] == block and op["ordinal"] > after),
                        default=float("inf"))
            if block == end["block"] and after < end["ordinal"] < limit:
                return True
            if limit == float("inf"):
                pending.extend((b, -1) for b in self.successors[block])
        return False


def _confirmed_call(call: dict, contracts: Any, roles: tuple[str, ...], *, expected: str = "") -> bool:
    if contracts is None:
        return False
    for role in roles:
        matches = contracts.match_call(call["name"], role, call["arguments"], returned="@result",
                                       file_path=call.get("declaration_file") or call["location"]["file"], signature=_contract_signature(call), usr=call["usr"])
        if any(m.effects_trusted and m.applicability == "applies" and (not expected or m.object == expected)
               for m in matches):
            return True
    return False


def _pure_log_call(call: dict, contracts: Any, file_path: str, *, exact: bool = False) -> bool:
    identity = dict(usr=call["usr"], signature=_contract_signature(call), file_path=file_path)
    selected = contracts.find_for_call(call["name"], **identity)
    if (not selected or not all(c.role == "format_sink" and isinstance(c.protocol, Mapping)
                                and c.protocol.get("pure_diagnostic") is True
                                and c.verification.get("effect_strength") != "may"
                                and (not exact or c.symbol.usr == call["usr"]) for c in selected)):
        return False
    matches = contracts.match_call(call["name"], "format_sink", call["arguments"], **identity)
    return bool(matches) and all(m.effects_trusted and m.applicability == "applies" for m in matches)


def allocator_forwarder(structure: dict, contracts: Any) -> bool:
    if structure.get("pure_allocator"):
        return True
    logs = structure.get("allocator_diagnostics") or []
    return bool(logs) and all(_pure_log_call(call, contracts, call["declaration_file"]) for call in logs)


def observed_io(op: dict, contracts: Any) -> bool:
    if "io_call" not in op:
        return True
    call = op["io_call"]
    index = op["fd_argument"]
    return _confirmed_call(call, contracts, ("recv_source", "send_sink"),
                           expected=call["arguments"][index] if index else "")


def _fd_alias_reaches(op: dict, ops, path, entry: dict) -> bool:
    alias = op.get("alias")
    if not alias:
        return True
    changes = [e for e in ops if e["kind"] == "fd_assignment" and (
        e["written"] == alias or (e["written"] == op["slot"] and e["receiver"] == op["receiver"]))]
    bindings = [e for e in changes if e["alias"] == alias and e["slot"] == op["slot"]
                and e["receiver"] == op["receiver"]]
    return any(path(entry, e, []) and path(e, op, changes) for e in bindings)


def _fd_barriers(op: dict, ops) -> list[dict]:
    return [e for e in ops if (e["kind"] == "invalidate" and e["slot"] == op["slot"]
                               and e["receiver"] == op["receiver"])
            or (e["kind"] == "release" and e["object"] == op["receiver"])]


def compiled_close_handled(body: dict, line: int, fd: str, contracts) -> bool:
    ops = body.get("candidate_structure", {}).get("operations", ())
    closes = [e for e in ops if e["kind"] == "fd_close_slot" and e["location"]["line"] == line
              and e["closed_expression"] == fd]
    if not closes:
        return False
    path = OperationPaths(body).permits
    entry = {"block": body["cfg_entry"], "ordinal": -1}
    exit_site = {"block": body["cfg_exit"], "ordinal": 0}
    for op in closes:
        if (path(entry, op, []) and _fd_alias_reaches(op, ops, path, entry)
                and path(op, exit_site, _fd_barriers(op, ops))
                and not any(e["kind"] == "close" and e["location"] == op["location"]
                            and e["slot"] == op["slot"] and e["receiver"] == op["receiver"]
                            and observed_io(e, contracts) for e in ops)):
            return False
    return True


def _detached_binding(op: dict, ops, path, entry: dict, contracts) -> bool:
    if "allocation_call" in op and not _confirmed_call(
            op["allocation_call"], contracts, ("allocator", "calloc", "reallocator"), expected="@result"):
        return False
    bindings = [e for e in ops if e["kind"] == "bind_pointer" and e["object"] == op["object"]]
    loaded = [e for e in bindings if e["slot"] == op["slot"] and e["receiver"] == op["receiver"]]
    return any(path(entry, e, []) and path(e, op, bindings) for e in loaded)


def lifecycle_findings(body: dict, contracts: Any = None, *, checked_detaches: set | None = None):
    ops = body.get("candidate_structure", {}).get("operations", ())
    path = OperationPaths(body).permits
    entry = {"block": body.get("cfg_entry", -1), "ordinal": -1}
    exit_site = {"block": body.get("cfg_exit", -1), "ordinal": 0}

    for op in ops:
        kind = op["kind"]
        if kind not in {"close", "detach", "release_sync_parent"} or not path(entry, op, []):
            continue
        if kind == "close":
            if not observed_io(op, contracts):
                continue
            barriers = _fd_barriers(op, ops)
            if not _fd_alias_reaches(op, ops, path, entry):
                continue
            local_uses = [e for e in ops if e["kind"] == "io_use" and e["location"] == op["use"]
                          and e["slot"] == op["slot"] and e["receiver"] == op["receiver"]]
            subsequent = not op["local_use"] or any(path(op, use, barriers) for use in local_uses)
            if subsequent and path(op, exit_site, barriers):
                yield "stale_fd", op
        elif kind == "detach":
            if not _detached_binding(op, ops, path, entry, contracts):
                continue
            if checked_detaches is not None:
                checked_detaches.add((op["location"]["line"], op.get("slot_expression"), op.get("node_name")))
            transfers = [e for e in ops if e["kind"] in {"release", "pass"} and e["object"] == op["object"]]
            if path(op, exit_site, transfers):
                yield "memory_leak", op
        else:
            members = [e for e in ops if e["kind"] == "member_call"
                       and e["slot"] == op["slot"] and e["object"] == op["object"]]
            destroys = [e for e in members if e["api"] == op["destroy"]]
            starts = [e for e in members if e["location"] == op["init"]] if op["local_init"] else [entry]
            for start in starts:
                if start is not entry and not path(entry, start, []):
                    continue
                success = {"block": start["success_block"], "ordinal": -1} if "success_block" in start else start
                if path(success, op, destroys):
                    yield "resource_leak", op
                    break

