"""Build-scoped resource regions and bounded native-to-runtime witnesses."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import re
from typing import Any, Mapping

from .contracts import digest

# Heap-allocating calls a sanitizer allocation frame may name. The frame carries
# only file/line, so any second one of these on the allocation's own line makes
# the allocation identity ambiguous.
_HEAP_ALLOCATOR_NAMES = frozenset(
    {
        "malloc",
        "calloc",
        "realloc",
        "aligned_alloc",
        "memalign",
        "posix_memalign",
        "strdup",
        "operator new",
        "operator new[]",
    }
)


@dataclass(frozen=True)
class ObjectRef:
    build_context_id: str
    symbol_usr: str
    region: str
    allocation_site: str
    generation: str
    member_path: str = ""

    @property
    def key(self) -> str:
        return digest(asdict(self))


@dataclass(frozen=True)
class HandleValue:
    """C integer value with saved descriptor provenance, separate from backing identity."""

    value: int
    namespace: tuple[str, ...]
    resource_id: str

    def __bool__(self) -> bool:
        return bool(self.value)


@dataclass(frozen=True)
class SourceObjectWitness:
    object_ref: ObjectRef
    expression: str
    access_site: str
    access_kind: str
    function: str
    event_id: str
    allocation_function: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        if not self.allocation_function:
            data.pop("allocation_function", None)
        return data


def _is_cyclic_cfg(body: Mapping[str, Any]) -> bool:
    adjacency: dict[int, set[int]] = {}
    for edge in body.get("cfg_edges", []):
        adjacency.setdefault(edge["from"], set()).add(edge["to"])
    active: set[int] = set()
    done: set[int] = set()

    def cyclic(node: int) -> bool:
        if node in active:
            return True
        if node in done:
            return False
        active.add(node)
        if any(cyclic(child) for child in adjacency.get(node, ())):
            return True
        active.remove(node)
        done.add(node)
        return False

    return any(cyclic(node) for node in adjacency)


def _match_simple_indexed_access(
    events: list[Mapping[str, Any]],
    *,
    name: str,
    site_file: str,
    site_line: int,
) -> tuple[Mapping[str, Any], str] | None:
    accesses = [
        e
        for e in events
        if (e.get("location") or {}).get("file") == site_file
        and (e.get("location") or {}).get("line") == site_line
        and e.get("event_kind") in {"assignment", "return"}
    ]
    if len(accesses) != 1 or accesses[0].get("macro_expansion"):
        return None
    access = accesses[0]
    expr = str(access.get("expression") or "")
    if re.fullmatch(re.escape(name) + r"\s*\[\s*\d+\s*\]\s*=\s*\d+", expr):
        return access, "write"
    if re.fullmatch(r"return\s+" + re.escape(name) + r"\s*\[\s*\d+\s*\]", expr):
        return access, "read"
    return None


def _pointer_slot_unmodified_and_unescaped(
    events: list[Mapping[str, Any]],
    *,
    name: str,
    usr: str,
    allocation: Mapping[str, Any] | None = None,
    allowed_call_keys: frozenset[tuple[str, str, int, str]] = frozenset(),
) -> bool:
    for event in events:
        if allocation is not None and (
            event is allocation
            or (
                event.get("event_kind") == "call"
                and event.get("location") == allocation.get("location")
                and event.get("callee") == allocation.get("callee")
                and event.get("expression") == allocation.get("expression")
            )
        ):
            continue
        if any(
            item.get("name") == name and item.get("usr") != usr
            for item in [*event.get("defs", []), *event.get("uses", [])]
        ):
            return False
        if event.get("assignment_target") == name or any(
            item.get("usr") == usr for item in event.get("defs", [])
        ):
            return False
        expression = str(event.get("expression") or "")
        if re.search(
            r"(?:\+\+|--)\s*"
            + re.escape(name)
            + r"\b|\b"
            + re.escape(name)
            + r"\s*(?:\+\+|--|[+\-*/]=)",
            expression,
        ):
            return False
        if re.search(r"(?<!&)&\s*\(*\s*" + re.escape(name) + r"\b(?!\s*\[)", expression):
            return False
        if allocation is not None and event.get("event_kind") == "call":
            callee = event.get("callee") or {}
            location = event.get("location") or {}
            if (
                callee.get("name") in _HEAP_ALLOCATOR_NAMES
                and location.get("file") == allocation["location"].get("file")
                and location.get("line") == allocation["location"].get("line")
            ):
                return False
        if event.get("event_kind") == "call" and any(
            item.get("usr") == usr for item in event.get("uses", [])
        ):
            callee = event.get("callee") or {}
            if callee.get("name") == "free" and callee.get("is_system_header"):
                continue
            loc = event.get("location") or {}
            call_key = (
                str(callee.get("name") or ""),
                str(loc.get("file") or ""),
                int(loc.get("line") or 0),
                expression,
            )
            if call_key in allowed_call_keys:
                continue
            return False
    return True


def native_heap_witness(
    facts: Mapping[str, Any], *, name: str, site_file: str, site_line: int
) -> SourceObjectWitness | None:
    """Bind a single local heap allocation to a simple, unique native access.

    Loops, aliases, opaque pointer calls, reassignments, macros and compound
    access expressions require a stronger strategy; no name-only fallback. An
    escaped slot address (``&p``) is refused as well: any later indirect write
    can rebind the object, and proving otherwise needs real alias analysis. A
    second heap-allocating call on the allocation's own line is refused too,
    because a sanitizer allocation frame names only file/line and cannot tell
    the two allocations apart.
    """
    bodies = facts.get("functions", [])
    scope = str(facts.get("build_context_id") or "")
    if (
        not scope
        or not facts.get("complete")
        or len(bodies) != 1
        or not re.fullmatch(r"[A-Za-z_]\w*", name)
    ):
        return None
    body = bodies[0]
    if body.get("fact_version") != "zscope.program-events.v7":
        return None
    if _is_cyclic_cfg(body):
        return None
    events = body.get("events", [])
    allocations = [
        e
        for e in events
        if e.get("event_kind") == "call"
        and (e.get("object") or {}).get("name") == name
        and (e.get("callee") or {}).get("name") in {"malloc", "calloc"}
        and (e.get("callee") or {}).get("is_system_header")
    ]
    if len(allocations) != 1:
        return None
    allocation = allocations[0]
    usr = str(allocation["object"].get("usr") or "")
    if not usr or allocation.get("macro_expansion"):
        return None
    if not _pointer_slot_unmodified_and_unescaped(
        events, name=name, usr=usr, allocation=allocation
    ):
        return None
    matched = _match_simple_indexed_access(
        events, name=name, site_file=site_file, site_line=site_line
    )
    if matched is None:
        return None
    access, kind = matched
    location = allocation["location"]
    allocation_site = f"{location['file']}:{location['line']}"
    return SourceObjectWitness(
        ObjectRef(scope, usr, "heap", allocation_site, "single_acyclic_allocation"),
        name,
        f"{site_file}:{site_line}",
        kind,
        str(body.get("owner", {}).get("name") or ""),
        str(access.get("event_id") or ""),
    )


def native_linked_heap_witness(
    facts: Mapping[str, Any],
    caller_facts_list: list[Mapping[str, Any]],
    *,
    name: str,
    site_file: str,
    site_line: int,
) -> SourceObjectWitness | None:
    """Bind a parameter heap access to a unique acyclic caller allocation in a linked TU."""
    bodies = facts.get("functions", [])
    scope = str(facts.get("build_context_id") or "")
    if (
        not scope
        or not facts.get("complete")
        or len(bodies) != 1
        or not re.fullmatch(r"[A-Za-z_]\w*", name)
    ):
        return None
    body = bodies[0]
    if body.get("fact_version") != "zscope.program-events.v7" or _is_cyclic_cfg(body):
        return None
    params = [p for p in (body.get("parameters") or []) if p.get("name") == name]
    if len(params) != 1:
        return None
    param = params[0]
    param_usr = str(param.get("usr") or "")
    param_index = param.get("index")
    if not param_usr or not isinstance(param_index, int) or param_index < 0:
        return None
    events = body.get("events", [])
    if not _pointer_slot_unmodified_and_unescaped(events, name=name, usr=param_usr):
        return None
    matched = _match_simple_indexed_access(
        events, name=name, site_file=site_file, site_line=site_line
    )
    if matched is None:
        return None
    access, kind = matched
    owner = body.get("owner") or {}
    callee_name = str(owner.get("name") or "")
    callee_usr = str(owner.get("usr") or "")
    if not callee_name:
        return None

    unique_calls: dict[tuple[str, str, int, str], tuple[Mapping[str, Any], Mapping[str, Any]]] = {}
    for caller_facts in caller_facts_list:
        if not caller_facts.get("complete"):
            continue
        for caller_body in caller_facts.get("functions", []):
            if caller_body.get("fact_version") != "zscope.program-events.v7":
                continue
            for event in caller_body.get("events", []):
                if event.get("event_kind") != "call":
                    continue
                callee = event.get("callee") or {}
                if callee.get("name") != callee_name:
                    continue
                if callee_usr and callee.get("usr") and callee.get("usr") != callee_usr:
                    continue
                loc = event.get("location") or {}
                call_key = (
                    callee_name,
                    str(loc.get("file") or ""),
                    int(loc.get("line") or 0),
                    str(event.get("expression") or ""),
                )
                unique_calls.setdefault(call_key, (caller_body, event))
    if len(unique_calls) != 1:
        return None
    ((call_key, (caller_body, call_event)),) = unique_calls.items()
    if _is_cyclic_cfg(caller_body) or call_event.get("macro_expansion"):
        return None
    call_args = call_event.get("arguments") or []
    if param_index >= len(call_args):
        return None
    arg_name = str(call_args[param_index] or "").strip()
    if not re.fullmatch(r"[A-Za-z_]\w*", arg_name):
        return None
    caller_events = caller_body.get("events", [])
    allocations = [
        e
        for e in caller_events
        if e.get("event_kind") == "call"
        and (e.get("object") or {}).get("name") == arg_name
        and (e.get("callee") or {}).get("name") in {"malloc", "calloc"}
        and (e.get("callee") or {}).get("is_system_header")
    ]
    if len(allocations) != 1:
        return None
    allocation = allocations[0]
    alloc_usr = str(allocation["object"].get("usr") or "")
    if not alloc_usr or allocation.get("macro_expansion"):
        return None
    if not _pointer_slot_unmodified_and_unescaped(
        caller_events,
        name=arg_name,
        usr=alloc_usr,
        allocation=allocation,
        allowed_call_keys=frozenset({call_key}),
    ):
        return None
    alloc_loc = allocation["location"]
    allocation_site = f"{alloc_loc['file']}:{alloc_loc['line']}"
    caller_name = str((caller_body.get("owner") or {}).get("name") or "")
    if not caller_name:
        return None
    return SourceObjectWitness(
        ObjectRef(scope, alloc_usr, "heap", allocation_site, "single_acyclic_linked_allocation"),
        name,
        f"{site_file}:{site_line}",
        kind,
        callee_name,
        str(access.get("event_id") or ""),
        allocation_function=caller_name,
    )


def native_ubsan_witness(
    facts: Mapping[str, Any], *, name: str, site_file: str, site_line: int
) -> SourceObjectWitness | None:
    """Bind a UBSan candidate site to a concrete non-macro native program event."""
    bodies = facts.get("functions", [])
    scope = str(facts.get("build_context_id") or "")
    cleaned = str(name or "").strip()
    if not scope or not facts.get("complete") or len(bodies) != 1 or not cleaned or site_line < 1:
        return None
    body = bodies[0]
    if body.get("fact_version") != "zscope.program-events.v7":
        return None
    owner = body.get("owner") or {}
    owner_name = str(owner.get("name") or "")
    owner_usr = str(owner.get("usr") or "")
    if not owner_name:
        return None
    line_events = [
        e
        for e in body.get("events", [])
        if (e.get("location") or {}).get("file") == site_file
        and (e.get("location") or {}).get("line") == site_line
        and not e.get("macro_expansion")
    ]
    if not line_events:
        return None
    token_pattern = r"(?<![0-9A-Za-z_])" + re.escape(cleaned) + r"(?![0-9A-Za-z_])"
    symbol_matched = cleaned == owner_name
    matched_event = line_events[0]
    if not symbol_matched:
        for event in line_events:
            expr = str(event.get("expression") or "")
            names = {
                str(item.get("name") or "")
                for item in [
                    *(event.get("defs") or []),
                    *(event.get("uses") or []),
                    *([event["object"]] if isinstance(event.get("object"), Mapping) else []),
                ]
            }
            if cleaned in names or (expr and re.search(token_pattern, expr)):
                symbol_matched = True
                matched_event = event
                break
    if not symbol_matched:
        return None
    return SourceObjectWitness(
        ObjectRef(
            scope,
            owner_usr or owner_name,
            "ubsan_site",
            f"{site_file}:{site_line}",
            "exact_ubsan_site",
        ),
        cleaned,
        f"{site_file}:{site_line}",
        "",
        owner_name,
        str(matched_event.get("event_id") or ""),
    )
