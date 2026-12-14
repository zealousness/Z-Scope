"""Read-only resource directory. Candidate associations never produce contracts.

Resolve calls within the build/link graph before comparing names or types. Keep
every concrete instance, even when identical header implementations share a card.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
import re
from typing import Any, Mapping

from ..config.project_semantics import canonical_digest
from ..semantics.contract_compiler import split_tokens
from ..semantics.contracts import code_tokens
from .primitive_resources import Key, Row

_GET = {
    "alloc",
    "malloc",
    "calloc",
    "memalign",
    "allocate",
    "new",
    "take",
    "obtain",
    "acquire",
    "borrow",
    "open",
    "reserve",
    "checkout",
    "inject",
}
_PUT = {
    "free",
    "deallocate",
    "dealloc",
    "del",
    "delete",
    "put",
    "give",
    "return",
    "recycle",
    "release",
    "close",
    "discard",
    "checkin",
}
_QUERY = {
    "at",
    "query",
    "peek",
    "valid",
    "available",
    "full",
    "contains",
    "count",
    "lookup",
    "capacity",
    "exists",
    "isempty",
    "length",
    "size",
    "index",
    "empty",
}
_DOMAIN = {
    "pool",
    "slab",
    "arena",
    "freelist",
    "handle",
    "allocator",
    "mempool",
    "linalloc",
    "strpool",
}
_LIFE = {"init", "initialize", "create", "destroy", "reset", "fini", "term", "clear", "uninit"}
_WORDS = _GET | _PUT | _DOMAIN | _LIFE | {"realloc", "resize"}
_SUFFIXES = tuple(sorted(_WORDS, key=lambda w: (-len(w), w)))
_DIRECTIONS = (
    ("alloc", "free"),
    ("malloc", "free"),
    ("calloc", "free"),
    ("allocate", "deallocate"),
    ("acquire", "release"),
    ("new", "del"),
    ("new", "delete"),
    ("take", "put"),
    ("borrow", "return"),
    ("create", "destroy"),
    ("open", "close"),
    ("checkout", "checkin"),
)
_CONTAINER = {"queue", "ringbuffer", "bheap", "hashtable", "hashtbl", "getopt", "parser"}
_HEADER = {".h", ".hh", ".hpp", ".hxx", ".inl", ".inc"}
_CAST = re.compile(r"^\s*\(\s*(?:const\s+)?(?:struct\s+)?\w+\s*\**\s*\)\s*(?=\w)")
_MEMBER_CALL = re.compile(r"^([\w.>\-\[\]]+)(?:\.|->)\w+\(")
RESOURCE_ROLES = {"allocator", "deallocator", "reallocator", "io_acquire", "io_release"}


@lru_cache(maxsize=16384)
def words(name: str) -> tuple[str, ...]:
    parts = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    # Preserve acronyms such as XXALLOC while recognizing project prefixes.
    parts = re.sub(r"([A-Z])([A-Z][a-z])", r"\1_\2", parts)
    out = []
    for token in re.findall(r"[a-zA-Z0-9]+", parts):
        word = token.lower()
        if word not in _WORDS and (token.isupper() or len(word) >= 7):
            for suffix in _SUFFIXES:
                if (
                    word.endswith(suffix)
                    and len(word) >= len(suffix) + 2
                    and (token.isupper() or suffix in {"alloc", "malloc", "free", "pool", "handle"})
                ):
                    out.append(word[: -len(suffix)])
                    word = suffix
                    break
        out.append(word)
    return tuple(out)


def _action(name: str) -> str:
    tokens = words(name)
    if not tokens:
        return ""
    if (
        tokens[-1] in _QUERY
        or "valid" in tokens
        or tokens[-1] in {"fulln", "isvalid"}
        or "is" in tokens
    ):
        return "query"
    if set(tokens) & {"set", "grow", "mark", "trim", "find", "search", "link", "insert", "remove"}:
        return "helper"
    if "get" in tokens and set(tokens) & _DOMAIN:
        return "get"
    for w in reversed(tokens):
        if w in {"reset", "clear"}:
            return "bulk_reset"
        if w in {"fini", "term", "uninit", "destroy"}:
            return "destroy"
        if w in {"init", "initialize", "create"}:
            return "init"
        if w in {"realloc", "resize"}:
            return "resize"
        if w in _GET:
            return "get"
        if w in _PUT:
            return "put"
    return ""


def _stem(name: str) -> str:
    return "_".join(w for w in words(name) if w not in _GET | _PUT | _LIFE | {"realloc"})


def _word_pair(left: str, right: str) -> str:
    """A tie breaker only, after usage and structural evidence."""
    return next((x + "/" + y for x, y in _DIRECTIONS if x in words(left) and y in words(right)), "")


def _position(row: Row) -> tuple[int, int]:
    return row.get("line") or 0, row.get("column") or 0


def _identifier(value: str) -> str:
    text = _CAST.sub("", value.strip()).strip(" ()")
    return text if text.isidentifier() else ""


def _declared(callee: Row, build: str, root: Path) -> Row | None:
    """Only project-local declarations with a concrete USR can join a sample."""
    loc = callee.get("declaration") or {}
    path = Path(loc.get("file") or "")
    name = str(callee.get("name") or "")
    sig = str(callee.get("canonical_signature") or "")
    usr = callee.get("usr") or callee.get("referenced_usr")
    if (
        not usr
        or not sig
        or callee.get("has_definition")
        or callee.get("is_system_header")
        or not path.is_absolute()
        or not path.resolve().is_relative_to(root)
        or not loc.get("line")
        or not path.is_file()
    ):
        return None
    ret, _, args = sig.partition("(")
    if "*" in ret:
        kind = "pointer"
    elif ret.strip() == "void":
        kind = "void"
    elif set(ret.split()) <= {"const", "unsigned", "signed", "short", "long", "int", "char"}:
        kind = "integer"
    else:
        # Boolean status, floating point and by-value records are not handles.
        kind = "other"
    params = (
        []
        if args.rstrip(")") in {"", "void"}
        else [f"arg{i}" for i, _ in enumerate(args.rstrip(")").split(","))]
    )
    return dict(
        build_context_id=build,
        usr=usr,
        name=name,
        signature=sig,
        file=str(path),
        line=loc["line"],
        column=loc.get("column") or 1,
        parameters=params,
        records=[],
        return_kind=kind,
        usage_pairs=[],
        changed_parameters=[],
        resource_hint="",
        shared_objects={},
        reads=[],
        writes=[],
        assignments=[],
        calls=[],
        returns=[],
        declaration_only=True,
    )


def _record_calls(
    summaries: dict[Key, Row], targets: dict[Key, Row], edges: Mapping[Key, list[Key]]
) -> None:
    """Collect unique callers, real macro spellings and ordered producer/consumer samples."""
    for key, s in summaries.items():
        resolved = {k[1]: k for k in edges[key]}
        by_value: dict[str, tuple[Key, Row]] = {}
        # Clang enumerates CFG blocks, not necessarily in source order.
        events = [(e, False) for e in s.get("changes", [])] + [(c, True) for c in s["calls"]]
        for call, is_call in sorted(events, key=lambda e: _position(e[0])):
            if not is_call:
                dest = call["target"]
                origin = _identifier(call["value"])
                if dest.isidentifier():
                    prev = by_value.get(origin)
                    by_value.pop(call.get("usr") or dest, None)
                    by_value.pop(dest, None)
                    if prev:
                        by_value[call.get("usr") or dest] = by_value[dest] = prev
                continue
            target = resolved.get(call["usr"], (key[0], call["usr"]))
            if target not in targets or target == key:
                for sym in call["results"] + call.get("result_usrs", []):
                    by_value.pop(sym, None)
                continue
            end = targets[target]
            spelling = re.match(r"(\w+)\s*\(", str(call.get("expression") or ""))
            alias = spelling[1] if spelling and spelling[1] in end["macro_names"] else ""
            caller = {
                "id": s["definition_id"],
                "usr": key[1],
                "build_context_id": key[0],
                "file": s["file"],
                "name": s["name"],
                "line": call.get("line"),
                "entry": alias or end["name"],
            }
            end["callers"].append(caller)
            for i, arg in enumerate(call["arguments"]):
                ident = _identifier(str(arg))
                if not ident:
                    continue
                ids = call.get("argument_usrs", [])
                sym = (ids[i] if i < len(ids) else None) or ident
                if sym not in by_value:
                    continue
                start_key, first = by_value[sym]
                start = targets[start_key]
                if (
                    start_key == target
                    or not first["line"]
                    or not call["line"]
                    or _position(first) >= _position(call)
                    or (start["return_kind"] == "void" and "output_index" not in start)
                ):
                    continue
                args = first["arguments"]
                common = sorted(set(args).intersection(call["arguments"]) - {arg})
                sample = {
                    "caller": key[1],
                    "caller_build": key[0],
                    "caller_id": caller["id"],
                    "file": s["file"],
                    "lines": [first["line"], call["line"]],
                    "object": arg,
                    "common_arguments": common,
                    "acquire_args": args,
                    "release_args": call["arguments"],
                    "release_index": i,
                    "acquire_usrs": first.get("argument_usrs", []),
                    "release_usrs": call.get("argument_usrs", []),
                    "calls": [first.get("expression"), call.get("expression")],
                }
                for endpoint, peer, direction in ((start, target, "get"), (end, start_key, "put")):
                    endpoint["usage_pairs"].append(
                        {**sample, "peer": peer[1], "peer_build": peer[0], "direction": direction}
                    )
            if "output_index" in end:
                # The return value is a status, never the object passed back.
                index = end["output_index"]
                if index < len(call["arguments"]):
                    address = re.fullmatch(r"&\s*(\w+)", call["arguments"][index].strip())
                    ids = call.get("argument_usrs", [])
                    if address and index < len(ids) and ids[index]:
                        by_value[ids[index]] = by_value[address[1]] = target, call
                continue
            for i, sym in enumerate(call["results"]):
                ids = call.get("result_usrs", [])
                uid = (ids[i] if i < len(ids) else None) or sym
                by_value[uid] = by_value[sym] = target, call


def _mutations(s: Row) -> tuple[set[str], dict[str, set[str]]]:
    """Record aliases only for directory search. No proof relies on this approximation."""
    names = s["parameters"]
    origins = {n: n for n in [*names, *s["shared_objects"].values()] if n}
    fields: dict[str, set[str]] = defaultdict(set)
    for _ in range(2):
        for dest, value in s["assignments"]:
            if not dest.isidentifier() or dest in origins:
                continue
            m = re.match(r"[\s&*(]*([A-Za-z_]\w*)\s*(?:->|\.)\s*(\w+)", value)
            if m and m[1] in origins:
                origins[dest] = origins[m[1]]
                fields[origins[m[1]]].add(m[2])
    changed: set[str] = set()
    for dest, _ in s["assignments"]:
        sym = re.match(r"[\s(*&]*([A-Za-z_]\w*)", dest)
        if (
            sym
            and sym[1] in origins
            and (dest.strip() != sym[1] or sym[1] in s["shared_objects"].values())
        ):
            changed.add(origins[sym[1]])
    expressions = [
        *s["returns"],
        *(x for row in s["assignments"] for x in row),
        *(arg for c in s["calls"] for arg in c["arguments"]),
    ]
    for value in expressions:
        if not value or value.startswith('"'):
            continue
        for m in re.finditer(r"(\w+)\s*(?:->|\.)\s*(\w+)", value):
            if m[1] not in origins:
                continue
            symbol = origins[m[1]]
            fields[symbol].add(m[2])
            if value[: m.start()].rstrip().endswith(("++", "--")) or value[
                m.end() :
            ].lstrip().startswith(("++", "--")):
                changed.add(symbol)
    return changed, fields


def _subobject(s: Row, base: str) -> str:
    """Distinguish manager.left.head from manager.right.head.

    Only use a unique embedded object or fixed array index. A dereference
    through a list link is not an embedded manager.
    """
    if not base:
        return ""
    pattern = re.compile(r"\b" + re.escape(base) + r"((?:->|\.)\w+(?:\[\d+\])?|\[\d+\])(\.\w+)?")
    paths = {
        match[1] if match[2] else ""
        for expr in (
            *s["returns"],
            *(v for pair in s["assignments"] for v in pair),
            *(arg for call in s["calls"] for arg in call["arguments"]),
        )
        for match in pattern.finditer(re.sub(r"\s+", "", expr))
    }
    return next(iter(paths)) if len(paths) == 1 else ""


def _returned_head(s: Row, receiver: str) -> bool:
    """Match item = head, head = item->link, return item, including global heads."""
    if not receiver or s["return_kind"] != "pointer":
        return False
    returned = {v.strip() for v in s["returns"] if v.strip().isidentifier()}
    stores = {(dest.strip(), value.strip()) for dest, value in s["assignments"]}
    for item, head in stores:
        if item not in returned or not re.match(r"^" + re.escape(receiver) + r"(?:$|\.|->)", head):
            continue
        if any(dest == head and value.startswith(item + "->") for dest, value in stores):
            return True
    return False


def _classify(s: Row, reason: str, code: str, comment: str) -> None:
    name = s["name"]
    terms = set(words(name))
    action = _action(name)
    params = s["parameters"]
    kind = s["return_kind"]
    changed, fields = _mutations(s)
    s["changed_parameters"] = [i for i, n in enumerate(params) if n in changed]
    roles = set(s["reads"]) | set(s["writes"])
    key_words = set(words(s["signature"])) | terms
    for m in s["macro_names"]:
        key_words.update(words(m))
    note = set(words(comment)) & _WORDS
    s["keywords"] = sorted((key_words & _WORDS) | note)
    s["name_hint"] = bool(terms & (_GET | _PUT | _DOMAIN)) and not (
        terms & _CONTAINER or action in {"helper", "query"}
    )
    if not action:
        actions = {_action(m) for m in s["macro_names"]} - {""}
        if len(actions) == 1:
            action = next(iter(actions))
    # An allocation callback can expose both modes via one field, or two
    # separate fields of the same table (e.g. allocate/deallocate).
    callback = ""
    domain_index = None
    domain_name = ""
    for c in s["calls"]:
        match = re.fullmatch(r"(\w+)(?:\.|->)(\w+)", str(c.get("field") or ""))
        if not match or "@FI@" not in c["usr"]:
            continue
        obj, member = match.groups()
        args = c["arguments"]
        field_role = _action(member)
        if len(args) > 1 and re.fullmatch(r"(?:0|NULL|nullptr)", args[1]) and args[0] in params:
            field_role = "put"
        elif args and args[0] in {"((void *)0)", "0", "NULL", "nullptr"}:
            field_role = "get"
        if action and action != field_role:
            continue
        returned = {name for name in c["results"] if name in params or name.isidentifier()}
        direct = any(c["field"] in value or value.strip() in returned for value in s["returns"])
        if not (
            (field_role == "get" and kind == "pointer" and direct)
            or (field_role == "put" and any(a in params and a != obj for a in args))
        ):
            continue
        if s["writes"] or (not action and len(s["calls"]) > 1):
            continue
        action = field_role
        domain_name = obj
        domain_index = params.index(obj) if obj in params else None
        receiver = c["usr"].partition("@FI@")[0]
        if domain_index is None:
            receiver += ":" + next((u for u, n in s["shared_objects"].items() if n == obj), obj)
        callback = "callback:" + receiver
        s["callback_field"] = member
        s["callback_domain"] = obj
        break

    records = [(i, r) for i, r in enumerate(s["records"]) if r and i < len(params)]
    globals_used = [
        (usr, n)
        for usr, n in s["shared_objects"].items()
        if n in changed or n in fields or usr in s["writes"]
    ]
    domain = callback
    if not domain and len(globals_used) == 1:
        usr, domain_name = globals_used[0]
        domain = "global:" + usr
    # Non-static C++ methods have no formal parameter for the receiving pool.
    # Require actual accesses to fields of the owning record.
    owner = s["usr"].rpartition("@F@")[0]
    if not domain and "@S@" in owner:
        prefix = owner + "@FI@"
        members = {usr[len(prefix) :] for usr in roles if usr.startswith(prefix)}
        if members:
            domain = "record:" + owner
            domain_name = "this"
            fields[domain_name] = members
            if any(usr.startswith(prefix) for usr in s["writes"]):
                changed.add(domain_name)
    if not domain and records:
        # The resource parameter may itself be a record. Prefer the formal
        # whose members represent pool state, never the first pointer by fiat.
        scored = sorted(
            records,
            key=lambda p: (
                not bool(set(words(str(p[1]))) & _DOMAIN),
                params[p[0]] not in changed,
                not fields.get(params[p[0]]),
                p[0],
            ),
        )
        domain_index, record = scored[0]
        domain_name = params[domain_index]
        domain = "record:" + record
    if action == "init" and kind == "pointer":
        result = re.match(r"(?:struct|class)\s+(\w+)\s*\*", s["signature"])
        if result:
            domain = "record:c:@S@" + result[1]
            domain_index, domain_name = None, ""
    if (
        not domain
        and params
        and action
        and (
            reason.startswith("pool_helper_")
            or (
                len(params) >= 2
                and re.search(r"\b\w+_t\s+" + re.escape(params[0]) + r"\b", code.partition("{")[0])
            )
        )
    ):
        # Opaque typedef such as a void* pool passed to related helpers.
        if "*" in s["signature"].partition("(")[2].partition(",")[0] and _stem(name):
            domain_index, domain_name = 0, params[0]
            domain = "opaque:" + _stem(name) + ":" + domain_name

    if not action and not terms & _CONTAINER:
        # Names are optional when both the state and the object are observable.
        if domain_name in changed and _returned_head(s, domain_name):
            s["resource_hint"] = "shared_head_and_return"
        if (
            kind in {"pointer", "integer"}
            and s["returns"]
            and changed
            and (
                s["resource_hint"] in {"shared_head_and_return", "pool_address_and_state"}
                or (fields.get(domain_name) and note & _GET)
            )
        ):
            action = "get"
        elif (
            changed
            and any(v.strip() in params and v.strip() != domain_name for _, v in s["assignments"])
            and domain
        ):
            action = "put"
    if action == "get" and kind != "pointer":
        # Only direct out-pointer stores are supported. Do not use the
        # status code of an ambiguous producer as an integer handle.
        outputs = [
            i
            for i, param in enumerate(params)
            if s["parameter_types"][i].endswith("**")
            and any(re.sub(r"\s+", "", d) == "*" + param for d, _ in s["assignments"])
        ]
        if len(outputs) == 1:
            s["output_index"] = outputs[0]
            kind = "pointer"
        elif outputs or s["signature"].partition("(")[0].strip() in {"_Bool", "bool"}:
            action = ""
    if action == "get" and kind not in {"pointer", "integer"}:
        action = ""
    if action == "put" and not params:
        action = ""
    if action == "put" and domain_index is not None and len(params) == 1:
        # A sole consumed object cannot simultaneously be its own pool.
        domain_index, domain_name, domain = None, "", ""
    if (
        action == "get"
        and kind == "integer"
        and not changed
        and not callback
        and not s.get("declaration_only")
    ):
        action = "query"
    if (terms & _CONTAINER and not terms & _DOMAIN) or (
        not terms & (_GET | _PUT)
        and terms & {"add", "remove", "find", "grow", "set", "trim", "update"}
    ):
        action = ""
    path = _subobject(s, domain_name) if domain.startswith(("global:", "record:")) else ""
    s.update(
        domain_key=domain + path,
        domain_index=domain_index,
        domain_name=domain_name + path,
        member_receiver=domain_name == "this",
        domain_fields=sorted(fields.get(domain_name, ())),
        action=action,
        state_changed=bool(domain_name in changed or callback or reason.startswith("pool_helper_")),
        shared_state=sorted(roles),
        stem=_stem(name),
    )


def _supports(a: Row, b: Row, *, observed: bool) -> bool:
    if a["action"] != "get" or b["action"] not in {"put", "bulk_reset", "destroy"}:
        return False
    if a["domain_key"] and b["domain_key"] and a["domain_key"] != b["domain_key"]:
        return False
    if a["domain_key"].startswith("callback:"):
        if not b.get("callback_field"):
            return False
        return a["callback_field"] == b["callback_field"] or (
            _stem(a["callback_field"]) == _stem(b["callback_field"])
            and _action(a["callback_field"]) == "get"
            and _action(b["callback_field"]) == "put"
        )
    if observed:
        return True
    if not a["domain_key"] or a["domain_key"] != b["domain_key"]:
        return False
    if not a["state_changed"] or not (b["state_changed"] or b["action"] == "destroy"):
        return False
    shared_fields = set(a["domain_fields"]) & set(b["domain_fields"])
    if not a["domain_fields"] or not b["domain_fields"]:
        shared_fields.update(set(a["shared_state"]) & set(b["shared_state"]))
    if not shared_fields and (
        a["stem"] != b["stem"] or (a["domain_fields"] and b["domain_fields"])
    ):
        return False
    explicit = _action(a["name"]) == "get" and _action(b["name"]) in {
        "put",
        "bulk_reset",
        "destroy",
    }
    if not explicit and not (
        set(a["keywords"]) & _DOMAIN
        or set(b["keywords"]) & _DOMAIN
        or a["resource_hint"] in {"shared_head_and_return", "pool_address_and_state"}
    ):
        return False
    if not a["keywords"] and not b["keywords"] and not shared_fields:
        return False
    return True


def _declared_receiver(a: Row, b: Row, result: int) -> list[tuple[int, int]]:
    """A declaration may still expose an explicit manager on both sides."""
    return [
        (i, j)
        for i, left in enumerate(a["parameter_types"])
        for j, right in enumerate(b["parameter_types"])
        if j != result
        and left.endswith(("*", "&"))
        and left.removeprefix("const") == right.removeprefix("const")
        and a["domain_index"] in (None, i)
        and b["domain_index"] in (None, j)
    ]


def _member_receiver(expr: str, owner: str, caller: str) -> str:
    call = re.sub(r"\s+", "", expr)
    match = _MEMBER_CALL.match(call)
    if match:
        return match[1]
    if re.match(r"^\w+\(", call) and caller.startswith(owner + "@F@"):
        return "this"
    return ""


def _samples(a: Row, b: Row, *, lifetime: bool = False) -> tuple[list[Row], list[Row]]:
    same, conflicts = [], []
    for sample in a["usage_pairs"]:
        if (
            sample["direction"] != "get"
            or sample["peer"] != b["usr"]
            or sample["peer_build"] != b["build_context_id"]
        ):
            continue
        if lifetime:
            same.append(sample)
            continue
        left, right = a["domain_index"], b["domain_index"]
        if right == sample["release_index"]:
            continue
        if a["member_receiver"] or b["member_receiver"]:
            if not (a["member_receiver"] and b["member_receiver"]):
                continue
            owner = a["usr"].rpartition("@F@")[0]
            x_name, y_name = [
                _member_receiver(expr, owner, sample["caller"]) for expr in sample["calls"]
            ]
            if not x_name or not y_name:
                continue
            if x_name != y_name:
                conflicts.append(sample)
                continue
        if a.get("declaration_only") or b.get("declaration_only"):
            receivers = _declared_receiver(a, b, sample["release_index"])
            if len(receivers) > 1:
                continue
            if receivers:
                left, right = receivers[0]
        if left is not None and right is not None:
            args, kwargs = sample["acquire_args"], sample["release_args"]
            if left >= len(args) or right >= len(kwargs):
                continue
            x, y = sample["acquire_usrs"], sample["release_usrs"]
            different = (
                left < len(x) and right < len(y) and x[left] and y[right] and x[left] != y[right]
            )
            if args[left] != kwargs[right] or different:
                conflicts.append(sample)
                continue
        same.append(sample)
    return same, conflicts


def _pair(
    a: Row, b: Row, same: list[Row], conflicts: list[Row], *, lifetime: bool = False
) -> Row | None:
    if (not lifetime and not _supports(a, b, observed=bool(same))) or (conflicts and not same):
        return None
    out = a.get("output_index")
    if out is not None and (not same or lifetime or b["action"] != "put"):
        return None
    allowed = [i for i in range(len(b["parameters"])) if lifetime or i != b["domain_index"]]
    if lifetime or b["action"] == "put":
        slots = {s["release_index"] for s in same}
        if len(slots) > 1 or not allowed:
            return None
        # A shared dispatcher may consume both buffers and structured objects.
        # Never pair a raw allocation with a typed object destructor by name.
        output = (
            a["parameter_types"][out][:-1]
            if out is not None
            else a["signature"].partition("(")[0].replace(" ", "")
        )
        compatible = []
        for i in allowed:
            expected = b["parameter_types"][i].replace(" ", "").removeprefix("const")
            if expected == output.removeprefix("const") or (
                expected == "void*" and output.endswith("*")
            ):
                compatible.append(i)
        if not compatible:
            return None
        if not slots and len(compatible) > 1:
            return None
        index = next(iter(slots), compatible[0])
        if index not in compatible:
            return None
        if lifetime:
            kind = "lifetime" if a["action"] == "init" or b["action"] == "destroy" else "allocation"
        elif out is None and a["return_kind"] == "integer":
            kind = "handle"
        elif (
            a["domain_key"].startswith(("opaque:", "callback:"))
            or not a["domain_key"]
            or (a["root_exposure"] and b["root_exposure"])
        ):
            kind = "allocation"
        else:
            kind = "pool"
        carrier = b["parameters"][index]
    else:
        if a["return_kind"] != "pointer":
            return None
        kind = "bulk_reset" if b["action"] == "bulk_reset" else "bulk_destroy"
        carrier = ""
    return {
        "kind": kind,
        "acquire": a["definition_id"],
        "release": b["definition_id"],
        "carrier": carrier,
        **({"output_parameter": a["parameters"][out]} if out is not None else {}),
        "word_pair": _word_pair(a["name"], b["name"]),
        "samples": same,
        "counterexamples": conflicts,
    }


@dataclass
class CatalogPlan:
    groups: list[Row] = field(default_factory=list)
    tasks: list[Row] = field(default_factory=list)
    covered: set[Key] = field(default_factory=set)
    blocked: set[Key] = field(default_factory=set)
    endpoints: dict[Key, Row] = field(default_factory=dict)
    max_input_chars: int = 48000
    max_reply_tokens: int = 4096


def build_catalog(
    plan: CatalogPlan,
    summaries: dict[Key, Row],
    items: Mapping[Key, Any],
    edges: Mapping[Key, list[Key]],
    roots: Mapping[Key, list[Row]],
    selected: dict[Key, str],
    retained: set[Key],
    consumers: Mapping[str, list[Row]],
    root: Path,
) -> None:
    """Organize candidates before queueing. Only same-body header definitions may fold."""
    targets = plan.endpoints = dict(summaries)
    known = {k[1] for k in items}
    for key, item in items.items():
        body: Row = next(iter(item[2].get("functions", [])), {})
        for e in body.get("events", []):
            c = e.get("callee") or {}
            usr = c.get("usr") or c.get("referenced_usr")
            if (
                not usr
                or usr in known
                or (key[0], usr) in targets
                or c.get("value_kind") == "field"
            ):
                continue
            if c.get("is_system_header") or c.get("has_definition"):
                continue
            if any(r["symbol"]["name"] == c.get("name") for r in roots[key]):
                continue
            dec = _declared(c, key[0], root)
            if dec:
                targets[key[0], usr] = dec

    @lru_cache(maxsize=32)
    def lines(file: str) -> list[str]:
        try:
            return Path(file).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return []

    code = {}

    shared_names: dict[tuple[str, str, str], set[str]] = defaultdict(set)
    for key, s in summaries.items():
        for usr, name in s["shared_objects"].items():
            shared_names[key[0], s["file"], name].add(usr)
    for key, s in targets.items():
        # A call through a field may omit its global base from the call's
        # uses. Use only a unique native receiver from the same file/build.
        for call in s["calls"]:
            receiver = str(call.get("field") or "").partition(".")[0]
            names = shared_names.get((key[0], s["file"], receiver), set())
            if receiver not in s["parameters"] and len(names) == 1:
                s["shared_objects"][next(iter(names))] = receiver
        item = items.get(key)
        file = s["file"]
        pos = s["line"] or 1
        source = lines(file)
        if item:
            code[key] = str(item[1].get("code") or "")
        else:
            declaration = "\n".join(source[pos - 1 : pos + 5])
            offset = declaration.rfind(";", 0, s["column"] - 1) + 1
            code[key] = declaration[offset:].partition(";")[0].strip() + ";"
        sig = code_tokens(s["signature"])
        types = (
            ["".join(part) for part in split_tokens(sig[sig.index("(") + 1 : -1], ",")]
            if "(" in sig
            else []
        )
        s["parameter_types"] = (
            types if len(types) == len(s["parameters"]) else [""] * len(s["parameters"])
        )
        before = source[max(0, pos - 5) : pos - 1]
        notes = [l for l in before if l.lstrip().startswith(("//", "/*", "*"))]
        notes += re.findall(r"//[^\n]*|/\*.*?\*/", code[key], flags=re.S)
        s["callers"] = []
        s["usage_pairs"] = []
        s["macro_names"] = sorted(
            {
                c["name"]
                for c in consumers.get(s["name"], [])
                if "name" in c and key[0] in c["builds"]
            }
        )
        # An inline function with alternate macro expansions is different even
        # when its original spelling is identical. TU-local storage also differs.
        inline = bool(
            item
            and Path(file).suffix.lower() in _HEADER
            and (item[1].get("is_static") or "inline" in code[key].partition("{")[0])
            and not s["shared_objects"]
        )
        identity = [file, key[1], s["signature"], code[key]]
        if inline and item is not None:
            identity.append(item[2].get("functions"))
        else:
            identity.append(key[0])
        s["definition_id"] = canonical_digest(identity)[:24]
        _classify(s, selected.get(key, ""), code[key], " ".join(notes)[:1600])
        s["root_exposure"] = selected.get(key) in {"public_root_effect", "public_callee_effect"}
    _record_calls(summaries, targets, edges)

    # Attach forwarding wrappers to the actual functions; retain individual
    # caller sets, since the public spelling may be the most widely used one.
    forwards: dict[Key, Key] = {}
    for key, s in summaries.items():
        unique = set(edges[key])
        if len(unique) != 1 or s["writes"] or s["state_changed"]:
            continue
        callee = next(iter(unique))
        if key == callee:
            continue
        calls = [c for c in s["calls"] if c["usr"] == callee[1]]
        if len(calls) != 1 or len(s["calls"]) != 1:
            continue
        call = calls[0]
        if [_identifier(str(v)) for v in call["arguments"]] != s["parameters"]:
            continue
        origin = targets[callee]
        if s["return_kind"] == "void":
            if not call["arguments"] or not s["parameters"]:
                continue
        elif len(s["returns"]) != 1 or not (
            set(code_tokens(s["returns"][0])) & (set(call["results"]) | {call["name"]})
        ):
            continue
        if origin["return_kind"] == s["return_kind"]:
            forwards[key] = callee
    aliases: dict[Key, list[Key]] = defaultdict(list)
    canonical: dict[Key, Key] = {}
    for key in forwards:
        node, seen = key, set()
        while node in forwards and node not in seen:
            seen.add(node)
            node = forwards[node]
        if node not in seen:
            aliases[node].append(key)
            summaries[key]["wraps"] = targets[node]["definition_id"]
            canonical[key] = node

    # Preserve the real call spelling for the reader. For a strictly
    # position-preserving chain the same sample also connects its two roots.
    for key, s in targets.items():
        for sample in list(s["usage_pairs"]):
            if sample["direction"] != "get" or "via" in sample:
                continue
            peer = sample["peer_build"], sample["peer"]
            if key not in canonical and peer not in canonical:
                continue
            start, end = canonical.get(key, key), canonical.get(peer, peer)
            if start == end:
                continue
            targets[start]["usage_pairs"].append(
                {
                    **sample,
                    "peer_build": end[0],
                    "peer": end[1],
                    "via": [key, peer],
                }
            )

    domains: dict[tuple[str, str], list[Key]] = defaultdict(list)
    for key, s in targets.items():
        if s["domain_key"] and "wraps" not in s and not s.get("declaration_only"):
            domains[key[0], s["domain_key"]].append(key)
    grouped: dict[tuple[str, str], list[Row]] = defaultdict(list)
    considered: set[tuple[Key, Key]] = set()

    def consider(left: Key, right: Key, domain: str, *, lifetime: bool = False) -> None:
        if (left, right) in considered or left == right or {left, right} & plan.blocked:
            return
        if {left, right} <= retained:
            return
        a, b = targets[left], targets[right]
        same, conflicts = _samples(a, b, lifetime=lifetime)
        pair = _pair(a, b, same, conflicts, lifetime=lifetime)
        if not pair:
            return
        considered.add((left, right))
        if not domain:
            domain = "usage:" + a["definition_id"]
        grouped[left[0], domain].append({**pair, "left": left, "right": right})

    for (build, domain), members in domains.items():
        gets = [k for k in members if targets[k]["action"] == "get"]
        puts = [k for k in members if targets[k]["action"] in {"put", "bulk_reset"}]
        if not puts:
            puts = [k for k in members if targets[k]["action"] == "destroy"]
        for left in gets:
            for right in puts:
                consider(left, right, domain)
    # Constructors/destructors consume the returned object itself. Keep this
    # relation separate from borrowing from a receiver or clearing its contents.
    lifetime_ends: dict[Key, list[Key]] = defaultdict(list)
    for key, s in targets.items():
        if (
            s["action"] in {"put", "destroy"}
            and s["root_exposure"]
            and s["stem"]
            and "wraps" not in s
        ):
            lifetime_ends[key[0], s["stem"]].append(key)
    for key, a in targets.items():
        if (
            a["action"] in {"init", "get"}
            and a["return_kind"] == "pointer"
            and a["root_exposure"]
            and "wraps" not in a
        ):
            for end in lifetime_ends.get((key[0], a["stem"]), []):
                consider(key, end, "lifetime:" + a["stem"], lifetime=True)
    for key, a in targets.items():
        for sample in a["usage_pairs"]:
            if sample["direction"] != "get":
                continue
            peer = sample["peer_build"], sample["peer"]
            b = targets[peer]
            if "wraps" in a or "wraps" in b:
                continue
            if not (a["keywords"] or b["keywords"] or a["state_changed"] or b["state_changed"]):
                continue
            if (
                a["action"] == "init"
                and a["return_kind"] == "pointer"
                and b["action"] in {"put", "destroy"}
                and a["stem"] == b["stem"]
                and not (key[0], a["domain_key"]) in grouped
            ):
                consider(key, peer, "lifetime:" + a["stem"], lifetime=True)
                continue
            if (a["action"] or b["action"]) and not (
                set(words(a["name"])) | set(words(b["name"]))
            ) & _CONTAINER:
                if not a["action"] and a["return_kind"] == "pointer" and b["action"] == "put":
                    a["action"] = "get"
                if not b["action"] and a["action"] == "get" and b["state_changed"]:
                    b["action"] = "put"
            consider(key, peer, a["domain_key"] or b["domain_key"])

    from .primitive_catalog_model import prepare_groups

    prepare_groups(plan, grouped, domains, aliases, code, items, consumers)
    # Keep unpaired, outward resource effects. A query, helper or name alone
    # cannot justify a separate request. This also gates the second review path.
    for key, reason in list(selected.items()):
        s = summaries[key]
        keep = reason in {
            "public_root_effect",
            "public_callee_effect",
            "pool_address_and_state",
            "shared_storage_return",
        } or (
            s["state_changed"]
            and s["action"] in {"get", "put"}
            and (
                set(s["keywords"]) & _DOMAIN
                or reason == "paired_callbacks"
                or (reason == "handle_table_transition" and _action(s["name"]) == "get")
            )
        )
        if (
            key in plan.covered
            or key in plan.blocked
            or not keep
            or (
                s["action"] == "query"
                and reason not in {"public_root_effect", "public_callee_effect"}
            )
        ):
            selected.pop(key)


def coverage(callers: list[Row], samples: list[Row]) -> Row:
    files = {c["file"] for c in callers}
    return {
        "caller_count": len({c["id"] for c in callers}),
        "paired_callers": len({s["caller_id"] for s in samples}),
        "file_count": len(files),
        "module_count": len({str(Path(f).parent) for f in files}),
    }


def representative_samples(samples: list[Row]) -> list[Row]:
    """Use two different callers when possible; full observations stay in the summaries."""
    seen: set[str] = set()
    kept = []
    for sample in samples:
        if sample["caller_id"] not in seen:
            kept.append(sample)
            seen.add(sample["caller_id"])
        if len(kept) == 2:
            break
    return kept


def _rank(pair: Row) -> tuple[Any, ...]:
    return (
        *(-pair[k] for k in ("caller_count", "paired_callers", "file_count", "module_count")),
        -pair.get("public", 0),
        -bool(pair.get("word_pair")),
        pair["acquire"],
        pair["release"],
    )


def _entry(api: Row, peers: dict[str, Row]) -> tuple[str, list[Row]]:
    family = [api, *(p for p in peers.values() if p.get("wraps") == api.get("definition_id"))]
    # Do not count the transfer from a facade into its own implementation.
    # Other operations (e.g. realloc calling allocate) are real consumers.
    forwarding = {p["definition_id"] for p in family}
    callers = [c for p in family for c in p["callers"] if c["id"] not in forwarding]
    spellings = {p["name"] for p in family} | {c["entry"] for c in callers}
    main = min(
        spellings,
        key=lambda n: (
            "__" in n and any("__" not in m for m in spellings),
            -len({c["id"] for c in callers if c["entry"] == n}),
            n not in api.get("macro_names", []),
            n.startswith("_") or "__" in n,
            n != api["name"],
            n,
        ),
    )
    return main, callers


def rank_group(group: Row, pairs: list[Row]) -> None:
    """Rank at the directory boundary, without rewriting contract/variant evidence."""
    peers = {api["definition_id"]: api for api in group["interfaces"] if api.get("definition_id")}
    rows = []
    users: dict[str, Row] = {}
    examples = []
    for pair in pairs:
        if pair["acquire"] not in peers or pair["release"] not in peers:
            continue
        a, b = peers[pair["acquire"]], peers[pair["release"]]
        first, gets = _entry(a, peers)
        second, puts = _entry(b, peers)
        samples = pair.get("samples", [])
        sites = gets + puts
        users.update({c["id"]: c for c in sites})
        examples.extend(samples)
        rows.append(
            {
                **pair,
                "acquire_id": pair["acquire"],
                "release_id": pair["release"],
                "acquire": first,
                "release": second,
                "public": int("__" not in first) + int("__" not in second),
                **coverage(sites, samples),
                "_users": {c["id"] for c in sites},
            }
        )
    selected, extras = [], []
    seen: set[str] = set()
    for row in sorted(rows, key=_rank):
        if row["kind"] not in seen:
            selected.append(row)
            seen.add(row["kind"])
        else:
            extras.append(row)
    covered = {u for r in selected for u in r["_users"]}
    extras.sort(key=lambda r: (-len(r["_users"] - covered), _rank(r)))
    for row in rows:
        row.pop("_users")
        row["samples"] = representative_samples(row.get("samples", []))
        if "counterexamples" in row:
            row["counterexamples"] = representative_samples(row["counterexamples"])
    # An endpoint can appear in both a recommended and an optional pair.
    # Limit display examples without mutating the other card's caller set.
    group["interfaces"] = [
        {**api, "callers": list({c["id"]: c for c in api["callers"]}.values())[:2]}
        for api in group["interfaces"]
    ]
    group.update(
        primary_pairs=selected, other_pairs=extras, **coverage(list(users.values()), examples)
    )
    group["caller_ids"] = sorted(users)
    group["paired_ids"] = sorted({s["caller_id"] for s in examples})
    group["caller_files"] = sorted({c["file"] for c in users.values()})


def verified_directory(groups: list[Row], summaries: dict[Key, Row]) -> list[Row]:
    """Rank only existing, explicitly paired native results. Do not infer authority."""
    cards: dict[str, Row] = {}
    for g in groups:
        build = g["build_context_id"]
        for api in g["interfaces"]:
            s = summaries[build, api["usr"]]
            for field_name in ("definition_id", "callers", "macro_names", "wraps"):
                api[field_name] = s.get(field_name)
            api["variants"] = [{"build_context_id": build, "usr": api["usr"]}]
        identity = canonical_digest(
            [
                g["resource_family"],
                g["protocol"],
                sorted(
                    (a["definition_id"], a["operation"], sorted(a["pairs"]))
                    for a in g["interfaces"]
                ),
            ]
        )[:24]
        if identity not in cards:
            cards[identity] = {**g, "id": identity, "status": "verified"}
        else:
            current = {a["definition_id"]: a for a in cards[identity]["interfaces"]}
            for a in g["interfaces"]:
                prior = current[a["definition_id"]]
                prior["variants"].extend(a["variants"])
                prior["callers"] = prior["callers"] + a["callers"]
                prior["macro_names"] = sorted(set(prior["macro_names"]) | set(a["macro_names"]))
    for g in cards.values():
        pairs = []
        by_name: dict[str, list[Row]] = defaultdict(list)
        for api in g["interfaces"]:
            api.update(coverage(api["callers"], []))
            by_name[api["name"]].append(api)
        for start in g["interfaces"]:
            if start["operation"] not in {
                "allocator",
                "allocate",
                "borrow",
                "open",
                "io_acquire",
                "acquire",
            }:
                continue
            for peer in start["pairs"]:
                if len(by_name[peer]) != 1:
                    continue
                end = by_name[peer][0]
                if end["operation"] not in {
                    "deallocator",
                    "release",
                    "return_to_pool",
                    "close",
                    "io_release",
                }:
                    continue
                examples = []
                conflicts = []
                for v in start["variants"]:
                    key = v["build_context_id"], v["usr"]
                    peer = v["build_context_id"], end["usr"]
                    if peer not in summaries:
                        continue
                    matched, different = _samples(summaries[key], summaries[peer])
                    examples.extend(matched)
                    conflicts.extend(different)
                pairs.append(
                    {
                        "kind": g["protocol"],
                        "acquire": start["definition_id"],
                        "release": end["definition_id"],
                        "samples": examples,
                        "counterexamples": conflicts,
                    }
                )
        rank_group(g, pairs)
    return sorted(
        cards.values(),
        key=lambda g: (-g["caller_count"], -g["paired_callers"], -g["file_count"], g["id"]),
    )
