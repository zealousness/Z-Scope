"""Local memory diagnostics from a single instantiated Clang CFG."""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Iterator, NamedTuple


class LifetimeOperation(NamedTuple):
    kind: str
    subject: tuple
    name: str
    api: str
    site: dict


class NativeMemoryFacts:
    def __init__(self, body: dict[str, Any]):
        self.body = body
        self.memory = body["memory_bounds"]
        self.edges: dict[int, list[dict]] = defaultdict(list)
        for edge in body["cfg_edges"]:
            self.edges[edge["from"]].append(edge)
        self.system = {
            e["callee"]["usr"]
            for e in body["events"]
            if e.get("event_kind") == "call"
            and (e.get("callee") or {}).get("is_system_header")
        }

    def reachable(
        self,
        start: int,
        dest: int,
        *,
        skip: tuple[int, int] | None = None,
        blocked: set[int] | None = None,
    ) -> bool:
        work = [start]
        seen = set(blocked or ())
        while work:
            block = work.pop()
            if block in seen or block < 0:
                continue
            if block == dest:
                return True
            seen.add(block)
            work.extend(e["to"] for e in self.edges.get(block, ()) if (block, e["to"]) != skip)
        return False

    @staticmethod
    def _comparison_controls_edge(cmp: dict, edge: dict) -> bool:
        """Return True when ``cmp`` determines the boolean outcome of ``edge``.

        Handles both standalone branch predicates (``if (a < b)``) and the
        rightmost comparison of a short-circuit ``&&`` / ``||`` chain
        (``if (len < 0 || len > cap)`` or ``if (len >= 0 && len <= cap)``),
        where Clang's CFG ensures ``cmp["block"]`` is only reached when all
        preceding short-circuit operands did not short-circuit.
        """
        cond = edge.get("condition", "").strip()
        if not cond or any(op in cond for op in ("?", "!(", ",")):
            return False
        cond_loc = edge.get("condition_location")
        cond_end = edge.get("condition_end")
        if cond_loc and cond_end:
            if cond_loc == cmp["location"] and cond_end == cmp.get("end"):
                return not any(op in cond for op in ("&&", "||"))
            if (
                cond_end == cmp.get("end")
                and isinstance(cond_loc.get("offset"), int)
                and isinstance(cmp["location"].get("offset"), int)
                and cond_loc["offset"] < cmp["location"]["offset"]
                and ("&&" in cond or "||" in cond)
            ):
                stripped = cond
                while stripped.startswith("(") and stripped.endswith(")"):
                    depth = 0
                    wraps = True
                    for idx, ch in enumerate(stripped):
                        if ch == "(":
                            depth += 1
                        elif ch == ")":
                            depth -= 1
                            if depth == 0 and idx != len(stripped) - 1:
                                wraps = False
                                break
                    if not wraps:
                        break
                    stripped = stripped[1:-1].strip()
                depth = 0
                split_pos = -1
                i = 0
                while i < len(stripped) - 1:
                    ch = stripped[i]
                    if ch == "(":
                        depth += 1
                    elif ch == ")":
                        depth = max(0, depth - 1)
                    elif depth == 0 and stripped[i : i + 2] in {"&&", "||"}:
                        split_pos = i
                        i += 2
                        continue
                    i += 1
                if split_pos >= 0:
                    rhs_text = stripped[split_pos + 2 :].strip()
                    if (
                        rhs_text
                        and not rhs_text.startswith("!")
                        and cmp["op"] in rhs_text
                        and not any(op in rhs_text for op in ("&&", "||", "?", ","))
                    ):
                        return True
            return False
        return not any(op in cond for op in ("&&", "||"))

    def _guarded(self, site: dict, lhs: dict, rhs: dict | int, valid: set[str],
                 *, comparison: dict | None = None) -> bool:
        uid = lhs.get("usr")
        if not uid:
            return False
        inverse = {"<": ">=", "<=": ">", ">": "<=", ">=": "<", "==": "!=", "!=": "=="}
        for cmp in [comparison] if comparison is not None else self.memory["comparisons"]:
            left, other = cmp["left"], cmp["right"]
            relation = cmp["op"]
            if relation not in inverse:
                continue
            if left.get("usr") != uid:
                if other.get("usr") != uid:
                    continue
                other = left
                relation = {"<": ">", "<=": ">=", ">": "<", ">=": "<=", "==": "==", "!=": "!="}[
                    relation
                ]
            if isinstance(rhs, int):
                if other.get("constant") is None:
                    continue
                bound = int(other["constant"])
            elif not rhs.get("usr") or rhs["usr"] != other.get("usr"):
                continue
            edges = self.edges.get(cmp["block"], ())
            for edge in edges:
                if edge["branch"] not in {"true", "false"} or len(edges) != 2:
                    continue
                if not self._comparison_controls_edge(cmp, edge):
                    continue
                inputs = {uid, rhs.get("usr") if isinstance(rhs, dict) else None} - {None}
                if any(
                    s.get("target_usr") in inputs
                    and cmp["location"]["offset"]
                    < s["location"]["offset"]
                    < site["location"]["offset"]
                    for s in self.memory["assignments"]
                ):
                    continue
                op = relation if edge["branch"] == "true" else inverse[relation]
                implies = op in valid
                if isinstance(rhs, int):
                    implies = (
                        (op in {"<", "<=", "=="} and "<=" in valid and bound - (op == "<") <= rhs)
                        or (
                            op in {">", ">=", "=="} and ">=" in valid and bound + (op == ">") >= rhs
                        )
                        or (op == "==" and "==" in valid and bound == rhs)
                    )
                if implies and not self.reachable(
                    self.body["cfg_entry"], site["block"], skip=(edge["from"], edge["to"])
                ):
                    return True
        return False

    def allocation_upper_bounds(self, site: dict, value: dict) -> list[dict]:
        """Return dominating constant caps for this unsigned, non-escaped scalar."""
        uid = value.get("usr")
        if (
            not uid
            or not value.get("is_unsigned")
            or value.get("storage") not in {"parameter", "local"}
        ):
            return []
        # Address-taken operands can change without a direct assignment. Only
        # use an unmodified scalar here, including across loop back-edges.
        effects = self.memory.get("scalar_effects")
        if effects is None or any(effect["usr"] == uid for effect in effects):
            return []
        if site["block"] < 0 or not self.reachable(self.body["cfg_entry"], site["block"]):
            return []
        if any(
            uid in (arg.get("pointer_inputs") or ()) or arg.get("operand_usr") == uid
            for call in self.memory["calls"]
            for arg in call["arguments"]
        ):
            return []
        if any(a.get("target_usr") == uid for a in self.memory["assignments"]):
            return []
        rows = []
        for cmp in self.memory["comparisons"]:
            for left, right in (("left", "right"), ("right", "left")):
                bound = cmp[right].get("constant")
                if cmp[left].get("usr") != uid or not str(bound).isdecimal():
                    continue
                if self._guarded(site, value, int(bound), {"<=", "<", "=="}, comparison=cmp):
                    rows.append({"upper_bound": int(bound), "comparison_site": cmp["location"]})
        return rows

    def _allocation_or_copy_size_sink(self, context: dict) -> bool:
        if context.get("kind") != "call_argument" or context.get("callee_usr") not in self.system:
            return False
        slots = {
            "malloc": (0,),
            "calloc": (0, 1),
            "realloc": (1,),
            "memcpy": (2,),
            "memmove": (2,),
            "memset": (2,),
            "read": (2,),
            "recv": (2,),
            "strncpy": (2,),
        }
        return any(
            c["callee_usr"] == context["callee_usr"]
            and context["index"] in slots.get(c["callee"], ())
            for c in self.memory["calls"]
        )

    def _size_sink(self, context: dict) -> bool:
        if context.get("kind") == "array_index":
            return True
        return self._allocation_or_copy_size_sink(context)

    def _feeds_size(self, row: dict, *, include_array_index: bool = True) -> bool:
        ctx = row["context"]
        sink_fn = self._size_sink if include_array_index else self._allocation_or_copy_size_sink
        if sink_fn(ctx):
            return True
        uid = ctx.get("target_usr")
        if not uid or ctx.get("kind") != "assignment":
            return False
        for call in self.memory["calls"]:
            start, end = row["location"]["offset"], call["location"]["offset"]
            if row["block"] != call["block"] or start >= end:
                continue
            if any(
                s.get("target_usr") == uid and start < s["location"]["offset"] < end
                for s in self.memory["assignments"]
            ):
                continue
            if any(
                a.get("usr") == uid
                and self._allocation_or_copy_size_sink(
                    {"kind": "call_argument", "index": i, "callee_usr": call["callee_usr"]}
                )
                for i, a in enumerate(call["arguments"])
            ):
                return True
        return False

    def _is_safe_fixed_table_index_narrowing(self, cast: dict) -> bool:
        """True when an unsigned narrowing cast indexes a fixed table >= type domain (e.g., uint8_t -> T[256])."""
        ctx = cast.get("context") or {}
        if ctx.get("kind") != "array_index":
            return False
        after = cast.get("to") or {}
        if not after.get("is_unsigned") or not after.get("bits") or after["bits"] > 16:
            return False
        domain = 1 << int(after["bits"])
        cast_offset = (cast.get("location") or {}).get("offset")
        if cast_offset is None:
            return False
        arrays = self.memory.get("array_decls") or {}
        for deref in self.memory.get("derefs") or ():
            if deref.get("kind") != "subscript" or deref.get("block") != cast.get("block"):
                continue
            d_start = (deref.get("location") or {}).get("offset")
            d_end = (deref.get("end") or {}).get("offset")
            if d_start is None or d_end is None or not (d_start <= cast_offset <= d_end):
                continue
            base_usr = (deref.get("base") or {}).get("usr")
            arr = arrays.get(base_usr) if base_usr else None
            if arr and int(arr.get("count") or 0) >= domain:
                return True
        return False

    def _is_safe_min_clamp_narrowing(self, cast: dict, minimum: int, limit: int) -> bool:
        """True when a narrowing cast comes from a min-clamp (e.g., ``FFMIN(wide, narrow)``)
        whose clamping branch already fits within the destination type's upper bound."""
        before = cast.get("from") or {}
        if before.get("kind") != "ConditionalOperator":
            return False
        macro = str(before.get("macro_name") or "")
        if macro not in {"FFMIN", "MIN", "min"}:
            return False
        loc = cast.get("location") or {}
        line, offset = loc.get("line"), loc.get("offset")
        if line is None or offset is None:
            return False

        def _operand_fits_upper(operand: dict) -> bool:
            const = operand.get("constant")
            if const is not None:
                try:
                    cval = int(str(const))
                    return minimum <= cval <= limit
                except (TypeError, ValueError):
                    return False
            orig = operand.get("operand_type") or operand
            bits = int(orig.get("bits") or 0)
            if bits <= 0 or bits >= 64:
                return False
            is_u = bool(orig.get("is_unsigned"))
            op_max = (1 << (bits - (0 if is_u else 1))) - 1
            return op_max <= limit

        for cmp in self.memory.get("comparisons") or ():
            cloc = cmp.get("location") or {}
            if cloc.get("line") != line or cloc.get("offset") != offset:
                continue
            if cmp.get("op") not in {">", "<", ">=", "<="}:
                continue
            if _operand_fits_upper(cmp.get("left") or {}) or _operand_fits_upper(
                cmp.get("right") or {}
            ):
                return True
        return False

    def _unsigned_widened_operand_max(self, op: dict) -> int | None:
        """If ``op['left']`` was widened from a narrower unsigned scalar, return its max value."""
        left = op.get("left") or {}
        uid = left.get("usr")
        res_bits = int((op.get("result") or {}).get("bits") or 0)
        if not uid or res_bits <= 0:
            return None
        orig = left.get("operand_type") or left
        orig_bits = int(orig.get("bits") or 0)
        if orig.get("is_unsigned") and 0 < orig_bits < res_bits:
            return (1 << orig_bits) - 1
        op_start = (op.get("location") or {}).get("offset")
        op_end = (op.get("end") or {}).get("offset")
        if op_start is None or op_end is None:
            return None
        for cast in self.memory.get("casts") or ():
            if cast.get("block") != op.get("block"):
                continue
            c_off = (cast.get("location") or {}).get("offset")
            if c_off is None or not (op_start <= c_off <= op_end):
                continue
            c_from = cast.get("from") or {}
            if (
                c_from.get("usr") == uid
                and c_from.get("is_unsigned")
                and 0 < int(c_from.get("bits") or 0) < res_bits
            ):
                return (1 << int(c_from["bits"])) - 1
        return None

    def integer_sinks(self) -> Iterator[tuple[str, dict]]:
        for op in self.memory["arith_ops"]:
            if (
                op["op"] == "-"
                and op["result"].get("is_unsigned")
                and self._feeds_size(op)
                and op["left"].get("usr")
                and op["right"].get("usr")
                and op["left"]["usr"] != op["right"]["usr"]
                and not self._guarded(op, op["left"], op["right"], {">", ">=", "=="})
            ):
                yield "underflow", op
            if (
                op["op"] in {"+", "*"}
                and self._feeds_size(op, include_array_index=False)
                and op["left"].get("usr")
                and op["result"].get("bits")
                and op["result"].get("is_unsigned")
            ):
                value = op["right"].get("constant")
                if value is not None and int(value) > (1 if op["op"] == "*" else 0):
                    max_value = (1 << op["result"]["bits"]) - 1
                    bound = max_value // int(value) if op["op"] == "*" else max_value - int(value)
                    widened_max = self._unsigned_widened_operand_max(op)
                    if widened_max is not None and widened_max <= bound:
                        continue
                    if not self._guarded(op, op["left"], bound, {"<=", "<", "=="}):
                        yield "overflow", op
        narrow_groups: dict[tuple, list[dict]] = defaultdict(list)
        narrow_order: list[tuple] = []
        for cast in self.memory["casts"]:
            before, after = cast["from"], cast["to"]
            if not self._feeds_size(cast):
                continue
            if (
                before.get("usr")
                and not before["is_unsigned"]
                and after["is_unsigned"]
                and not self._guarded(cast, before, 0, {">=", ">", "=="})
            ):
                yield "signed_length", cast
            if before.get("bits", 0) <= after.get("bits", 0):
                continue
            limit = (1 << (after["bits"] - int(not after["is_unsigned"]))) - 1
            minimum = 0 if after["is_unsigned"] else -(limit + 1)
            constant = before.get("constant")
            if constant is not None and minimum <= int(constant) <= limit:
                continue
            if self._guarded(cast, before, limit, {"<=", "<", "=="}) and (
                before["is_unsigned"] or self._guarded(cast, before, minimum, {">=", ">", "=="})
            ):
                continue
            if self._is_safe_fixed_table_index_narrowing(cast):
                continue
            if self._is_safe_min_clamp_narrowing(cast, minimum, limit):
                continue
            ctx = cast.get("context") or {}
            if ctx.get("kind") == "array_index":
                gkey = (
                    "array_index",
                    before.get("usr") or before.get("type") or "",
                    after.get("bits"),
                    bool(after.get("is_unsigned")),
                )
                if gkey not in narrow_groups:
                    narrow_order.append(gkey)
                narrow_groups[gkey].append(cast)
            else:
                yield "narrow", cast
        for gkey in narrow_order:
            items = sorted(
                narrow_groups[gkey],
                key=lambda c: (c["location"]["line"], c["location"]["offset"]),
            )
            first = dict(items[0])
            extra = sorted(
                {
                    c["location"]["line"]
                    for c in items[1:]
                    if c["location"]["line"] != first["location"]["line"]
                }
            )
            if extra:
                first["additional_narrowing_lines"] = extra
            yield "narrow", first

    def copy_length_risk(self, call: dict, slot: int, capacity: int | None) -> bool:
        if len(call["arguments"]) <= slot or not self.reachable(
            self.body["cfg_entry"], call["block"]
        ):
            return False
        length = call["arguments"][slot]
        upper = {"<", "<=", "=="}
        if capacity is not None:
            if length.get("constant") is not None:
                return int(length["constant"]) > capacity
            if length.get("usr"):
                return not self._guarded(call, length, capacity, upper)

        # An unknown capacity needs positive evidence about the size argument.
        def at_length(row: dict) -> bool:
            ctx = row["context"]
            return bool(
                ctx.get("kind") == "call_argument"
                and ctx["location"] == call["location"]
                and ctx["index"] == slot
                and ctx["callee_usr"] == call["callee_usr"]
            )

        if any(
            at_length(row)
            and row["to"].get("is_unsigned")
            and int(row["from"].get("constant", 0)) < 0
            for row in self.memory["casts"]
        ):
            return True
        if any(at_length(row) for _, row in self.integer_sinks()):
            return True
        uid = length.get("usr")
        if not uid:
            return False
        stop = call["location"]["offset"]
        for producer in self.memory["calls"]:
            args = producer["arguments"]
            if (
                producer["callee_usr"] not in self.system
                or producer["callee"] not in {"read", "pread", "recv", "recvfrom"}
                or len(args) < 2
                or args[1].get("op") != "&"
                or args[1].get("operand_usr") != uid
                or not self.reachable(self.body["cfg_entry"], producer["block"])
                or not self.reachable(producer["block"], call["block"])
            ):
                continue
            start = producer["location"]["offset"]
            if start >= stop or any(
                s.get("target_usr") == uid and start < s["location"]["offset"] < stop
                for s in self.memory["assignments"]
            ):
                continue
            for cmp in self.memory["comparisons"]:
                for lhs, bound in ((cmp["left"], cmp["right"]), (cmp["right"], cmp["left"])):
                    if lhs.get("usr") != uid or not (start < cmp["location"]["offset"] < stop):
                        continue
                    limit = int(bound["constant"]) if "constant" in bound else bound
                    if self._guarded(call, length, limit, upper):
                        return False
            return True
        return False

    @staticmethod
    def _object(arg: dict) -> tuple:
        if arg.get("kind") == "DeclRefExpr" and arg.get("usr"):
            return (arg["usr"],)
        if arg.get("kind") == "MemberExpr" and arg.get("usr"):
            base = NativeMemoryFacts._object(arg.get("base") or {})
            if base:
                return (*base, arg["usr"])
        return ()

    def lifetime_operations(self, registry: Any) -> Iterator[LifetimeOperation]:
        """Resolve modeled acquisitions and releases once by call site and carrier."""
        calls = {(c["location"]["offset"], c["callee_usr"]): c for c in self.memory["calls"]}
        for event in self.body["events"]:
            if event["block"] < 0:
                continue
            kind = event.get("event_kind")
            family = event.get("resource_family")
            if kind in {"acquire", "release"} and family in {"new_scalar", "new_array"}:
                obj = event.get("object") or {}
                if not obj.get("usr") or obj.get("value_kind") not in {
                    "local",
                    "parameter",
                    "global",
                }:
                    continue
                api = ("new" if kind == "acquire" else "delete") + (
                    "[]" if family == "new_array" else ""
                )
                site = {**event, "callee": api, "callee_usr": "", "context": {}, "arguments": []}
                yield LifetimeOperation(kind, (obj["usr"],), obj["name"], api, site)
                continue
            callee = event.get("callee") or {}
            usr = callee.get("usr")
            call = calls.get((event["location"]["offset"], usr))
            if kind != "call" or not usr or call is None:
                continue
            api = callee["name"]
            allocate = usr in self.system and api in {"malloc", "calloc"}
            slots = {0} if usr in self.system and api == "free" else set()
            for contract in registry.find_for_call(api, usr=usr):
                if (
                    not contract.effects_trusted
                    or (
                        contract.source == "builtin_defaults" and not callee.get("is_system_header")
                    )
                    or contract.applicability(
                        event.get("arguments") or [], event.get("return_value") or "", event
                    )
                    != "applies"
                ):
                    continue
                if contract.role in {"allocator", "calloc", "reallocator"} or (
                    contract.role == "thread_create"
                    and contract.source != "builtin_defaults"
                    and contract.carrier.kind == "return"
                ):
                    allocate = True
                elif (
                    contract.role == "deallocator"
                    or (contract.role == "thread_release" and contract.source != "builtin_defaults")
                ) and contract.carrier.argument_index is not None:
                    slots.add(contract.carrier.argument_index)
            target = call["context"].get("target_usr")
            if allocate and target:
                name = next(
                    (
                        d["name"]
                        for d in event.get("defs", ())
                        if d.get("usr") == target and d.get("name")
                    ),
                    "",
                )
                destination = call["context"].get("target") or {}
                subject = self._object(destination) or (target,)
                yield LifetimeOperation("nullable_acquire", subject, call["context"].get("target_text") or name, api, call)
            # Conflicting carrier declarations cannot authorize replacement of a fallback.
            if len(slots) == 1:
                (slot,) = slots
                if 0 <= slot < len(call["arguments"]):
                    arg = call["arguments"][slot]
                    subject = self._object(arg)
                    if subject:
                        yield LifetimeOperation(
                            "release", subject, arg.get("name") or "", api, call
                        )

    def lifetime_uses(self, registry: Any) -> Iterator[tuple[str, tuple, dict, dict]]:
        from .source_events import null_condition_value

        stream: dict[int, list[tuple[int, int, str, dict]]] = defaultdict(list)
        for name in ("assignments", "calls", "derefs"):
            for row in self.memory[name]:
                if row["block"] < 0:
                    continue
                stream[row["block"]].append(
                    (row["location"]["offset"], 0 if name == "assignments" else 1, name, row)
                )
        releases: dict[tuple, set[tuple]] = defaultdict(set)
        allocations: dict[tuple, tuple] = {}
        for operation in self.lifetime_operations(registry):
            row = operation.site
            key = (row["location"]["offset"], row["callee_usr"])
            if operation.kind == "nullable_acquire":
                allocations[key] = (operation.subject, operation.name)
            elif operation.kind == "release":
                releases[key].add(operation.subject)
                if row.get("event_kind") == "release":
                    stream[row["block"]].append((key[0], 1, "calls", row))
        for block in stream:
            stream[block].sort(key=lambda item: item[:2])
        for block, steps in stream.items():
            for index, (_, _, action, origin) in enumerate(steps):
                if action != "calls" or not self.reachable(self.body["cfg_entry"], block):
                    continue
                key = (origin["location"]["offset"], origin["callee_usr"])
                failed_alloc = key in allocations
                if failed_alloc:
                    obj, target_text = allocations[key]
                elif len(releases.get(key, ())) == 1:
                    obj = next(iter(releases[key]))
                else:
                    continue
                work = [(block, index + 1)]
                visited: set[tuple[int, int]] = set()
                while work:
                    b, start = work.pop()
                    if (b, start) in visited:
                        continue
                    visited.add((b, start))
                    for _, _, kind, row in stream.get(b, [])[start:]:
                        if kind == "assignments" and row.get("target_usr") in obj:
                            break
                        if kind == "derefs" and self._object(row["base"]) == obj:
                            yield ("null_deref" if failed_alloc else "released_use"), obj, origin, row
                            break
                        if kind != "calls":
                            continue
                        actual = row["arguments"]
                        if any(a.get("op") == "&" and a.get("operand_usr") in obj for a in actual):
                            break
                        double = obj in releases.get((row["location"]["offset"], row["callee_usr"]), ())
                        if not double and not any(self._object(a) == obj for a in actual):
                            continue
                        if not failed_alloc:
                            yield ("repeated_free" if double else "released_use"), obj, origin, row
                            break
                        if row["callee_usr"] in self.system:
                            api = row["callee"]
                            pointer_slots = {
                                "memcpy": (0, 1),
                                "memmove": (0, 1),
                                "memset": (0,),
                                "strcpy": (0, 1),
                                "strcat": (0, 1),
                                "sprintf": (0, 1),
                                "read": (1,),
                                "write": (1,),
                            }.get(api, ())
                            if (
                                api in {"memcpy", "memmove", "memset", "read", "write"}
                                and len(actual) > 2
                                and actual[2].get("constant") == "0"
                            ):
                                continue
                            if any(
                                i < len(actual) and self._object(actual[i]) == obj
                                for i in pointer_slots
                            ):
                                yield "null_deref", obj, origin, row
                                break
                    else:
                        for edge in self.edges.get(b, ()):
                            if failed_alloc:
                                refs = [
                                    r for r in edge.get("condition_uses", ()) if r.get("usr") in obj
                                ]
                                if refs:
                                    truth = null_condition_value(
                                        edge.get("condition") or "",
                                        target_text or refs[0].get("name") or "",
                                        assigned_call=origin.get("callee", ""),
                                    )
                                    if truth != "unknown" and (
                                        (edge["branch"] == "true") != (truth == "applies")
                                    ):
                                        continue
                            work.append((edge["to"], 0))

    def uninitialized_reads(self, registry: Any) -> Iterator[tuple[str, dict, dict]]:
        for uid, var in self.memory["uninit_decls"].items():
            accesses = var["accesses"]
            if var["is_pointer"]:
                writes = [
                    a for a in accesses if a["kind"] in {"write", "address_taken", "read_write"}
                ]
                pointer_hits = []
                for use in self.memory["derefs"]:
                    if use["base"].get("usr") != uid:
                        continue
                    if any(
                        w["block"] == use["block"]
                        and w["location"]["offset"] <= use["location"]["offset"]
                        for w in writes
                    ):
                        continue
                    barriers = {w["block"] for w in writes if w["block"] != use["block"]}
                    if self.reachable(var["decl_block"], use["block"], blocked=barriers):
                        pointer_hits.append(use)
                if pointer_hits:
                    pointer_hits.sort(
                        key=lambda u: (u["location"]["line"], u["location"]["offset"])
                    )
                    first = dict(pointer_hits[0])
                    extra_lines = sorted(
                        {
                            h["location"]["line"]
                            for h in pointer_hits[1:]
                            if h["location"]["line"] != first["location"]["line"]
                        }
                    )
                    if extra_lines:
                        first["additional_deref_lines"] = extra_lines
                    yield "pointer", var, first
            for call in self.memory["calls"]:
                if not call["discarded_statement"]:
                    continue
                slots: set[int] = set()
                if call["callee_usr"] in self.system:
                    if call["callee"] in {"waitpid", "read", "recv", "stat", "lstat", "fstat"}:
                        slots.add(1)
                    elif call["callee"] == "sscanf":
                        slots.update(range(2, len(call["arguments"])))
                for contract in registry.find_for_call(call["callee"], usr=call["callee_usr"]):
                    carrier = contract.carrier
                    if (
                        contract.effects_trusted
                        and carrier.kind == "output_argument"
                        and carrier.argument_index is not None
                        and any(
                            case.get("effect") == "no_effect"
                            and case.get("when", {}).get("op") not in {None, "true", "false"}
                            for case in contract.effect_cases
                        )
                    ):
                        slots.add(carrier.argument_index)
                if not any(
                    i < len(call["arguments"])
                    and call["arguments"][i].get("op") == "&"
                    and call["arguments"][i].get("operand_usr") == uid
                    for i in slots
                ):
                    continue
                for use in sorted(accesses, key=lambda a: a["location"]["offset"]):
                    if (
                        use["block"] != call["block"]
                        or use["location"]["offset"] <= call["location"]["offset"]
                    ):
                        continue
                    if (
                        use["kind"] == "address_taken"
                        and use["location"]["line"] == call["location"]["line"]
                    ):
                        continue
                    if use["kind"] == "read" and not any(
                        a["kind"] in {"write", "member_write", "read_write"}
                        and a["location"]["offset"] < use["location"]["offset"]
                        for a in accesses
                    ):
                        yield ("wait" if call["callee"] == "waitpid" else "out_param"), var, {
                            **use,
                            "origin_offset": call["location"]["offset"],
                        }
                    break

    def allocation_sizes(self) -> Iterator[tuple[str, dict, dict]]:
        calls = [c for c in self.memory["calls"] if c["callee_usr"] in self.system]
        for alloc in calls:
            if alloc["callee"] != "malloc" or len(alloc["arguments"]) != 1:
                continue
            uid = alloc["context"].get("target_usr")
            if not uid:
                continue
            arg = alloc["arguments"][0]
            for size in self.memory["sizeof"]:
                ctx = size.get("context") or {}
                value = size.get("value") or {}
                if (
                    ctx.get("location") == alloc["location"]
                    and arg.get("kind") == "UnaryExprOrTypeTraitExpr"
                    and value.get("usr") == uid
                    and size["operand"]["is_pointer"]
                    and value.get("pointee_byte_size", 0) > size["byte_size"]
                ):
                    yield "pointer_size", alloc, size
            for use in calls:
                if (
                    use["block"] != alloc["block"]
                    or use["location"]["offset"] <= alloc["location"]["offset"]
                    or not use["arguments"]
                    or use["arguments"][0].get("usr") != uid
                ):
                    continue
                if any(
                    s["location"]["offset"] > alloc["location"]["offset"]
                    and s["location"]["offset"] < use["location"]["offset"]
                    and s.get("target_usr") == uid
                    for s in self.memory["assignments"]
                ):
                    continue
                if use["callee"] == "strcpy" and len(use["arguments"]) == 2:
                    for measure in calls:
                        if (
                            arg.get("kind") == "CallExpr"
                            and arg.get("offset") == measure["location"]["offset"]
                            and measure["callee"] == "strlen"
                            and measure["arguments"][0].get("usr")
                            and measure["arguments"][0]["usr"] == use["arguments"][1].get("usr")
                        ):
                            yield "terminator", alloc, use
                if use["callee"] in {"memcpy", "memmove"} and len(use["arguments"]) == 3:
                    array = self.memory["array_decls"].get(use["arguments"][1].get("usr"))
                    if (
                        array
                        and arg.get("constant") == str(array["count"])
                        and use["arguments"][2].get("constant") == str(array["byte_size"])
                        and array["count"] < array["byte_size"]
                    ):
                        yield "element_bytes", alloc, use

    def persistent_overwrites(self) -> Iterator[tuple[dict, dict]]:
        allocs = {
            c["location"]["offset"]
            for c in self.memory["calls"]
            if c["callee_usr"] in self.system and c["callee"] in {"malloc", "calloc", "mmap"}
        }
        last: dict[tuple, dict] = {}
        for store in sorted(self.memory["assignments"], key=lambda s: s["location"]["offset"]):
            lhs = store.get("left") or {}
            if lhs.get("storage") != "persistent" and not (
                lhs.get("kind") == "MemberExpr"
                and lhs.get("base", {}).get("storage") in {"persistent", "parameter"}
            ):
                continue
            slot = self._object(lhs)
            if not slot:
                continue
            prev = last.pop(slot, None)
            if store["value"].get("offset") not in allocs:
                continue
            last[slot] = store
            if not prev or prev["block"] < 0 or prev["block"] != store["block"]:
                continue
            if any(
                prev["end"]["offset"] < e["location"]["offset"] < store["location"]["offset"]
                and (
                    e.get("event_kind") == "call"
                    or any(u.get("usr") in slot for u in e.get("uses", []))
                )
                for e in self.body["events"]
            ):
                continue
            yield prev, store

    def later_slot_readers(self) -> Iterator[tuple[dict, dict, dict]]:
        for release in self.memory["calls"]:
            if release["callee_usr"] not in self.system or release["callee"] not in {
                "free",
                "munmap",
                "close",
            }:
                continue
            arg = release["arguments"][0]
            if arg.get("storage") != "persistent":
                continue
            for reader in self.memory["calls"]:
                if (
                    reader["block"] != release["block"]
                    or reader["location"]["offset"] <= release["location"]["offset"]
                ):
                    continue
                if reader["callee_usr"] in self.system or not reader["callee_usr"]:
                    continue
                start, end = release["end"]["offset"], reader["location"]["offset"]
                if any(
                    s["target_usr"] == arg["usr"] and start < s["location"]["offset"] < end
                    for s in self.memory["assignments"]
                ):
                    continue
                if any(start < c["location"]["offset"] < end for c in self.memory["calls"]):
                    continue
                yield release, arg, reader

    def derived_releases(self) -> Iterator[tuple[dict, dict]]:
        for call in self.memory["calls"]:
            if (
                call["callee_usr"] not in self.system
                or call["callee"] != "free"
                or len(call["arguments"]) != 1
            ):
                continue
            arg = call["arguments"][0]
            if arg.get("kind") != "DeclRefExpr":
                continue
            uid = arg["usr"]
            adjustments = []
            for op in self.memory["pointer_offsets"]:
                if (
                    op["block"] != call["block"]
                    or op["location"]["offset"] >= call["location"]["offset"]
                ):
                    continue
                if op["op"] in {"++", "--"} and op["base"].get("usr") == uid:
                    adjustments.append((op, 1 if op["op"] == "++" else -1))
                elif (
                    op["op"] in {"+", "-"}
                    and op["left"].get("usr") == uid
                    and op["context"].get("target_usr") == uid
                    and op["right"].get("constant") is not None
                ):
                    adjustments.append(
                        (op, int(op["right"]["constant"]) * (1 if op["op"] == "+" else -1))
                    )
            origins = [
                c
                for c in self.memory["calls"]
                if c["callee_usr"] in self.system
                and c["callee"] in {"malloc", "calloc"}
                and c["context"].get("target_usr") == uid
                and c["block"] == call["block"]
                and c["location"]["offset"] < call["location"]["offset"]
            ]
            if not adjustments or not origins:
                continue
            origin = max(origins, key=lambda c: c["location"]["offset"])
            offsets = [
                (op, n)
                for op, n in adjustments
                if op["location"]["offset"] > origin["location"]["offset"]
            ]
            if any(
                s.get("target_usr") == uid
                and origin["location"]["offset"]
                < s["location"]["offset"]
                < call["location"]["offset"]
                and not any(
                    op["location"]["offset"] == s["value"].get("offset") for op, _ in offsets
                )
                for s in self.memory["assignments"]
            ):
                continue
            if sum(n for _, n in offsets) != 0:
                yield origin, call

    def _immediate_exit_leaks(self) -> Iterator[tuple[str, dict, dict]]:
        """Track a fresh local through a direct null guard or a C++ early return."""
        exit_block = self.body["cfg_exit"]
        guards = {g["condition"]["offset"]: g for g in self.memory.get("null_exits", ())}
        for origin in self.body["events"]:
            obj = origin.get("object") or {}
            if obj.get("value_kind") != "local" or not obj.get("usr"):
                continue
            block = origin["block"]
            if not self.reachable(self.body["cfg_entry"], block):
                continue
            callee = origin.get("callee") or {}
            family = origin.get("resource_family")
            heap_call = (
                origin["event_kind"] == "call"
                and callee.get("usr") in self.system
                and callee.get("name") == "malloc"
            )
            if not heap_call and not (
                origin["event_kind"] == "acquire" and family in {"new_scalar", "new_array"}
            ):
                continue
            uid = obj["usr"]
            offset = origin["location"]["offset"]
            init = [
                s
                for s in self.memory["assignments"]
                if s.get("target_usr") == uid and s.get("value", {}).get("offset") == offset
            ]
            if len(init) != 1:
                continue
            edges = self.edges.get(block, ())
            if {e["branch"] for e in edges} != {"true", "false"} or len(edges) != 2:
                continue
            predicate = (edges[0].get("condition_location") or {}).get("offset")
            guard = guards.get(predicate)
            if heap_call and (not guard or guard["usr"] != uid):
                continue
            tail = [
                e
                for e in self.body["events"]
                if e["block"] == block and e["ordinal"] > origin["ordinal"]
            ]
            # No second assignment, call, alias store, destructor or transfer between acquisition and guard.
            if any(
                e["location"]["offset"] not in {offset, init[0]["location"]["offset"], predicate}
                or e["event_kind"] not in {"call", "declaration_initializer", "statement"}
                for e in tail
            ):
                continue
            for edge in edges:
                if guard and (edge["branch"] != "false" or guard["usr"] != uid):
                    continue
                dest = edge["to"]
                later = [e for e in self.body["events"] if e["block"] == dest]
                if dest != exit_block and (
                    not later
                    or any(e["event_kind"] != "return" or e.get("return_value") for e in later)
                    or {e["to"] for e in self.edges.get(dest, ())} != {exit_block}
                ):
                    continue
                if dest == exit_block and not guard:
                    continue
                site = (
                    later[-1]
                    if later
                    else next((e for e in tail if e["location"]["offset"] == predicate), None)
                )
                if site:
                    yield "exit_leak", {
                        **origin,
                        "subject_usr": uid,
                        "name": obj["name"],
                        "family": "heap" if heap_call else family,
                        "checked_null_exit": bool(guard),
                    }, site

    def closed_memory_witnesses(self, *, escaped_sites: set[tuple] | None = None) -> Iterator[tuple[str, dict, dict]]:
        """Witnesses in one unconditional block with no unmodelled calls or ownership side effects."""
        if any(e.get("condition") or e["to"] == e["from"] for e in self.body["cfg_edges"]):
            yield from self._immediate_exit_leaks()
            return
        blocks: list[int] = []
        block, exit_block = self.body["cfg_entry"], self.body["cfg_exit"]
        while block != exit_block:
            if block in blocks:
                return
            blocks.append(block)
            following = {e["to"] for e in self.edges.get(block, ())}
            continuations = following - {exit_block}
            if len(continuations) > 1 or not following:
                return
            block = next(iter(continuations), exit_block)
        rows = sorted(
            (r for r in self.body["events"] if r["block"] in blocks),
            key=lambda r: (blocks.index(r["block"]), r.get("ordinal", 0)),
        )
        if not rows:
            return
        openers: dict[object, str] = {
            "malloc": "heap",
            "calloc": "heap",
            "tmpfile": "file",
            "fopen": "file",
            "opendir": "dir",
            "mmap": "mapping",
        }
        closers: dict[object, str] = {
            "free": "heap",
            "fclose": "file",
            "closedir": "dir",
            "munmap": "mapping",
        }
        known = (
            set(openers)
            | set(closers)
            | {"memcpy", "memmove", "memset", "strcpy", "strcat", "sprintf", "read", "write"}
        )
        if any(
            r.get("event_kind") == "implicit_release"
            or r.get("ast_kind")
            in {"GCCAsmStmt", "MSAsmStmt", "CXXConstructExpr", "CXXThrowExpr", "LambdaExpr"}
            for r in rows
        ):
            return
        arrays = self.memory["array_decls"]
        for deref in self.memory["derefs"]:
            base = deref["base"]
            if (
                deref["block"] not in blocks
                or deref["kind"] != "subscript"
                or base.get("kind") != "DeclRefExpr"
                or deref.get("access") == "address_taken"
            ):
                continue
            array = arrays.get(base.get("usr"))
            value = deref["index"].get("constant")
            if array and value is not None and not 0 <= int(value) < array["count"]:
                yield "constant_bounds", array, deref
        for copy in self.memory["calls"]:
            args = copy["arguments"]
            if (
                copy["block"] in blocks
                and copy["callee_usr"] in self.system
                and copy["callee"] in {"memcpy", "memmove"}
                and len(args) == 3
                and args[2].get("constant")
            ):
                for arg in args[:2]:
                    array = arrays.get(arg.get("usr"))
                    if (
                        array
                        and arg.get("kind") == "DeclRefExpr"
                        and int(args[2]["constant"]) > array["byte_size"]
                    ):
                        yield "constant_bounds", array, copy

        owners: dict[str, tuple[str, dict]] = {}
        released: dict[str, dict] = {}
        escaped: set[str] = set()
        contained: dict[str, set[str]] = {}
        seen_calls: set[tuple] = set()
        assignments = {s["location"]["offset"]: s for s in self.memory["assignments"]}
        returns = {s["location"]["offset"]: s["value"] for s in self.memory.get("returns", ())}
        aliases: dict[str, str] = {}
        native_calls = {(c["location"]["offset"], c["callee"]): c for c in self.memory["calls"]}
        for event in rows:
            kind = event.get("event_kind")
            callee = str((event.get("callee") or {}).get("name") or "")
            obj = event.get("object") or {}
            target = obj.get("usr", "")
            operands = event.get("argument_objects") or []
            if kind == "call":
                # The CFG contains both a direct call and its enclosing initializer.
                key = (event["location"]["offset"], callee)
                if key in seen_calls:
                    continue
                seen_calls.add(key)
            system_call = kind == "call" and event["callee"].get("usr") in self.system
            family = openers.get(callee) if system_call else None
            if kind == "acquire" and event.get("resource_family") in {"new_array", "new_scalar"}:
                family = event["resource_family"]
            if family and target and obj.get("value_kind") == "local":
                aliases.pop(target, None)
                owners[target] = (family, {**event, "subject_usr": target, "name": obj["name"]})
                released.pop(target, None)
                escaped.discard(target)
                continue
            closing = closers.get(callee) if system_call else None
            if closing and operands:
                arg = operands[0]
                target = arg.get("usr", "")
                if target and arg.get("expression") != arg.get("name"):
                    target = ""
            elif kind == "release":
                closing = event.get("resource_family")
            if closing and target:
                target = aliases.get(target, target)
                if target in arrays and closing == "heap" and arrays[target]["count"] > 0:
                    yield "nonheap_release", arrays[target], event
                if target in owners and target not in escaped:
                    allocated, origin = owners[target]
                    if allocated != closing:
                        yield "family_mismatch", origin, event
                        owners.pop(target)  # No defined ownership state after an incompatible release.
                    elif target in released:
                        yield "double_release", released[target], event
                    else:
                        released[target] = {
                            **event,
                            "subject_usr": target,
                            "name": origin["name"],
                            "allocation_origin": origin,
                        }
                continue
            offset = event["location"]["offset"]
            if kind == "return":
                value = returns.get(offset, {})
                if value.get("usr") and value.get("kind") == "DeclRefExpr":
                    escaped.add(aliases.get(value["usr"], value["usr"]))
                    escaped.update(contained.get(value["usr"], ()))
                elif value.get("is_pointer"):
                    escaped.update(
                        aliases.get(u["usr"], u["usr"])
                        for u in event.get("uses", ())
                        if u.get("usr")
                    )
            elif kind in {"assignment", "declaration_initializer"}:
                store = assignments.get(offset, {})
                value = store.get("value", {})
                uid = value.get("usr")
                dest = store.get("left", {})
                dest_uid = store.get("target_usr")
                if dest_uid:
                    aliases.pop(dest_uid, None)
                pointers = {aliases.get(u, u) for u in value.get("pointer_inputs", ())}
                if uid:
                    pointers.update(contained.get(uid, ()))
                if dest_uid and dest.get("storage") == "local":
                    contained[dest_uid] = pointers
                else:
                    escaped.update(pointers)
                if uid and value.get("is_pointer"):
                    owner = aliases.get(uid, uid)
                    if store.get("target_usr") and (not dest or dest.get("storage") == "local"):
                        aliases[store["target_usr"]] = owner
                    else:
                        escaped.add(owner)
            elif kind == "call" and not (system_call and callee in known):
                call = native_calls.get((offset, callee), {})
                for arg in call.get("arguments", operands):
                    for uid in (
                        arg.get("usr"),
                        arg.get("operand_usr"),
                        *arg.get("pointer_inputs", ()),
                    ):
                        if uid:
                            escaped.add(aliases.get(uid, uid))
                            escaped.update(contained.get(uid, ()))
            for definition in event.get("defs", ()):
                uid = definition.get("usr", "")
                # A C++ new expression is followed by its own declaration initializer.
                if (
                    uid in owners
                    and kind == "declaration_initializer"
                    and any(
                        s.get("target_usr") == uid
                        and s["value"].get("offset") == owners[uid][1]["location"]["offset"]
                        and s["location"] == event["location"]
                        for s in self.memory["assignments"]
                    )
                ):
                    continue
                if definition.get("expression", definition.get("name")) == definition.get("name"):
                    owners.pop(uid, None)
        for uid, (family, origin) in owners.items():
            if uid in escaped and escaped_sites is not None:
                loc = origin["location"]
                escaped_sites.add((loc["line"], origin["name"], loc["offset"]))
            if uid not in released and uid not in escaped:
                yield "exit_leak", {**origin, "family": family}, rows[-1]
