# mypy: disable-error-code="attr-defined"
"""Resource acquisition, release, and lifetime detector implementations."""

from __future__ import annotations

import hashlib
import json
import logging
import re
from dataclasses import replace
from ....semantics.object_flow import ObjectFlow
from ....semantics.contracts import code_tokens
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from .compiled_structure import compiled_close_handled, lifecycle_findings, structure_body
from .models import (
    ClangCfgLine,
    CodeLine,
    FunctionView,
    GraphLine,
    LockOrderEdge,
    LockState,
    ResourceState,
)

from .models import DetectorStage
from .source_events import (
    _if_condition_and_tail,
    enclosing_if_branch_header,
    has_terminating_guard,
    null_condition_value,
    ordered_lines,
)

# FILE*-style stdlib openers must not enter the int-fd leak state machine;
# they were excluded before user-defined io_acquire wrappers were introduced.
_FD_OPEN_EXCLUDED_NAMES = {"fopen", "fdopen", "freopen", "popen"}
ASSIGNMENT_CALL_LVALUE = r"[A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*)*"


def persistent_call_assignment(body: dict, line: int, lvalue: str, callee: str) -> bool:
    """Match a direct assignment into static storage in the current function's AST."""
    memory = body.get("memory_bounds") or {}
    offsets = {call["location"]["offset"] for call in memory.get("calls", ())
               if call.get("callee") == callee}
    if not offsets:
        return False
    lvalue = re.sub(r"\s+", "", lvalue)
    for assignment in memory.get("assignments", ()):
        value = assignment.get("value") or assignment.get("right") or {}
        if (assignment["location"]["line"] != line or value.get("kind") != "CallExpr"
                or value.get("offset") not in offsets):
            continue
        operand = assignment.get("left") or {}
        members = []
        while operand.get("kind") == "MemberExpr":
            base = operand.get("base") or {}
            if base.get("is_pointer") or operand.get("storage") == "local":
                break
            members.append(operand.get("name", ""))
            operand = base
        else:
            if (operand.get("kind") in {None, "DeclRefExpr"} and operand.get("storage") == "persistent"
                    and ".".join([operand.get("name", ""), *reversed(members)]) == lvalue):
                return True
    return False


STAGES = (
    DetectorStage(
        "regex",
        "function",
        20,
        "resource_lifecycle",
        "same_function_resource_leak",
        "_rule_same_function_resource_leak",
        ("lines", "emit"),
    ),
    DetectorStage(
        "regex",
        "function",
        30,
        "resource_lifecycle",
        "realloc_misuse",
        "_rule_realloc_misuse",
        ("lines", "emit"),
    ),
    DetectorStage(
        "regex",
        "function",
        140,
        "resource_lifecycle",
        "stale_resources",
        "_rule_stale_resources",
        ("lines", "emit"),
    ),
    DetectorStage(
        "clang_ast_cfg",
        "function",
        10,
        "resource_lifecycle",
        "resource_state_machines",
        "_run_resource_state_machines",
        ("issues", "func_name", "file_path", "lines", "allowed_skills"),
    ),
    DetectorStage(
        "clang_ast_cfg",
        "function",
        11,
        "resource_lifecycle",
        "typed_resources",
        "_run_typed_resource_lifetimes",
        ("issues", "func_name", "file_path", "lines", "allowed_skills"),
    ),
    DetectorStage(
        "clang_ast_cfg",
        "function",
        12,
        "resource_lifecycle",
        "retained_slot_teardown",
        "_run_retained_slot_teardown",
        ("issues", "func_name", "file_path", "lines", "allowed_skills"),
    ),
    DetectorStage(
        "clang_ast_cfg",
        "function",
        13,
        "resource_lifecycle",
        "object_protocol_paths",
        "_run_object_protocol_paths",
        ("issues", "func_name", "file_path", "lines", "allowed_skills"),
    ),
    DetectorStage(
        "graph",
        "view",
        20,
        "resource_lifecycle",
        "wrong_cleanup_type",
        "_rule_wrong_cleanup_type",
        ("view", "by_name", "issues"),
    ),
    DetectorStage(
        "graph",
        "view",
        30,
        "resource_lifecycle",
        "thread_argument_lifetime",
        "_rule_thread_argument_lifetime",
        ("view", "issues"),
        covers=("memory_bounds_integer",),
    ),
    DetectorStage(
        "graph",
        "view",
        40,
        "resource_lifecycle",
        "global_container_lifecycle",
        "_rule_global_container_lifecycle",
        ("view", "issues"),
    ),
    DetectorStage(
        "graph",
        "batch",
        10,
        "resource_lifecycle",
        "paired_lifecycle_protocols",
        "_rule_paired_lifecycle_protocols",
        ("views", "issues"),
        covers=("protocol_ownership_logic",),
    ),
    DetectorStage(
        "graph",
        "batch",
        20,
        "resource_lifecycle",
        "paired_member_cleanup_protocols",
        "_rule_paired_member_cleanup_protocols",
        ("views", "issues"),
        covers=("protocol_ownership_logic",),
    ),
    DetectorStage(
        "graph",
        "batch",
        50,
        "resource_lifecycle",
        "paired_global_registration_cleanup",
        "_rule_paired_global_registration_cleanup",
        ("views", "issues"),
        covers=("concurrency_shared_state",),
    ),
)


class RegexResourceLifecycleRules:
    def _rule_realloc_misuse(self, lines: List[CodeLine], emit) -> None:
        for line in lines:
            match = re.search(
                r"\b(?P<lhs>[A-Za-z_]\w*)\s*=\s*(?:\([^)]*\)\s*)?"
                rf"(?P<api>{self._names_pattern(self._reallocator_names)})\s*\((?P<args>[^;]+)\)",
                line.text,
            )
            if not match:
                continue
            registry = self.semantics.contracts
            args = registry.call_arguments(match.group("api"), line.text) or []
            if (
                registry.reallocation_input(match.group("api"), args) != match.group("lhs")
                or registry.reallocation_failure_preservation(match.group("api"), args)
                == "does_not_apply"
            ):
                continue
            emit(
                defect_class="realloc_misuse",
                rule="direct_realloc_assignment",
                line=line,
                description=(f"`{match.group('lhs')}` 被 realloc 覆盖；失败时原有的分配会丢失。"),
                root_cause="realloc 的结果被直接赋值给唯一的持有指针。",
                suggested_fix="将 realloc 赋值给临时指针，仅在成功后再更新持有者。",
                source=match.group("lhs"),
                sink=line.text.strip(),
                confidence=0.86,
                positive=[f"line {line.number}: direct realloc assignment `{line.text.strip()}`"],
            )

    @staticmethod
    def _member_owner_prefixes(var: str) -> List[Tuple[str, str]]:
        """Return ``(owner_expr, access_op)`` pairs for a member lvalue like ``a->b.c``."""
        cleaned = re.sub(r"\s+", "", var)
        prefixes: List[Tuple[str, str]] = []
        deref = re.match(r"^\(\*([A-Za-z_]\w*)\)(->|\.)", cleaned)
        if deref:
            prefixes.append((deref.group(1), "->"))
            return prefixes
        parts = re.split(r"(->|\.)", cleaned)
        if len(parts) < 3:
            return prefixes
        owner = parts[0]
        if not re.fullmatch(r"[A-Za-z_]\w*", owner):
            return prefixes
        idx = 1
        while idx + 1 < len(parts):
            op = parts[idx]
            prefixes.append((owner, op))
            owner = f"{owner}{op}{parts[idx + 1]}"
            idx += 2
        return prefixes

    @staticmethod
    def _pointer_parameter_names(lines: Sequence[CodeLine], body: Dict[str, Any]) -> Set[str]:
        """Collect pointer/array parameter names from compiled facts and the source header."""
        params: Set[str] = set()
        for param in body.get("parameters", ()):
            if not isinstance(param, dict):
                continue
            name = str(param.get("name") or "")
            if name and param.get("writable_pointee") is True:
                params.add(name)
        header_parts: List[str] = []
        for item in lines[:12]:
            text = item.text
            if "{" in text:
                header_parts.append(text.split("{", 1)[0])
                break
            header_parts.append(text)
        header = " ".join(header_parts)
        open_idx = header.find("(")
        close_idx = header.rfind(")")
        if open_idx != -1 and close_idx > open_idx:
            param_text = header[open_idx + 1 : close_idx]
            chunks: List[str] = []
            depth = 0
            start = 0
            for pos, ch in enumerate(param_text):
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth = max(0, depth - 1)
                elif ch == "," and depth == 0:
                    chunks.append(param_text[start:pos])
                    start = pos + 1
            chunks.append(param_text[start:])
            for chunk in chunks:
                decl = chunk.strip()
                if not decl or decl == "void" or decl == "...":
                    continue
                # Skip function-pointer parameters like ``void (*cb)(void *)``
                if re.search(r"\(\s*\*\s*[A-Za-z_]\w*\s*\)\s*\(", decl):
                    continue
                ptr_match = re.search(
                    r"\*\s*(?:(?:const|volatile|restrict|\*)\s*)*\b(?P<name>[A-Za-z_]\w*)\s*$",
                    decl,
                )
                if ptr_match:
                    params.add(ptr_match.group("name"))
                    continue
                arr_match = re.search(r"\b(?P<name>[A-Za-z_]\w*)\s*\[[^\]]*\]\s*$", decl)
                if arr_match:
                    params.add(arr_match.group("name"))
        return params

    @staticmethod
    def _is_pure_null_failure_condition(cond: str, var: str) -> bool:
        """True only when ``cond`` guarantees ``var`` is NULL (never ``||`` fallback)."""
        norm_cond = re.sub(r"\s+", " ", cond).strip()
        while norm_cond.startswith("(") and norm_cond.endswith(")"):
            inner = norm_cond[1:-1].strip()
            depth = 0
            balanced = True
            for ch in inner:
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth < 0:
                        balanced = False
                        break
            if not balanced or depth != 0:
                break
            norm_cond = inner
        if "||" in norm_cond:
            return False
        var_pat = re.sub(r"\\s\*", r"\\s*", re.escape(re.sub(r"\s+", "", var)))
        var_pat = var_pat.replace(r"\->", r"\s*->\s*").replace(r"\.", r"\s*\.\s*")
        clauses = [c.strip().strip("()") for c in norm_cond.split("&&")]
        null_re = re.compile(
            rf"^(?:!\s*{var_pat}|{var_pat}\s*==\s*(?:NULL|nullptr|0)|(?:NULL|nullptr|0)\s*==\s*{var_pat})$"
        )
        return any(null_re.fullmatch(clause.strip()) for clause in clauses)

    @classmethod
    def _line_in_null_failure_guard(
        cls,
        lines: Sequence[CodeLine],
        alloc_line: CodeLine,
        target_line: CodeLine,
        var: str,
    ) -> bool:
        """True if ``target_line`` only executes when allocation ``var`` is NULL."""
        if target_line.index <= alloc_line.index:
            return False
        same_parsed = _if_condition_and_tail(target_line.text)
        if same_parsed is not None:
            same_cond, same_tail = same_parsed
            if same_cond and same_tail and cls._is_pure_null_failure_condition(same_cond, var):
                return True
        active_guards: List[Tuple[int, bool]] = []
        depth = 0
        pending_null_if = False
        pending_single_line = False
        for item in lines[alloc_line.index + 1 : target_line.index + 1]:
            text = item.text.strip()
            if item.index == target_line.index:
                if pending_single_line:
                    return True
                return any(is_null for _, is_null in active_guards)
            if pending_single_line:
                pending_single_line = False
            if re.match(r"^(?:\}\s*)?else\b", text):
                pending_null_if = False
            parsed = _if_condition_and_tail(text)
            if parsed is not None:
                cond, tail = parsed
                is_null = cls._is_pure_null_failure_condition(cond, var)
                if "{" in tail:
                    active_guards.append((depth, is_null))
                    pending_null_if = False
                elif not tail:
                    pending_null_if = is_null
                    pending_single_line = is_null
                else:
                    pending_null_if = False
            elif pending_null_if and text.startswith("{"):
                active_guards.append((depth, True))
                pending_null_if = False
            else:
                pending_null_if = False
            depth += text.count("{") - text.count("}")
            active_guards = [(d, flag) for d, flag in active_guards if depth > d]
        return False

    def _rule_same_function_resource_leak(self, lines: List[CodeLine], emit) -> None:
        allocations: Dict[str, CodeLine] = {}
        acquisition_apis: Dict[str, str] = {}
        identities: dict[str, str] = {}
        domains: dict[str, tuple[str, str]] = {}
        alloc_depths: Dict[str, Tuple[int, int]] = {}
        flow = ObjectFlow()
        released: set[str] = set()
        uncertain_release: set[str] = set()
        escaped: set[str] = set()
        overwritten_leaks: List[Tuple[str, CodeLine]] = []
        released_owner_lines: Dict[str, List[CodeLine]] = {}
        owner_escape_lines: Dict[str, List[CodeLine]] = {}
        stored_into: List[Tuple[str, str, str, CodeLine]] = []
        body = structure_body(self.program_facts)
        pointer_params = self._pointer_parameter_names(lines, body)
        brace_depth = 0
        branch_epoch = 0

        def _record_owner_escape(target: str, escape_line: CodeLine) -> None:
            norm = re.sub(r"\s+", "", target)
            if not norm:
                return
            owner_escape_lines.setdefault(norm, []).append(escape_line)
            resolved = flow.resolve(norm)
            if resolved and resolved != norm:
                owner_escape_lines.setdefault(resolved, []).append(escape_line)

        def _record_owner_release(target: str, rel_line: CodeLine) -> None:
            norm = re.sub(r"\s+", "", target)
            if not norm:
                return
            released_owner_lines.setdefault(norm, []).append(rel_line)
            resolved = flow.resolve(norm)
            if resolved and resolved != norm:
                released_owner_lines.setdefault(resolved, []).append(rel_line)

        for line in lines:
            stripped = line.text.strip()
            if re.match(r"^(?:\}\s*)?else\b|^case\b|^default\s*:", stripped):
                branch_epoch += 1
            flow.observe(line.text)
            for api, obj in self._bound_api_calls(
                line.text, {"allocator", "calloc", "reallocator"}
            ):
                if persistent_call_assignment(body, line.number, obj, api):
                    continue
                if (
                    obj in allocations
                    and obj not in released
                    and obj not in escaped
                    and alloc_depths.get(obj) == (brace_depth, branch_epoch)
                ):
                    overwritten_leaks.append((obj, allocations[obj]))
                allocations[obj] = line
                acquisition_apis[obj] = api
                identities[obj] = flow.resolve(obj)
                domain, family = self.semantics.contracts.acquisition_domain(api, line.text)
                domains[obj] = (flow.resolve(domain) if domain else "", family)
                alloc_depths[obj] = (brace_depth, branch_epoch)
                released.discard(obj)
                escaped.discard(obj)
            for api, obj in self._bound_api_calls(line.text, {"deallocator"}):
                _record_owner_release(obj, line)
            for free_match in re.finditer(
                r"\b(?:free|kfree|SAFE_FREE)\s*\(\s*(?P<arg>[A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*)*)\s*\)",
                line.text,
            ):
                _record_owner_release(free_match.group("arg"), line)
            ret_match = re.search(
                r"\breturn\s+(?:\([^)]*\)\s*)?&?\s*(?P<ret>[A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*)*)\s*;",
                line.text,
            )
            if ret_match:
                ret_target = re.sub(r"\s+", "", ret_match.group("ret"))
                _record_owner_escape(ret_target, line)
            out_match = re.search(
                r"(?:\*\s*(?P<out1>[A-Za-z_]\w*)|\b(?P<out2>[A-Za-z_]\w*)\s*\[[^\]]+\])\s*=\s*"
                r"(?:\([^)]*\)\s*)?&?\s*(?P<val>[A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*)*)\s*;",
                line.text,
            )
            if out_match:
                out_name = out_match.group("out1") or out_match.group("out2") or ""
                if out_name in pointer_params or out_name.startswith("g_"):
                    _record_owner_escape(out_match.group("val"), line)
            global_match = re.search(
                r"\b(?P<g>g_[A-Za-z_0-9]+)\s*=\s*"
                r"(?:\([^)]*\)\s*)?&?\s*(?P<val>[A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*)*)\s*;",
                line.text,
            )
            if global_match:
                _record_owner_escape(global_match.group("val"), line)
            field_store = re.search(
                r"\b(?P<holder>[A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*)*)\s*(?P<op>->|\.)\s*[A-Za-z_]\w*\s*=\s*"
                r"(?:\([^)]*\)\s*)?&?\s*(?P<val>[A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*)*)\s*;",
                line.text,
            )
            if field_store:
                holder_norm = re.sub(r"\s+", "", field_store.group("holder"))
                val_norm = re.sub(r"\s+", "", field_store.group("val"))
                if holder_norm != val_norm:
                    stored_into.append((holder_norm, field_store.group("op"), val_norm, line))
            for var in list(allocations):
                for api, obj in self._bound_api_calls(line.text, {"deallocator"}):
                    if flow.resolve(obj) != identities[
                        var
                    ] or api not in self.semantics.contracts.releases(acquisition_apis[var]):
                        continue
                    status = self.semantics.contracts.release_in_text(
                        acquisition_apis[var],
                        api,
                        line.text,
                        identities[var],
                        acquired_domain=domains[var][0],
                        acquired_family=domains[var][1],
                        object_resolver=flow.resolve,
                    )
                    if status == "applies":
                        released.add(var)
                    elif status == "unknown":
                        uncertain_release.add(var)
                if ret_match:
                    ret_norm = re.sub(r"\s+", "", ret_match.group("ret"))
                    if ret_norm == var or flow.resolve(ret_norm) == identities[var]:
                        escaped.add(var)
                if out_match:
                    out_name = out_match.group("out1") or out_match.group("out2") or ""
                    val_norm = re.sub(r"\s+", "", out_match.group("val"))
                    if (out_name in pointer_params or out_name.startswith("g_")) and (
                        val_norm == var or flow.resolve(val_norm) == identities[var]
                    ):
                        escaped.add(var)
                if global_match:
                    val_norm = re.sub(r"\s+", "", global_match.group("val"))
                    if val_norm == var or flow.resolve(val_norm) == identities[var]:
                        escaped.add(var)
                if re.search(
                    rf"\b[A-Za-z_]\w*(?:->|\.)[A-Za-z_]\w*\s*=\s*{re.escape(var)}\b", line.text
                ):
                    escaped.add(var)
            brace_depth += line.text.count("{") - line.text.count("}")
            if "{" in line.text or "}" in line.text:
                branch_epoch += 1
        if not allocations:
            return
        # Propagate escapes through container/holder field stores only when the
        # holder itself is caller-owned (pointer param), persistent (g_*), or escapes.
        changed = True
        while changed:
            changed = False
            for holder_norm, op, val_norm, store_line in stored_into:
                holder_root = re.split(r"->|\.", holder_norm, maxsplit=1)[0]
                holder_escapes_at: Optional[CodeLine] = None
                if (op == "->" and holder_root in pointer_params) or holder_root.startswith("g_"):
                    holder_escapes_at = store_line
                else:
                    for candidate_holder in (holder_norm, holder_root):
                        esc = [
                            el
                            for el in owner_escape_lines.get(candidate_holder, ())
                            if el.index >= store_line.index
                        ]
                        if esc:
                            holder_escapes_at = min(esc, key=lambda item: item.index)
                            break
                if holder_escapes_at is not None:
                    existing = owner_escape_lines.setdefault(val_norm, [])
                    if holder_escapes_at not in existing:
                        existing.append(holder_escapes_at)
                        changed = True
        return_lines = [line for line in lines if re.search(r"\breturn\b", line.text)]
        sink_line = return_lines[-1] if return_lines else lines[-1]

        def _member_transfers_via_owner(var: str, alloc_line: CodeLine) -> bool:
            prefixes = self._member_owner_prefixes(var)
            if not prefixes:
                return False
            for owner, op in prefixes:
                owner_keys = {owner, flow.resolve(owner)}
                # Guard 1: if the owner itself is locally freed after allocation
                # outside a NULL-failure guard for `var`, ownership did not transfer.
                owner_frees = [
                    fl
                    for key in owner_keys
                    for fl in released_owner_lines.get(key, ())
                    if fl.index > alloc_line.index
                ]
                if any(
                    not self._line_in_null_failure_guard(lines, alloc_line, fl, var)
                    for fl in owner_frees
                ):
                    continue
                if op == "->" and owner in pointer_params:
                    return True
                esc_candidates = [
                    el
                    for key in owner_keys
                    for el in owner_escape_lines.get(key, ())
                    if el.index >= alloc_line.index
                ]
                if not esc_candidates:
                    continue
                esc_line = min(esc_candidates, key=lambda item: item.index)
                esc_indices = {el.index for el in esc_candidates}
                # Guard 2: any early return strictly between allocation and owner escape
                # (other than a NULL-failure guard on `var` or an escape of `owner`)
                # leaks `var` on that exit path.
                early_leak = False
                for ret_line in return_lines:
                    if not (alloc_line.index < ret_line.index < esc_line.index):
                        continue
                    if ret_line.index in esc_indices:
                        continue
                    if self._line_in_null_failure_guard(lines, alloc_line, ret_line, var):
                        continue
                    early_leak = True
                    break
                if not early_leak:
                    return True
            return False

        leaked: List[Tuple[str, CodeLine]] = list(overwritten_leaks)
        seen_leaked = {(var, ln.number) for var, ln in leaked}
        for var, alloc_line in allocations.items():
            if var in released or var in escaped:
                continue
            if _member_transfers_via_owner(var, alloc_line):
                continue
            if (var, alloc_line.number) not in seen_leaked:
                leaked.append((var, alloc_line))
                seen_leaked.add((var, alloc_line.number))
        if not leaked:
            return
        _, first_line = leaked[0]
        leaked_names = ", ".join(f"`{var}`" for var, _ in leaked)
        emit(
            defect_class="memory_leak",
            rule="same_function_allocation_not_released",
            line=first_line,
            description=f"{leaked_names} 已分配，但未见局部的释放、返回或所有权转移。",
            root_cause="函数返回时仍有已持有的分配处于存活状态。",
            suggested_fix="在每个退出路径上释放该分配，或显式转移所有权。",
            source=", ".join(var for var, _ in leaked),
            sink=f"return at line {sink_line.number}",
            confidence=0.72,
            positive=[
                *(
                    f"line {alloc_line.number}: allocation assigned to `{var}`"
                    for var, alloc_line in leaked
                ),
                "no matching release/return/ownership transfer found in the function body",
                *(
                    f"unresolved release effect for `{var}`; requires validation"
                    for var, _ in leaked
                    if var in uncertain_release
                ),
            ],
        )

    def _rule_stale_resources(self, lines: List[CodeLine], emit) -> None:
        is_destructor = any(
            re.search(r"(?:^|::)~[A-Za-z_]\w*\s*\(", item.text) for item in lines[:6]
        )
        for line in lines:
            close = re.search(
                self._literal_api_pattern(r"\bclose\s*\(\s*(?P<fd>[A-Za-z_]\w*)\s*\)\s*;"),
                line.text,
            )
            if close:
                fd = close.group("fd")
                later = "\n".join(item.text for item in lines[line.index + 1 : line.index + 7])
                # A local descriptor closed before return is invalidated by
                # scope exit.  Missing ``fd = -1`` is a stale-handle lead only
                # for a persistent owner slot; a destructor is terminal too.
                persistent_owner = fd.startswith("g_") or fd.endswith("_")
                reset = re.search(rf"\b{re.escape(fd)}\s*=\s*-1\b", later)
                if persistent_owner and not is_destructor and not reset:
                    emit(
                        defect_class="stale_fd",
                        rule="fd_closed_without_invalidation",
                        line=line,
                        description="文件描述符被关闭，但缺少相邻的持有者失效处理。",
                        root_cause="其他路径可能在 close 之后重用陈旧的描述符值。",
                        suggested_fix="在 close 之后于同一同步下将持有描述符置为 -1。",
                        source=fd,
                        sink=line.text.strip(),
                        confidence=0.62,
                        positive=[f"line {line.number}: close without nearby fd=-1 assignment"],
                    )

            unmap = re.search(
                self._literal_api_pattern(
                    r"\bmunmap\s*\(\s*(?P<owner>[A-Za-z_]\w*(?:->[A-Za-z_]\w*)?)"
                ),
                line.text,
            )
            if unmap and self._semantic_call_allowed("munmap", "deallocator", "io_release"):
                later = "\n".join(item.text for item in lines[line.index + 1 : line.index + 8])
                owner = unmap.group("owner")
                persistent_owner = owner.startswith("g_") or "->" in owner or owner.endswith("_")
                if persistent_owner and not is_destructor and not re.search(
                    rf"\b{re.escape(owner)}\s*=\s*(?:NULL|nullptr|0)\b", later
                ):
                    emit(
                        defect_class="use_after_free",
                        rule="mapping_unmapped_without_pointer_clear",
                        line=line,
                        description="内存映射被解除，但未在附近清除共享的指针/长度。",
                        root_cause="稍后的读取者可能在 munmap 之后观察到陈旧的映射指针。",
                        suggested_fix="在持有保护锁的同时清除共享指针和长度。",
                        source=line.text.strip(),
                        sink=line.text.strip(),
                        confidence=0.7,
                        impact_level="high",
                        positive=[f"line {line.number}: munmap without nearby NULL reset"],
                    )

    def _previous_assignment_from_open(self, lines: List[CodeLine], idx: int, fd: str) -> bool:
        previous = "\n".join(item.text for item in lines[max(0, idx - 12) : idx])
        user_open_names: Set[str] = set(getattr(self, "_user_io_acquire_names", ()))
        user_open = self._names_pattern(user_open_names - _FD_OPEN_EXCLUDED_NAMES)
        return bool(
            re.search(
                self._literal_api_pattern(
                    rf"\b{re.escape(fd)}\s*=\s*(?:open|socket|accept|accept4|{user_open})\s*\("
                ),
                previous,
            )
        )


class GraphResourceLifecycleRules:
    def _rule_wrong_cleanup_type(
        self,
        view: FunctionView,
        by_name: Dict[str, FunctionView],
        issues: List[Dict[str, Any]],
    ) -> None:
        for line in view.lines:
            for call_name in self._called_names(line.text):
                callee = self._callee_view(call_name, by_name)
                if not callee:
                    continue
                explicit_release = (
                    call_name in self._free_names or call_name in self.semantics.io_releasers
                )
                cleanup_contract = bool(
                    re.search(r"(?:cleanup|destroy|release|deinit|fini)", call_name, re.I)
                    and re.search(
                        r"(?:free|close|munmap|pthread_[A-Za-z_]*destroy)\s*\(",
                        "\n".join(item.text for item in callee.lines),
                    )
                )
                if not explicit_release and not cleanup_contract:
                    continue
                param_type = self._first_param_type(callee.signature)
                if not param_type:
                    continue
                first_arg = self._first_call_arg(line.text, call_name)
                if not first_arg or not first_arg.startswith("&"):
                    continue
                arg_terms = set(self._identifier_terms(first_arg))
                type_terms = set(self._identifier_terms(param_type))
                if not type_terms:
                    continue
                overlap = arg_terms & type_terms
                if overlap:
                    continue
                if "." not in first_arg and "->" not in first_arg:
                    continue
                issues.append(
                    self._issue(
                        defect_class="type_confusion",
                        rule="cleanup_contract_type_mismatch",
                        view=view,
                        line=line,
                        description=(
                            f"`{call_name}` 期望 `{param_type}`，却接收到 `{first_arg}`，"
                            "后者看起来是另一个不同的结构体字段地址。"
                        ),
                        root_cause="用一个静态契约与被调用参数不匹配的对象调用了清理/销毁例程。",
                        suggested_fix="传入与清理契约匹配的对象，或按具体类型拆分清理函数。",
                        source=first_arg,
                        sink=f"{call_name}({param_type})",
                        confidence=0.82,
                        impact_level="high",
                        positive=[
                            f"line {line.number}: call argument `{first_arg}`",
                            f"{call_name} signature: `{callee.signature}`",
                        ],
                    )
                )

    def _graph_releases(
        self, line: GraphLine, function: str, *, include_delete: bool = False
    ) -> Iterable[Tuple[str, str]]:
        has_delete = include_delete and "delete" in line.text
        if not has_delete and not self._free_re.search(line.text):
            return
        registry = self.semantics.contracts
        names = self._free_names | {"delete"} if has_delete else self._free_names
        for api, args in registry.calls_in_text(names, line.text):
            if api == function or not args:
                continue
            if registry.find(api, "deallocator"):
                obj = registry.resolve_object(api, "deallocator", args)
            else:
                obj = args[0] if len(args) == 1 else ""
            if obj:
                first_element = re.fullmatch(r"&([A-Za-z_]\w*)\[0\]", obj)
                yield api, first_element[1] if first_element else obj

    def _rule_thread_argument_lifetime(
        self,
        view: FunctionView,
        issues: List[Dict[str, Any]],
    ) -> None:
        allocations: Dict[str, GraphLine] = {}
        released: set = set()
        thread_args: Dict[str, GraphLine] = {}
        for line in view.lines:
            alloc = self._alloc_assign_re.search(line.text)
            if alloc:
                allocations[alloc.group("var")] = line
            released.update(obj for _, obj in self._graph_releases(line, view.name))
            if "pthread_create" not in line.text or not self._semantic_call_allowed(
                "pthread_create", "thread_create"
            ):
                continue
            for var in allocations:
                if re.search(rf"&\s*{re.escape(var)}\s*(?:\[|\b)", line.text):
                    thread_args[var] = line
        for var, alloc_line in allocations.items():
            if var not in thread_args or var in released:
                continue
            issues.append(
                self._issue(
                    defect_class="memory_leak",
                    rule="heap_thread_argument_not_released",
                    view=view,
                    line=alloc_line,
                    description=(
                        f"`{var}` 被堆分配，且其元素地址被传给 `pthread_create`，"
                        "但持有者的分配在该函数中从未被释放。"
                    ),
                    root_cause="线程参数存储仍由初始化者持有，但没有任何清理路径释放它。",
                    suggested_fix="将分配存入分发者占有的字段并在关闭期间释放，或在所有工作线程加入后再释放。",
                    source=var,
                    sink=f"pthread_create at line {thread_args[var].number}",
                    confidence=0.78,
                    impact_level="medium",
                    positive=[
                        f"line {alloc_line.number}: `{var}` allocated",
                        f"line {thread_args[var].number}: `{var}` address escapes to worker thread",
                        "no matching release was found in the same ownership scope",
                    ],
                    evidence={
                        "path": {
                            "function": view.name,
                            "source_line": alloc_line.number,
                            "sink_line": thread_args[var].number,
                            "path_constraints": [
                                "worker may outlive initializer",
                                "owner remains local",
                            ],
                        }
                    },
                )
            )

    def _rule_global_container_lifecycle(
        self,
        view: FunctionView,
        issues: List[Dict[str, Any]],
    ) -> None:
        text = "\n".join(line.text for line in view.lines)
        optional_hooks = [
            c.symbol.name
            for c in self.semantics.contracts.contracts
            if c.role == "deallocator"
            and c.conditions
            and re.search(rf"\b{re.escape(c.symbol.name)}\s*\(", text)
        ]
        if optional_hooks and not self._free_re.search(text):
            line = self._first_line_containing(view, optional_hooks[0]) or view.lines[0]
            issues.append(
                self._issue(
                    defect_class="memory_leak",
                    rule="registered_global_object_missing_release_hook",
                    view=view,
                    line=line,
                    description="一个全局/容器占有的会话仅通过可选的 drop 钩子处理，缺少回退的释放路径。",
                    root_cause="清理协议依赖的钩子可能保持为 NULL 或未注册。",
                    suggested_fix="在初始化期间注册释放钩子，或增加一条无条件的回退释放路径。",
                    source="global container add/register path",
                    sink=line.text.strip(),
                    confidence=0.76,
                    impact_level="high",
                    positive=[
                        f"line {line.number}: cleanup depends on optional hook `{line.text.strip()}`"
                    ],
                )
            )

        global_acquisitions = [
            c
            for c in self.semantics.contracts.contracts
            if c.role in {"allocator", "io_acquire"}
            and c.carrier.kind == "global"
            and c.effects_trusted
            and not c.conditions
            and re.search(rf"\b{re.escape(c.symbol.name)}\s*\(", text)
        ]
        for contract in global_acquisitions:
            releases = {
                name
                for name in self.semantics.contracts.releases(contract.symbol.name)
                if self.semantics.contracts.allows(contract.symbol.name, name)
            }
            line = self._first_line_containing(view, contract.symbol.name) or view.lines[0]
            if releases and not self._global_contract_release_observed(view, text, contract):
                issues.append(
                    self._issue(
                        defect_class="memory_leak",
                        rule="global_container_registration_without_cleanup_path",
                        view=view,
                        line=line,
                        description="消息/动作路径将对象注册进全局所有权，却缺少可见的清理路径。",
                        root_cause="全局容器所有权已被获取，但没有与之配套的取消注册/移除(drop)释放协议。",
                        suggested_fix="为每个全局 add/register 动作配一条可到达的、针对同一对象的移除/释放路径。",
                        source="global registration action",
                        sink=line.text.strip(),
                        confidence=0.74,
                        impact_level="high",
                        positive=[f"line {line.number}: global registration action is visible"],
                    )
                )

        intrusive_link_re = re.compile(
            r"^(?:next|prev|head|tail|link|list|flink|blink|sibling|child|parent|"
            r"tqe_next|le_next|sle_next|stqe_next|cqe_next|"
            r"(?:[a-z0-9]+_)?(?:next|prev|link))$",
            re.IGNORECASE,
        )
        if not self._free_re.search(text):
            for idx, line in enumerate(view.lines):
                detached = re.search(
                    r"(?P<owner>[A-Za-z_]\w*)->(?P<link>[A-Za-z_]\w*)\s*=\s*"
                    r"(?P<node>[A-Za-z_]\w*)->(?P=link)\s*;",
                    line.text,
                )
                if not detached:
                    continue
                owner_name = detached.group("owner")
                link_name = detached.group("link")
                node_name = detached.group("node")
                if owner_name == node_name or not intrusive_link_re.match(link_name):
                    continue
                if self._link_field_is_non_pointer_in_program_facts(link_name):
                    continue
                tail = "\n".join(item.text for item in view.lines[idx + 1 :])
                if not re.search(
                    rf"\b{re.escape(node_name)}->(?:{re.escape(link_name)}|next|prev)\s*=\s*"
                    rf"(?:NULL|nullptr|0)\s*;",
                    tail,
                ):
                    continue
                if re.search(
                    rf"\breturn\s+{re.escape(node_name)}\s*;|"
                    rf"\b[A-Za-z_]\w*(?:->|\.)[A-Za-z_]\w*\s*=\s*{re.escape(node_name)}\s*;",
                    tail,
                ):
                    continue
                issues.append(
                    self._issue(
                        defect_class="memory_leak",
                        rule="container_unlink_without_release",
                        view=view,
                        line=line,
                        description="容器的 detach/unlink 操作移除了所有权可达性，却未释放被分离的对象。",
                        root_cause="对象已与其持有容器解除链接，但其分配及嵌套资源仍保持存活。",
                        suggested_fix="在解除链接后释放被分离对象及其嵌套资源，或显式转移所有权。",
                        source=line.text.strip(),
                        sink="container unlink/detach",
                        confidence=0.82,
                        impact_level="high",
                        positive=[
                            f"line {line.number}: a link bypasses the detached node and its linkage is cleared without release"
                        ],
                    )
                )
                break

        free_line = self._first_line_matching(view, self._free_re)
        if (
            re.search(r"pthread_mutex_init", text)
            and self._semantic_call_allowed("pthread_mutex_init", "lock_init")
            and free_line
            and not (
                re.search(r"pthread_mutex_destroy", text)
                and self._semantic_call_allowed("pthread_mutex_destroy", "lock_destroy")
            )
        ):
            line = free_line
            issues.append(
                self._issue(
                    defect_class="memory_leak",
                    rule="nested_mutex_cleanup_omitted",
                    view=view,
                    line=line,
                    description="一个初始化了嵌套互斥锁的节点被释放，却未销毁该互斥锁资源。",
                    root_cause="节点清理释放了分配，却遗漏了内嵌的同步原语。",
                    suggested_fix="在释放持有节点之前先销毁内嵌的 mutex/condition 资源。",
                    source="pthread_mutex_init in paired creation path",
                    sink=line.text.strip(),
                    confidence=0.8,
                    impact_level="medium",
                    positive=[
                        "function body references initialized mutex ownership",
                        f"line {line.number}: node allocation is freed",
                        "no pthread_mutex_destroy is visible in the cleanup path",
                    ],
                )
            )

        if (
            re.search(r"proc_head|child|children", text, re.I)
            and free_line
            and not re.search(
                r"\bwhile\b[^{;]*(?:proc|child)|for\s*\([^;]*(?:proc|child)", text, re.I
            )
        ):
            line = free_line
            issues.append(
                self._issue(
                    defect_class="memory_leak",
                    rule="child_list_cleanup_omitted",
                    view=view,
                    line=line,
                    description="父节点被释放，而其子节点/链表占有的字段未被遍历和释放。",
                    root_cause="复合容器的清理只释放了主节点，却跳过了嵌套的已持有子节点。",
                    suggested_fix="在释放父对象之前先遍历并释放每个子节点。",
                    source="nested child/list field",
                    sink=line.text.strip(),
                    confidence=0.78,
                    impact_level="high",
                    positive=[
                        "function references a child/list ownership field",
                        f"line {line.number}: parent object is freed",
                        "no child/list cleanup loop is visible",
                    ],
                )
            )

    def _link_field_is_non_pointer_in_program_facts(self, field_name: str) -> bool:
        """Return True when complete compiled layouts prove ``field_name`` is not a pointer field."""
        facts = getattr(self, "_current_program_facts", None)
        if not isinstance(facts, dict):
            return False
        bodies = facts.get("functions") or []
        if len(bodies) != 1:
            return False
        memory = bodies[0].get("memory_bounds") or {}
        layouts = memory.get("layouts") or {}
        if not isinstance(layouts, dict) or not layouts:
            return False
        matched = [
            field
            for record in layouts.values()
            if isinstance(record, dict) and record.get("is_complete")
            for field in (record.get("fields") or ())
            if isinstance(field, dict) and field.get("name") == field_name
        ]
        if not matched:
            return False
        return not any(field.get("kind") == "pointer" for field in matched)

    def _global_contract_release_observed(self, view, text, contract) -> bool:
        """A cleanup name alone cannot discharge a global resource obligation."""
        from ....semantics.contract_compiler import read_source_facts

        registry = self.semantics.contracts
        context = {"func_name": view.name, "file_path": view.file_path, "code": text}
        facts = read_source_facts(context, registry)
        if not facts.complete or facts.unknown_calls:
            return False
        events = registry.trace_calls(context)
        acquisitions = [
            e
            for e in events
            if e["symbol"] == contract.to_dict()["symbol"]
            and e["role"] == contract.role
            and e["applicability"] != "does_not_apply"
        ]
        if len(acquisitions) != 1:
            return False
        acquire = acquisitions[0]
        obj = acquire["object"]
        if any(obj == lhs or obj.startswith((lhs + ".", lhs + "->")) for lhs in facts.assignments):
            return False
        return any(
            release["call_ordinal"] > acquire["call_ordinal"]
            and release["role"] in {"deallocator", "io_release", "thread_release"}
            and release["guard"] in ({"op": "true"}, acquire["guard"])
            and registry.release_status(
                contract.symbol.name,
                release["symbol"]["name"],
                release["arguments"],
                acquired_object=obj,
                acquired_domain=acquire["resource_domain"],
                acquired_family=acquire["resource_family"],
            )
            == "applies"
            for release in events
        )

    def _emit_role_release_candidate(
        self,
        view: FunctionView,
        issues: List[Dict[str, Any]],
    ) -> None:
        text = "\n".join(line.text for line in view.lines)
        role_assign = self._first_line_matching(
            view, re.compile(r"->\s*role\s*=\s*(?P<role>[A-Za-z_]\w*)\s*;")
        )
        release_line = self._first_line_matching(
            view,
            re.compile(self._semantic_api_pattern(r"\b(?:free|close)\s*\([^;]*,\s*0\s*\)"), re.I),
        )
        if not (role_assign and release_line):
            return
        role_match = re.search(r"->\s*role\s*=\s*(?P<role>[A-Za-z_]\w*)\s*;", role_assign.text)
        role_name = role_match.group("role") if role_match else "role"
        if role_name not in text:
            return
        issues.append(
            self._issue(
                defect_class="memory_leak",
                rule="role_specific_release_uses_hardcoded_role",
                view=view,
                line=release_line,
                description="针对具体角色的释放辅助函数使用硬编码角色调用，而非对象所存储的角色。",
                root_cause="清理仅释放某一角色的资源，可能泄漏其他角色所占有的、角色特定的成员。",
                suggested_fix="将存储的角色/成员角色传给释放辅助函数，或按对象实际角色分派清理。",
                source=role_assign.text.strip(),
                sink=release_line.text.strip(),
                confidence=0.84,
                impact_level="high",
                positive=[
                    f"line {role_assign.number}: object role is set from `{role_name}`",
                    f"line {release_line.number}: role-specific release is called with literal `0`",
                ],
            )
        )

    def _emit_sigpipe_unhandled_candidate(
        self,
        view: FunctionView,
        issues: List[Dict[str, Any]],
    ) -> None:
        text = "\n".join(line.text for line in view.lines)
        if "SIGPIPE" in text or "MSG_NOSIGNAL" in text:
            return
        line = self._first_line_matching(
            view, re.compile(self._semantic_api_pattern(r"\b(?:write|send)\s*\("))
        )
        if not line:
            return
        if not re.search(
            r"(?:peer|socket|sock|pipe|conn|control|reply)",
            view.signature + "\n" + line.text,
            re.I,
        ):
            return
        issues.append(
            self._issue(
                defect_class="sigpipe_unhandled",
                rule="peer_write_without_sigpipe_handling",
                view=view,
                line=line,
                description="对端写入已发出，却缺少可见的 SIGPIPE 抑制或处理。",
                root_cause="向已关闭的对端写入可能在正常错误处理返回之前触发 SIGPIPE。",
                suggested_fix="使用 send(..., MSG_NOSIGNAL)、忽略/处理 SIGPIPE，或使用平台特定的无信号标志。",
                source=line.text.strip(),
                sink="closed peer write",
                confidence=0.84,
                impact_level="high",
                positive=[
                    f"line {line.number}: peer/control fd is written with `{line.text.strip()}`",
                    "no SIGPIPE handler, ignore policy, or MSG_NOSIGNAL flag is visible in the function",
                ],
            )
        )

    def _emit_alloc_free_mismatch_candidate(
        self,
        view: FunctionView,
        issues: List[Dict[str, Any]],
    ) -> None:
        from .native_memory import NativeMemoryFacts

        facts = self._current_program_facts
        bodies = facts.get("functions") or []
        if facts.get("complete") and len(bodies) == 1 and bodies[0].get("memory_bounds"):
            native = NativeMemoryFacts(bodies[0])
            for kind, origin, release in native.closed_memory_witnesses():
                if kind != "family_mismatch":
                    continue
                if self.restrict_to_semantics and any(
                    event.get("callee") and not self.semantics.contracts.find_for_call(
                        event["callee"]["name"], usr=event["callee"]["usr"]) for event in (origin, release)):
                    continue
                line = next((l for l in view.lines if l.number == release["location"]["line"]), None)
                if line:
                    issues.append(self._issue(defect_class="alloc_free_mismatch",
                        rule="callback_allocator_pair_not_enforced", view=view, line=line,
                        description="同一对象流入了与其分配族不兼容的释放器。",
                        root_cause="该路径使用了不同资源族的获取与释放接口。",
                        suggested_fix="按分配器契约选择匹配的释放器。", source=origin["name"],
                        sink=release["operation"], confidence=0.88, impact_level="high",
                        positive=["编译器记录了对象的获取点、释放点及同一声明身份。"],
                        evidence={"typed_resource_path": {"subject_usr": origin["subject_usr"],
                                  "acquire": origin["location"], "release": release["location"]}}))
        text = "\n".join(line.text for line in view.lines)
        if not ("mem_alloc_func" in text and "mem_free_func" in text):
            return
        alloc_assign = self._first_line_matching(
            view, re.compile(r"\b[A-Za-z_]\w*\.mem_alloc_func\s*=")
        )
        free_assign = self._first_line_matching(
            view, re.compile(r"\b[A-Za-z_]\w*\.mem_free_func\s*=")
        )
        alloc_call = self._first_line_matching(
            view, re.compile(r"\b[A-Za-z_]\w*\s*=\s*[A-Za-z_]\w*\.mem_alloc_func\s*\(")
        )
        free_call = self._first_line_matching(
            view, re.compile(r"\b[A-Za-z_]\w*\.mem_free_func\s*\(")
        )
        if not (alloc_assign and free_assign and alloc_call and free_call):
            return
        if not re.search(r"\?|noop|free|header|pool|custom", text, re.I):
            return
        issues.append(
            self._issue(
                defect_class="alloc_free_mismatch",
                rule="callback_allocator_pair_not_enforced",
                view=view,
                line=alloc_assign,
                description="分配与释放回调被独立选择，而未强制保证分配器的配对。",
                root_cause="由某一回调族分配的节点可能经由不兼容的回调/no-op/free 路径被释放。",
                suggested_fix="将分配器身份与分配一起存储，或将 allocator/free 回调注册为经校验的原子配对。",
                source=f"{alloc_assign.text.strip()} / {free_assign.text.strip()}",
                sink=free_call.text.strip(),
                confidence=0.84,
                impact_level="high",
                positive=[
                    f"line {alloc_assign.number}: allocator callback is selected",
                    f"line {free_assign.number}: free callback is selected separately",
                    f"line {alloc_call.number}: allocation uses the selected callback",
                    f"line {free_call.number}: release uses the selected free callback",
                ],
            )
        )

    def _rule_paired_member_cleanup_protocols(
        self,
        views: Sequence[FunctionView],
        issues: List[Dict[str, Any]],
    ) -> None:
        self._emit_factory_returned_member_cleanup_gaps(views, issues)
        self._emit_getter_backed_member_cleanup_gaps(views, issues)
        for view in views:
            self._rule_same_function_helper_alloc_member_cleanup_gap(view, issues)

        member_allocs: List[Dict[str, Any]] = []
        for view in views:
            if view.name not in self._alloc_names:
                continue
            for line in view.lines:
                match = re.search(
                    self._semantic_api_pattern(
                        r"\b(?P<obj>[A-Za-z_]\w*)->(?P<field>[A-Za-z_]\w*)\s*=\s*"
                        r"(?:\([^)]*\)\s*)?"
                        r"(?P<api>(?:malloc|calloc|realloc|strdup))\s*\("
                    ),
                    line.text,
                    re.I,
                )
                if not match:
                    continue
                field = match.group("field")
                if not re.search(
                    r"(?:payload|data|buf|buffer|key|name|str|child|children|list)", field, re.I
                ):
                    continue
                member_allocs.append(
                    {
                        "view": view,
                        "line": line,
                        "object": match.group("obj"),
                        "field": field,
                        "api": match.group("api"),
                    }
                )
        if not member_allocs:
            return

        for view in views:
            if view.name not in self._free_names:
                continue
            releases = [
                (line, api, obj)
                for line in view.lines
                for api, obj in self._graph_releases(line, view.name, include_delete=True)
            ]
            released_objects = {obj for _, _, obj in releases}
            for free_line, api, free_arg in releases:
                if api not in self._free_names:
                    continue
                parent = re.split(r"->|\.", free_arg, maxsplit=1)[0]
                if parent != free_arg and parent in released_objects:
                    continue
                for alloc in member_allocs:
                    field = str(alloc["field"])
                    creator = alloc["view"]
                    if creator.name == view.name or not self.semantics.contracts.allows(
                        creator.name, view.name
                    ):
                        continue
                    if free_arg.endswith(("->" + field, "." + field)):
                        continue
                    if (
                        f"{free_arg}->{field}" in released_objects
                        or f"{free_arg}.{field}" in released_objects
                    ):
                        continue
                    alloc_line = alloc["line"]
                    issues.append(
                        self._issue(
                            defect_class="memory_leak",
                            rule="paired_free_wrapper_omits_dynamic_member",
                            view=view,
                            line=free_line,
                            description=(
                                f"`{view.name}` 释放了 `{free_arg}`，却遗漏了由 `{creator.name}` 分配的、"
                                f"被动态持有的成员 `{field}`。"
                            ),
                            root_cause=(
                                "free 包装函数在未释放由配对构造函数初始化的已持有动态负载的情况下，"
                                "就释放了外围对象。"
                            ),
                            suggested_fix=f"在释放 `{free_arg}` 之前先释放 `{free_arg}->{field}`，或调用该成员的清理辅助函数。",
                            source=f"{creator.name}:{alloc_line.number}:{alloc_line.text.strip()}",
                            sink=f"{api}({free_arg})",
                            confidence=0.82,
                            impact_level="high",
                            positive=[
                                f"{creator.name} line {alloc_line.number}: `{field}` receives dynamic storage via `{alloc['api']}`",
                                f"{view.name} line {free_line.number}: wrapper releases `{free_arg}`",
                                f"`{view.name}` has no visible release of `{free_arg}->{field}`",
                            ],
                            negative=[
                                "Validator must confirm the member is not intentionally transferred before wrapper cleanup."
                            ],
                            evidence={
                                "path": {
                                    "allocator_function": creator.name,
                                    "cleanup_function": view.name,
                                    "source_line": alloc_line.number,
                                    "sink_line": free_line.number,
                                    "complete_in_function": False,
                                    "path_constraints": [
                                        "paired constructor/free-wrapper ownership contract"
                                    ],
                                }
                            },
                        )
                    )
                    break

    def _emit_factory_returned_member_cleanup_gaps(
        self,
        views: Sequence[FunctionView],
        issues: List[Dict[str, Any]],
    ) -> None:
        """Detect a conditionally-created returned member omitted by a destructor.

        The producer must return a local aggregate, create one of its members
        only when that member was null, and obtain the value from ``new`` or a
        current exact allocator contract.  The consumer must store that exact
        factory result in a constructor member and its matching destructor
        must visibly clean another member of the aggregate while omitting the
        acquired one.  These constraints keep this out of name-only ownership
        guessing while covering C++ option/sanitizer factories.
        """

        from collections import Counter

        short_names = Counter(view.name.rsplit("::", 1)[-1] for view in views)
        cxx_new_factories = {
            str(view.name).rsplit("::", 1)[-1]
            for view in views
            if short_names[view.name.rsplit("::", 1)[-1]] == 1
            and re.search(
                r"\breturn\s+new\s+[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*(?:\s*<[^;>]+>)?\s*\(",
                "\n".join(line.text for line in view.lines),
            )
        }
        producers: List[Dict[str, Any]] = []
        for view in views:
            text = "\n".join(line.text for line in view.lines)
            returned = re.findall(r"\breturn\s+(?P<local>[A-Za-z_]\w*)\s*;", text)
            if len(set(returned)) != 1:
                continue
            local = returned[0]
            if not re.search(
                rf"\b[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*(?:\s*<[^;>]+>)?\s+"
                rf"{re.escape(local)}\s*=",
                text,
            ):
                continue
            for index, guard_line in enumerate(view.lines):
                guard = re.search(
                    rf"\bif\s*\(\s*{re.escape(local)}\s*\.\s*"
                    r"(?P<field>[A-Za-z_]\w*)\s*==\s*(?:NULL|nullptr|0)\s*\)",
                    guard_line.text,
                )
                if not guard:
                    continue
                field = guard.group("field")
                assignment = None
                rhs = ""
                for candidate in view.lines[index + 1 : index + 9]:
                    assigned = re.search(
                        rf"\b{re.escape(local)}\s*\.\s*{re.escape(field)}\s*=\s*"
                        r"(?P<rhs>[^;]+)\s*;",
                        candidate.text,
                    )
                    if assigned:
                        assignment = candidate
                        rhs = assigned.group("rhs").strip()
                        break
                if assignment is None:
                    continue
                if not self._trusted_factory_member_acquire(
                    view,
                    assignment,
                    rhs,
                    cxx_new_factories=cxx_new_factories,
                ):
                    continue
                producers.append(
                    {
                        "view": view,
                        "local": local,
                        "field": field,
                        "guard": guard_line,
                        "assignment": assignment,
                        "rhs": rhs,
                    }
                )

        for producer in producers:
            factory = producer["view"]
            factory_name = str(factory.name).rsplit("::", 1)[-1]
            if short_names[factory_name] != 1:
                continue
            field = str(producer["field"])
            for constructor in views:
                class_name = self._constructor_class_name(constructor.name)
                if not class_name:
                    continue
                constructor_text = "\n".join(line.text for line in constructor.lines)
                init = re.search(
                    rf"\b(?P<member>[A-Za-z_]\w*)\s*\(\s*(?:(?:[A-Za-z_]\w*)::)*"
                    rf"{re.escape(factory_name)}\s*\(",
                    constructor_text,
                )
                if not init:
                    continue
                member = init.group("member")
                destructors = [
                    view for view in views if self._destructor_class_name(view.name) == class_name
                ]
                if len(destructors) != 1:
                    continue
                destructor = destructors[0]
                destructor_text = "\n".join(line.text for line in destructor.lines)
                target = rf"{re.escape(member)}\s*(?:\.|->)\s*{re.escape(field)}"
                if re.search(
                    rf"\b(?:delete\s*(?:\[\s*\])?|free\s*\()\s*{target}",
                    destructor_text,
                ):
                    continue
                sibling_cleanup = next(
                    (
                        line
                        for line in destructor.lines
                        if re.search(
                            rf"\bdelete\s*(?:\[\s*\])?\s*{re.escape(member)}\s*"
                            r"(?:\.|->)\s*[A-Za-z_]\w*",
                            line.text,
                        )
                    ),
                    None,
                )
                if sibling_cleanup is None:
                    continue
                sink_line = destructor.lines[-1] if destructor.lines else sibling_cleanup
                assignment = producer["assignment"]
                issue = self._issue(
                    defect_class="memory_leak",
                    rule="paired_free_wrapper_omits_dynamic_member",
                    view=destructor,
                    line=sink_line,
                    description=(
                        f"`{factory.name}` 在空值分支为返回对象的 `{field}` 创建资源，"
                        f"构造函数把该对象保存到 `{member}`，但 `{destructor.name}` 未清理 "
                        f"`{member}.{field}`。"
                    ),
                    root_cause=(
                        "按条件创建的成员所有权随返回对象进入类成员；析构函数清理了同一"
                        "聚合对象的其他动态成员，却遗漏了该成员的释放路径。"
                    ),
                    suggested_fix=(
                        f"记录 `{member}.{field}` 是否由本对象创建，并在析构时执行匹配释放，"
                        "或改用明确表达所有权的 RAII 成员。"
                    ),
                    source=f"{factory.name}:{assignment.number}:{assignment.text.strip()}",
                    sink=f"{destructor.name}: exit without releasing {member}.{field}",
                    confidence=0.9,
                    impact_level="high",
                    positive=[
                        f"{factory.name} line {producer['guard'].number}: `{field}` is created only when the copied member is null",
                        f"{factory.name} line {assignment.number}: `{field}` receives an allocation-backed value",
                        f"{constructor.name}: `{member}` stores the exact factory result",
                        f"{destructor.name} line {sibling_cleanup.number}: the destructor cleans a sibling owned member but never `{member}.{field}`",
                    ],
                    negative=[
                        "no matching delete/free of the acquired member is visible in the exact destructor",
                    ],
                    evidence={
                        "source": {
                            "expression": assignment.text.strip(),
                            "file": factory.file_path,
                            "line": assignment.number,
                        },
                        "sink": {
                            "operation": f"destructor exit without releasing {member}.{field}",
                            "file": destructor.file_path,
                            "line": sink_line.number,
                        },
                        "path": {
                            "factory_function": factory.name,
                            "factory_function_identity": [factory.build_context_id, factory.usr],
                            "constructor_function": constructor.name,
                            "constructor_function_identity": [
                                constructor.build_context_id,
                                constructor.usr,
                            ],
                            "destructor_function": destructor.name,
                            "destructor_function_identity": [
                                destructor.build_context_id,
                                destructor.usr,
                            ],
                            "source_line": assignment.number,
                            "sink_line": sink_line.number,
                            "complete_in_function": False,
                            "path_constraints": [
                                f"{producer['local']}.{field} is null",
                                f"{member} receives the returned aggregate",
                                f"{member}.{field} reaches destructor exit without release",
                            ],
                        },
                        "ownership": {
                            "carrier": f"return.{field}",
                            "consumer": f"{class_name}.{member}.{field}",
                            "acquire_expression": producer["rhs"],
                            "release": "absent",
                        },
                    },
                )
                if not issue.get("_zscope_rule_policy_filtered"):
                    issues.append(issue)

    def _trusted_factory_member_acquire(
        self,
        view: FunctionView,
        line: GraphLine,
        rhs: str,
        *,
        cxx_new_factories: Optional[Set[str]] = None,
    ) -> bool:
        if re.match(r"^new\b", rhs):
            return True
        call = re.match(r"(?:(?:[A-Za-z_]\w*)::)*(?P<name>[A-Za-z_]\w*)\s*\(", rhs)
        if not call:
            return False
        name = call.group("name")
        if name in (cxx_new_factories or set()):
            return True
        facts = self._program_facts_for_view(view)
        build_context_id = str(facts.get("build_context_id") or "")
        bodies = [row for row in facts.get("functions", []) or [] if isinstance(row, Mapping)]
        if len(bodies) != 1:
            return False
        for event in bodies[0].get("events", []) or []:
            if not isinstance(event, Mapping) or event.get("event_kind") != "call":
                continue
            location = event.get("location")
            location = location if isinstance(location, Mapping) else {}
            if int(location.get("line") or 0) != line.number:
                continue
            callee = event.get("callee")
            callee = callee if isinstance(callee, Mapping) else {}
            callee_name = str(callee.get("qualified_name") or callee.get("name") or "")
            if callee_name.rsplit("::", 1)[-1] != name:
                continue
            callee_usr = str(callee.get("usr") or callee.get("referenced_usr") or "")
            for contract in self.semantics.contracts.find_for_call(
                callee_name,
                build_context_id=build_context_id,
                usr=callee_usr,
            ):
                if (
                    contract.role in {"allocator", "calloc", "reallocator"}
                    and contract.carrier.kind == "return"
                    and contract.effects_trusted
                ):
                    return True
        return False

    @staticmethod
    def _constructor_class_name(name: str) -> str:
        parts = str(name).split("::")
        if len(parts) >= 2 and parts[-1] == parts[-2] and not parts[-1].startswith("~"):
            return "::".join(parts[:-1])
        return ""

    @staticmethod
    def _destructor_class_name(name: str) -> str:
        parts = str(name).split("::")
        if len(parts) >= 2 and parts[-1] == f"~{parts[-2]}":
            return "::".join(parts[:-1])
        return ""

    def _emit_getter_backed_member_cleanup_gaps(
        self,
        views: Sequence[FunctionView],
        issues: List[Dict[str, Any]],
    ) -> None:
        """Close the getter-alias gap in composite owner cleanup.

        The graph pass can prove that a getter returns a particular global
        owner.  If a consumer allocates an indexed/member child through that
        alias and then frees the global owner without releasing the child,
        the existing paired-member rule applies without relying on names.
        """

        returned_globals: Dict[str, str] = {}
        for view in views:
            body = "\n".join(line.text for line in view.lines)
            returned = re.search(r"\breturn\s+(?P<global>g_[A-Za-z_]\w*)\s*;", body)
            if returned:
                returned_globals[view.name] = returned.group("global")
        if not returned_globals:
            return

        for view in views:
            text = "\n".join(line.text for line in view.lines)
            alias_line = None
            owner = getter = ""
            for line in view.lines:
                alias = re.search(
                    r"\b(?:struct\s+)?[A-Za-z_]\w*(?:\s*\*)+\s*"
                    r"(?P<owner>[A-Za-z_]\w*)\s*=\s*"
                    r"(?P<getter>[A-Za-z_]\w*)\s*\(\s*\)\s*;",
                    line.text,
                )
                if alias and alias.group("getter") in returned_globals:
                    alias_line = line
                    owner = alias.group("owner")
                    getter = alias.group("getter")
                    break
            if alias_line is None:
                continue
            global_owner = returned_globals[getter]
            member_line = None
            member = api = ""
            for line in view.lines[alias_line.index + 1 :]:
                allocated = re.search(
                    self._semantic_api_pattern(
                        rf"\b{re.escape(owner)}->(?P<field>[A-Za-z_]\w*)"
                        r"(?:\s*\[[^\]]+\])?\s*=\s*(?:\([^)]*\)\s*)?"
                        r"(?P<api>(?:malloc|calloc|realloc|strdup))\s*\("
                    ),
                    line.text,
                    re.I,
                )
                if allocated:
                    member_line = line
                    member = allocated.group("field")
                    api = allocated.group("api")
                    break
            if member_line is None:
                continue
            parent_release = self._first_line_matching(
                view,
                re.compile(
                    self._semantic_api_pattern(
                        rf"\b(?:free)\s*\(\s*{re.escape(global_owner)}\s*\)"
                    ),
                    re.I,
                ),
            )
            if parent_release is None:
                continue
            if re.search(
                self._semantic_api_pattern(
                    rf"\b(?:free)\s*\([^;]*\b{re.escape(owner)}->{re.escape(member)}\b"
                ),
                text,
                re.I,
            ):
                continue
            issues.append(
                self._issue(
                    defect_class="memory_leak",
                    rule="paired_free_wrapper_omits_dynamic_member",
                    view=view,
                    line=member_line,
                    description=(
                        f"`{getter}` 返回的全局持有者通过 `{owner}->{member}` 获取了动态资源，"
                        f"但清理只释放了外围持有者 `{global_owner}`。"
                    ),
                    root_cause="getter 返回别名下的动态成员在外围所有者释放前没有被逐项释放。",
                    suggested_fix=f"释放 `{global_owner}` 前遍历并释放 `{owner}->{member}` 的有效元素。",
                    source=f"{getter} -> {global_owner}",
                    sink=parent_release.text.strip(),
                    confidence=0.86,
                    impact_level="high",
                    positive=[
                        f"{getter}: returns exact global owner `{global_owner}`",
                        f"line {alias_line.number}: `{owner}` receives that getter result",
                        f"line {member_line.number}: `{owner}->{member}` receives storage via `{api}`",
                        f"line {parent_release.number}: the global owner is released without member cleanup",
                    ],
                    negative=[
                        "Validator must confirm no external destructor releases the indexed member array."
                    ],
                    evidence={
                        "path": {
                            "getter_function": getter,
                            "cleanup_function": view.name,
                            "source_line": member_line.number,
                            "sink_line": parent_release.number,
                            "complete_in_function": False,
                            "path_constraints": ["getter-to-global owner alias"],
                        }
                    },
                )
            )

    def _rule_same_function_helper_alloc_member_cleanup_gap(
        self,
        view: FunctionView,
        issues: List[Dict[str, Any]],
    ) -> None:
        text = "\n".join(line.text for line in view.lines)
        alloc_match = re.search(
            self._semantic_api_pattern(
                r"\b(?P<var>[A-Za-z_]\w*)\s*=\s*" r"(?P<api>(?:malloc|calloc|realloc|strdup))\s*\("
            ),
            text,
            re.I,
        )
        if not alloc_match:
            return
        alloc_context = alloc_match.group(0)
        alloc_line_for_context = self._first_line_matching(
            view,
            re.compile(
                rf"\b{re.escape(alloc_match.group('var'))}\s*=\s*{re.escape(alloc_match.group('api'))}\s*\(",
                re.I,
            ),
        )
        if alloc_line_for_context:
            alloc_context = alloc_line_for_context.text
        owned_members = {
            c.carrier.member_path.removeprefix("->").removeprefix(".")
            for c in self.semantics.contracts.find(alloc_match.group("api"))
            if c.carrier.kind == "return" and c.carrier.member_path and not c.conditions
        }
        if not owned_members:
            return
        var_name = alloc_match.group("var")
        if not re.search(
            self._semantic_api_pattern(rf"\b(?:free)\s*\(\s*{re.escape(var_name)}\s*\)"), text
        ):
            return
        released_members = {
            match.group(1).lower()
            for match in re.finditer(
                self._semantic_api_pattern(
                    rf"\b(?:free)\s*\(\s*{re.escape(var_name)}\s*->\s*([A-Za-z_]\w*)\s*\)"
                ),
                text,
                re.I,
            )
        }
        if not released_members:
            return
        likely_owned_members = sorted(owned_members)
        missing_member = next(
            (member for member in likely_owned_members if member not in released_members), ""
        )
        if not missing_member:
            return
        free_line = self._first_line_matching(
            view,
            re.compile(
                self._semantic_api_pattern(rf"\b(?:free)\s*\(\s*{re.escape(var_name)}\s*\)"), re.I
            ),
        )
        alloc_line = self._first_line_matching(
            view,
            re.compile(
                rf"\b{re.escape(var_name)}\s*=\s*{re.escape(alloc_match.group('api'))}\s*\(", re.I
            ),
        )
        if not free_line:
            return
        issues.append(
            self._issue(
                defect_class="memory_leak",
                rule="same_function_helper_alloc_wrapper_member_leak",
                view=view,
                line=free_line,
                description=(
                    f"`{view.name}` 注销了由 `{alloc_match.group('api')}` 分配的文件节点包装，"
                    f"并释放了 `{var_name}`，却遗漏了所占有的 `{missing_member}` payload/path 成员，"
                    "导致负载泄漏。"
                ),
                root_cause=(
                    "注销清理释放了包装节点，而动态分配的文件节点 payload/path 成员仍由"
                    "该包装节点所有并发生泄漏。"
                ),
                suggested_fix=f"在释放 `{var_name}` 之前先释放 `{var_name}->{missing_member}`，或委托给完整的节点析构函数。",
                source=alloc_line.text.strip() if alloc_line else alloc_match.group(0),
                sink=free_line.text.strip(),
                confidence=0.83,
                impact_level="high",
                positive=[
                    f"line {alloc_line.number if alloc_line else free_line.number}: wrapper node is allocated via `{alloc_match.group('api')}`",
                    f"cleanup releases member(s) {sorted(released_members)} and then frees `{var_name}`",
                    f"no release of likely owned `{var_name}->{missing_member}` payload/path is visible",
                ],
                negative=[
                    "Validator must confirm the allocation helper does not transfer or omit this member by contract."
                ],
                evidence={
                    "path": {
                        "allocation_function": alloc_match.group("api"),
                        "cleanup_function": view.name,
                        "source_line": alloc_line.number if alloc_line else free_line.number,
                        "sink_line": free_line.number,
                        "complete_in_function": True,
                        "path_constraints": ["same-function helper allocation cleanup contract"],
                    }
                },
            )
        )

    def _rule_paired_lifecycle_protocols(
        self,
        views: Sequence[FunctionView],
        issues: List[Dict[str, Any]],
    ) -> None:
        texts = {view.name: "\n".join(line.text for line in view.lines) for view in views}
        creation_views = [view for view in views if view.name in self._alloc_names]
        for view in views:
            if view.name not in self._free_names:
                continue
            text = texts[view.name]
            free_line = self._first_line_matching(view, self._free_re)
            if not free_line:
                continue

            if not (
                re.search(r"pthread_mutex_destroy", text)
                and self._semantic_call_allowed("pthread_mutex_destroy", "lock_destroy")
            ):
                paired_init = next(
                    (
                        creator
                        for creator in creation_views
                        if creator.name != view.name
                        and "pthread_mutex_init" in texts[creator.name]
                        and self._semantic_call_allowed("pthread_mutex_init", "lock_init")
                        and self.semantics.contracts.allows(creator.name, view.name)
                    ),
                    None,
                )
                if paired_init:
                    issues.append(
                        self._issue(
                            defect_class="memory_leak",
                            rule="paired_nested_mutex_cleanup_omitted",
                            view=view,
                            line=free_line,
                            description=(
                                f"`{view.name}` 释放了一个协议对象，而配对的创建者 "
                                f"`{paired_init.name}` 初始化了一个内嵌互斥锁。"
                            ),
                            root_cause="destroy/注销路径释放了分配，却遗漏了由配对的创建/注册路径建立的嵌套同步清理。",
                            suggested_fix="在释放已注册对象之前先销毁内嵌的 mutex/condition 资源。",
                            source=f"{paired_init.name}:pthread_mutex_init",
                            sink=free_line.text.strip(),
                            confidence=0.82,
                            impact_level="medium",
                            positive=[
                                f"{paired_init.name}: paired creation path initializes a mutex",
                                f"line {free_line.number}: cleanup frees the object",
                                "no pthread_mutex_destroy is visible in the cleanup function",
                            ],
                        )
                    )

            child_owner = next(
                (
                    creator
                    for creator in creation_views
                    if creator.name != view.name
                    and re.search(
                        r"->\s*(?:proc_head|child|children|next_child)", texts[creator.name], re.I
                    )
                    and self.semantics.contracts.allows(creator.name, view.name)
                ),
                None,
            )
            if child_owner and not re.search(
                r"\bwhile\b[^{;]*(?:proc|child)|for\s*\([^;]*(?:proc|child)", text, re.I
            ):
                issues.append(
                    self._issue(
                        defect_class="memory_leak",
                        rule="paired_child_list_cleanup_omitted",
                        view=view,
                        line=free_line,
                        description=(
                            f"`{view.name}` 释放了一个父对象，而配对的变更者 "
                            f"`{child_owner.name}` 附加了子节点/链表节点。"
                        ),
                        root_cause="delete/移除路径丢弃了父节点的分配，却未遍历嵌套的已持有子节点。",
                        suggested_fix="在释放父对象之前先遍历并释放每个子节点/链表节点。",
                        source=f"{child_owner.name}:child attachment",
                        sink=free_line.text.strip(),
                        confidence=0.82,
                        impact_level="high",
                        positive=[
                            f"{child_owner.name}: paired path attaches child/list nodes",
                            f"line {free_line.number}: cleanup frees the parent object",
                            "no child/list cleanup loop is visible in the delete path",
                        ],
                    )
                )

    @staticmethod
    def _is_primitive_pointer_type(type_name: str) -> bool:
        normalized = re.sub(r"\s+", " ", str(type_name or "").replace("const", "").strip())
        return normalized in {"char*", "unsigned char*", "void*", "int*", "size_t*", "uint8_t*"}

    def _rule_paired_global_registration_cleanup(
        self,
        views: Sequence[FunctionView],
        issues: List[Dict[str, Any]],
    ) -> None:
        texts = {view.name: "\n".join(line.text for line in view.lines) for view in views}
        cleanup_views = [
            view
            for view in views
            if view.name in self._free_names or view.name in self.semantics.io_releasers
        ]
        for view in views:
            text = texts[view.name]
            global_contracts = [
                c
                for c in self.semantics.contracts.find(view.name)
                if c.role in {"allocator", "io_acquire"}
                and c.carrier.kind == "global"
                and c.carrier.global_name
                and not c.conditions
            ]
            if not global_contracts:
                continue
            line = next(
                (
                    item
                    for item in view.lines
                    if any(c.carrier.global_name in item.text for c in global_contracts)
                ),
                None,
            )
            if line is None:
                continue
            paired_cleanup = next(
                (
                    cleanup
                    for cleanup in cleanup_views
                    if cleanup.name != view.name
                    and self.semantics.contracts.allows(view.name, cleanup.name)
                    and self._first_line_matching(cleanup, self._free_re) is None
                ),
                None,
            )
            if not paired_cleanup:
                continue
            cleanup_line = (
                self._first_line_matching(paired_cleanup, re.compile(r"LOG_|return", re.I))
                or paired_cleanup.lines[0]
            )
            issues.append(
                self._issue(
                    defect_class="memory_leak",
                    rule="paired_global_registration_cleanup_omitted",
                    view=view,
                    line=line,
                    description=(
                        f"`{view.name}` 将会话/对象注册进全局所有权，而配对的清理 "
                        f"`{paired_cleanup.name}` 在返回时未移除或释放该对象。"
                    ),
                    root_cause="契约中的全局资源获取路径将所有权转移进全局容器，但协议清理端点未注销或释放已注册的对象。",
                    suggested_fix="为全局资源获取路径配一条清理路径，将准确的 key/对象从全局容器中移除并释放其分配。",
                    source=f"{view.name}:{line.number}:global registration",
                    sink=f"{paired_cleanup.name}:{cleanup_line.number}:missing remove/release",
                    confidence=0.82,
                    impact_level="high",
                    positive=[
                        f"{view.name} line {line.number}: global registration path `{line.text.strip()}`",
                        f"{paired_cleanup.name} line {cleanup_line.number}: cleanup path `{cleanup_line.text.strip()}`",
                        "paired cleanup contains no remove/drop/release/free operation for the global session/object",
                    ],
                    evidence={
                        "path": {
                            "function": view.name,
                            "cleanup_function": paired_cleanup.name,
                            "source_line": line.number,
                            "sink_line": cleanup_line.number,
                            "complete_in_function": False,
                            "path_constraints": [
                                "global acquisition succeeds",
                                "cleanup is later invoked for the same protocol",
                            ],
                        },
                        "lifecycle_pair": {
                            "registration_function": view.name,
                            "cleanup_function": paired_cleanup.name,
                        },
                    },
                )
            )

    @staticmethod
    def _first_param_type(signature: str) -> str:
        match = re.search(r"\((?P<params>[^)]*)\)", signature)
        if not match:
            return ""
        first = match.group("params").split(",", 1)[0].strip()
        if not first or first == "void":
            return ""
        first = re.sub(r"\bconst\b|\bvolatile\b", "", first).strip()
        first = re.sub(r"\s+", " ", first)
        first = re.sub(r"\b[A-Za-z_]\w*$", "", first).strip()
        return first.strip()

    @staticmethod
    def _identifier_terms(value: str) -> List[str]:
        parts = re.findall(r"[A-Za-z_]\w*", value)
        terms: List[str] = []
        for part in parts:
            split = re.sub(r"([a-z])([A-Z])", r"\1 \2", part).replace("_", " ")
            terms.extend(piece.lower() for piece in split.split() if len(piece) > 2)
        return terms

    @staticmethod
    def _first_call_arg(text: str, call_name: str) -> str:
        match = re.search(rf"\b{re.escape(call_name)}\s*\((?P<args>[^;]*)\)", text)
        if not match:
            return ""
        return match.group("args").split(",", 1)[0].strip()

    @staticmethod
    def _first_line_containing(view: FunctionView, needle: str) -> Optional[GraphLine]:
        return next((line for line in view.lines if needle in line.text), None)


class ClangResourceLifecycleRules:

    def _maybe_emit_global_mapping_overwrite(
        self,
        issues: List[Dict[str, Any]],
        func_name: str,
        file_path: str,
        lines: Sequence[ClangCfgLine],
        allowed_skills: Optional[Set[str]],
        line: ClangCfgLine,
    ) -> None:
        publish = re.search(
            r"\b(?P<slot>g_[A-Za-z_0-9]+(?:\.|->)[A-Za-z_0-9]+)\s*=\s*"
            r"(?:\([^)]*\)\s*)?(?P<value>[A-Za-z_]\w*)\s*;",
            line.text,
        )
        if not publish:
            return
        value = publish.group("value")
        acquire_line = next(
            (
                item
                for item in reversed(lines[max(0, line.index - 20) : line.index])
                if re.search(
                    rf"\b{re.escape(value)}\s*=\s*(?:\([^)]*\)\s*)?mmap\s*\(",
                    item.text,
                )
            ),
            None,
        )
        if acquire_line is None or not self._semantic_call_allowed("mmap", "allocator"):
            return
        slot = publish.group("slot")
        prior = "\n".join(item.text for item in lines[: line.index])
        if re.search(
            rf"\bmunmap\s*\(\s*(?:\([^)]*\)\s*)?{re.escape(slot)}\b",
            prior,
        ):
            return
        if re.search(
            rf"\bif\s*\([^)]*{re.escape(slot)}[^)]*(?:==\s*(?:NULL|0)|!\s*{re.escape(slot)})",
            prior,
        ):
            return
        self._emit(
            issues,
            func_name,
            file_path,
            lines,
            allowed_skills,
            defect_class="memory_leak",
            rule="clang_cfg_slot_overwrite_without_existing_owner_cleanup",
            line=line,
            description=f"新映射被写入全局槽位 `{slot}`，但旧映射在覆盖前没有被解除。",
            root_cause="可重复调用的映射路径覆盖了持有旧 mmap 地址的唯一全局句柄。",
            suggested_fix="在替换全局映射前对旧地址和长度执行 munmap，或拒绝重复映射。",
            source=acquire_line.text,
            sink=line.text,
            confidence=0.91,
            impact_level="medium",
            positive=[
                f"line {acquire_line.number}: a new mapping is acquired into `{value}`",
                f"line {line.number}: global mapping slot `{slot}` is overwritten",
                "no prior munmap of the same global slot is visible",
            ],
            negative=[],
            ast_cfg=self._ast_cfg_pack(
                lines,
                [
                    self._event("mapping_acquire", acquire_line, value, "mmap", acquire_line.text),
                    self._event("global_mapping_publish", line, slot, value, line.text),
                ],
                [acquire_line.number, line.number],
            ),
        )

    def _maybe_emit_guarded_fd_release_gap(
        self,
        issues: List[Dict[str, Any]],
        func_name: str,
        file_path: str,
        lines: Sequence[ClangCfgLine],
        allowed_skills: Optional[Set[str]],
        line: ClangCfgLine,
    ) -> None:
        close = re.search(
            r"\bclose\s*\(\s*(?P<owner>[A-Za-z_]\w*)\s*->\s*(?P<field>[A-Za-z_]\w*)\s*\)",
            line.text,
        )
        if not close or not self._semantic_call_allowed("close", "io_release"):
            return
        owner = close.group("owner")
        field = close.group("field")
        guard = next(
            (
                item
                for item in reversed(lines[max(0, line.index - 8) : line.index])
                if re.search(
                    rf"\bif\s*\([^)]*{re.escape(owner)}\s*->\s*{re.escape(field)}\s*>=\s*0"
                    rf"[^)]*&&[^)]*{re.escape(owner)}\s*->\s*{re.escape(field)}\s*<\s*[^)]*\)",
                    item.text,
                )
            ),
            None,
        )
        if guard is None:
            return
        if any(item.text.lstrip().startswith("}") for item in lines[guard.index + 1 : line.index]):
            return
        owner_release = next(
            (
                item
                for item in lines[line.index + 1 :]
                if re.search(rf"\bfree\s*\(\s*{re.escape(owner)}\s*\)", item.text)
            ),
            None,
        )
        if owner_release is None:
            return
        if any(
            re.search(
                rf"\bclose\s*\(\s*{re.escape(owner)}\s*->\s*{re.escape(field)}\s*\)",
                item.text,
            )
            for item in lines[line.index + 1 : owner_release.index]
        ):
            return
        self._emit(
            issues,
            func_name,
            file_path,
            lines,
            allowed_skills,
            defect_class="fd_leak",
            rule="clang_cfg_fd_open_return_without_close",
            line=guard,
            description=f"有效描述符 `{owner}->{field}` 只有在满足注册表上界时才会被关闭。",
            root_cause="注册表索引范围和描述符有效性被合并为同一个释放条件，范围外的有效描述符随所有者释放而泄漏。",
            suggested_fix="将 close 的有效性条件与注册表摘除条件分开；所有非负描述符都必须关闭。",
            source=guard.text,
            sink=owner_release.text,
            confidence=0.94,
            impact_level="medium",
            positive=[
                f"line {guard.number}: close is guarded by both descriptor validity and an upper registry bound",
                f"line {line.number}: `{owner}->{field}` is closed only inside that restricted branch",
                f"line {owner_release.number}: owner is released after the branch",
            ],
            negative=[],
            ast_cfg=self._ast_cfg_pack(
                lines,
                [
                    self._event("restricted_fd_guard", guard, f"{owner}->{field}", "", guard.text),
                    self._event("fd_close", line, f"{owner}->{field}", "close", line.text),
                    self._event("owner_release", owner_release, owner, "free", owner_release.text),
                ],
                [guard.number, line.number, owner_release.number],
            ),
        )

    def _run_object_protocol_paths(
        self,
        issues: List[Dict[str, Any]],
        func_name: str,
        file_path: str,
        lines: Sequence[ClangCfgLine],
        allowed_skills: Optional[Set[str]],
    ) -> None:
        from .lifecycle_paths import observation_facts
        from .async_paths import path_interpreter
        from .policy import rule_policy_allows_emit
        from ....semantics.contracts import digest

        rule = "zscope.c_cpp.cpp_clang_cfg.object_protocol_path"
        if (
            not rule_policy_allows_emit(self.rule_policy, rule)
            or self.program_facts_provider is None
            or (allowed_skills is not None and "ownership_contract" not in allowed_skills)
        ):
            return
        result = path_interpreter(self.program_facts)(
            self.program_facts, self.semantics.contracts, self.program_facts_provider
        ).run()
        self.last_object_protocol_path = result
        if not result["observations"]:
            return
        resources = {r["id"]: r for r in result["resources"]}
        dependency_hash = digest([result["inputs"], result["contract_inputs"]])
        lines_by_number = {item.number: item for item in lines if self._LINE_RE.match(item.raw)}
        entry_body = self.program_facts["functions"][0]
        entry_events = {e["event_id"]: e for e in entry_body["events"]}
        descriptions = {
            "callback_after_release": "已启动的工作者在当前调度中访问先前已 free 的对象代次；取消请求、摘除排队引用和停止接收均不保证已开始的任务完成",
            "repeat_return": "同一获取代次在归还后再次调用归还接口",
            "wrong_pool_return": "归还调用使用了不同的池实例",
            "stale_generation_return": "保存的旧代次指针用于归还当前新代次对象",
            "failed_retention_unreleased": "留存失败后对象仍处于已获取状态，入口退出前未见归还",
            "released_reference_retained": "归还生效后接收方槽位仍保留该代次指针",
            "release_with_live_references": "逻辑归还生效时同一对象的引用计数仍为正",
            "zero_count_unreleased": "引用计数由 1 降到 0 后未观察到该对象的实际归还",
            "refcount_after_return": "已归还的对象代次再次参与引用计数操作",
            "stale_generation_refcount": "旧代次指针用于修改同地址新代次对象的引用计数",
            "handle_left_live": "具体调用路径结束时该描述符仍有效，尚未观察到消费它的关闭",
            "closed_handle_operation": "已消费的描述符代次再次参与 close/dup 操作",
            "stale_handle_generation": "旧句柄数值用于操作同值重新获取的新描述符代次",
            "wrong_handle_namespace": "句柄用于不同的命名空间，相同整数不代表相同对象",
        }
        for observation in result["observations"]:
            kind = observation["kind"]
            if kind not in descriptions:
                logging.getLogger(__name__).warning(
                    "Unsupported object protocol observation %s in %s", kind, func_name
                )
                continue
            resource = resources[observation["resource_id"]]
            event = observation["event"]
            calls = event.get("call_path") or []
            anchor = calls[0] if calls else event
            location = anchor.get("location") or {}
            number = location.get("line")
            if not isinstance(number, int) or number < 1:
                logging.getLogger(__name__).warning(
                    "Cannot map object protocol observation %s to entry %s in %s at %s",
                    kind,
                    func_name,
                    file_path,
                    location,
                )
                continue
            snippet_lines = lines
            line = lines_by_number.get(number)
            if line is None:
                # Bare function snippets are numbered from one. Anchor them to the
                # actual entry CFG event instead of guessing a file-line offset.
                native = entry_events.get(anchor.get("event_id")) or {}
                expression = str(native.get("expression") or "")
                line = ClangCfgLine(
                    number, expression, expression, 0, int(native.get("block") or 0)
                )
                snippet_lines = [line]
            line = replace(line, column=int(location.get("column") or 1))
            facts, required = observation_facts(result, observation)
            acquisition = resource["allocation_site"]
            issue = self._emit(
                issues,
                func_name,
                file_path,
                snippet_lines,
                allowed_skills,
                defect_class="state_inconsistency",
                rule=rule,
                line=line,
                description=descriptions[observation["kind"]] + "；需要核实业务释放约定。",
                root_cause=(
                    "回调保存的对象在实际访问之前已被释放；需核实该调度的业务可达性及外部生命周期协调前提。"
                    if result.get("schedule")
                    else "当前编译实例的具体 CFG 调用路径出现对象协议不一致；业务责任和责任终点仍需独立证据。"
                ),
                suggested_fix=(
                    "先停止新的提交并等待已有工作者真正完成，再释放任务对象及队列上下文；取消请求成功也不能替代完成等待。"
                    if result.get("schedule")
                    else "按实际成功/失败效果维护资源责任，在正确资源域和代次结束持有；句柄 close 的返回状态与消费效果需分别核对。"
                ),
                source=acquisition["expression"],
                source_location=acquisition["location"],
                sink_location={**event["location"], "event_ordinal": event["event_ordinal"]},
                sink=str(event.get("expression") or observation["kind"]),
                confidence=0.8,
                impact_level="high" if kind == "callback_after_release" else "medium",
                positive=[
                    descriptions[observation["kind"]],
                    "原生 CFG、实际参数、资源域和获取代次已在同一路径绑定。",
                ],
                negative=[
                    (
                        "仅重放一个受限调度，不覆盖所有交错或失败结果；无候选不代表并发安全。"
                        if result.get("schedule")
                        else "逻辑归还或描述符消费不等于物理 free；留存不证明所有权转移，计数器与句柄整数不授予缺陷证明。"
                    )
                ],
                ast_cfg={
                    "complete": True,
                    "ordering_known": True,
                    "events": facts,
                    "cfg_path": result["cfg_path"],
                },
                validation_required=True,
            )
            if issue is None:
                continue
            issue["priority_score"] = round(100 * self._priority_for_issue(issue))
            issue["file_path"] = file_path
            issue["resource"] = resource["id"]
            issue["resource_identity"] = resource["id"]
            issue["dependency_code_hash"] = dependency_hash
            issue["obligation_shape"] = "path_sensitive"
            issue["obligation_required_fact_kinds"] = required
            pack = issue["evidence_pack"]
            pack["object_protocol_path"] = {**result, "selected_observation": observation}
            pack["path"].update(
                {
                    "complete": True,
                    "complete_in_function": False,
                    "backend": "native concrete CFG path with compilation/link receipts",
                }
            )
            # Distinct acquisitions and call frames must survive same-line dedup.
            suffix = digest([resource["id"], observation["kind"], event])[:20]
            for key in ("id", "candidate_id", "dedup_key"):
                issue[key] = str(issue.get(key) or rule) + ":" + suffix
            pack["candidate_id"] = issue["candidate_id"]

    def _run_retained_slot_teardown(
        self,
        issues: List[Dict[str, Any]],
        func_name: str,
        file_path: str,
        lines: Sequence[ClangCfgLine],
        allowed_skills: Optional[Set[str]],
    ) -> None:
        from .policy import rule_policy_allows_emit
        from .retained_slots import retained_slot_teardown

        rule = "zscope.c_cpp.cpp_clang_cfg.retained_slot_release"
        if not rule_policy_allows_emit(self.rule_policy, rule):
            return
        summary = retained_slot_teardown(
            {
                "func_name": self._function_name,
                "file_path": file_path,
                "code": "\n".join(line.raw for line in lines),
                "program_facts": self.program_facts,
            },
            self.semantics.contracts,
        )
        if not summary or summary["slot_at_exit"] != "entry_value":
            return
        call = summary["release_event"]
        location = call.get("location") or {}
        line = next((item for item in lines if item.number == location.get("line")), None)
        if line is None:
            return
        line = replace(
            line, column=int(location.get("column") or 1), ordinal=int(call.get("ordinal") or 0)
        )
        before = len(issues)
        self._emit(
            issues,
            func_name,
            file_path,
            lines,
            allowed_skills,
            defect_class="state_inconsistency",
            rule=rule,
            line=line,
            description=f"`{summary['slot']}` 在调用资源归还接口后仍保留原指针，后续访问可能使用已归还的对象。",
            root_cause="归还路径未摘除接收方槽位；实际归还效果、对象代次和后续访问仍待验证。",
            suggested_fix="核实 complete/cancel 的责任与调用顺序；需要结束持有时先摘除槽位，再按正确池和对象状态归还。",
            source=f"entry value of {summary['slot']} at line {line.number}",
            sink=str(call["expression"]),
            confidence=0.7,
            positive=["完整局部函数在非空分支调用已核验的池归还接口，退出时未改变原槽位。"],
            negative=[
                "尚未证明池成员/live 条件、同一分配代次、接收方继续存活或后续访问。",
                "池归还是逻辑状态变化，不等于 free；局部槽位摘要不能证明业务所有权或最终资源误用。",
            ],
            ast_cfg={
                "ordering_known": False,
                "complete": False,
                "events": [
                    {
                        "kind": "retained_slot_release_attempt",
                        "object": summary["slot"],
                        "line": line.number,
                        "column": location.get("column"),
                        "event_id": call["event_id"],
                        "native_function_usr": summary["function_usr"],
                        "block": call.get("block"),
                        "expression": call["expression"],
                    }
                ],
            },
            validation_required=True,
        )
        if len(issues) != before:
            issue = issues[-1]
            issue["file_path"] = file_path
            issue["resource"] = summary["slot"]
            issue["evidence_pack"]["retained_slot_teardown"] = summary
            issue["evidence_pack"]["path"][
                "backend"
            ] = "native CFG and bounded full-body slot teardown"
            issue["obligation_shape"] = "sink_sensitive"
            issue["obligation_required_fact_kinds"] = [
                "event:retained_slot_release_attempt",
                "event:release_effect_applies",
                "event:same_allocation_generation",
                "event:receiver_survives_release",
                "event:later_slot_access",
                "event:feasible_lifecycle_path",
            ]

    def _native_realloc_overwrites(self, body: Dict[str, Any]):
        memory = body["memory_bounds"]
        by_site = {(e["location"]["offset"], (e.get("callee") or {}).get("usr")): e
                   for e in body.get("events", ()) if e.get("event_kind") == "call"}
        for call in memory.get("calls", ()):
            target = call.get("context", {}).get("target_usr")
            site = call["location"]
            event = by_site.get((site["offset"], call["callee_usr"]))
            if not target or not event or call["block"] < 0:
                continue
            api = call["callee"]
            args = list(event.get("arguments") or [])
            callee = event.get("callee") or {}
            if not any(
                c.role == "reallocator"
                and c.effects_trusted
                and not (
                    callee.get("has_definition")
                    and not callee.get("is_system_header")
                    and c.source == "builtin_defaults"
                )
                for c in self.semantics.contracts.find_for_call(api, usr=call["callee_usr"])
            ):
                continue
            old = self.semantics.contracts.reallocation_input(api, args)
            if not old or self.semantics.contracts.reallocation_failure_preservation(api, args) == "does_not_apply":
                continue
            if not any(arg.get("kind") == "DeclRefExpr" and arg.get("usr") == target and spelling == old
                       for arg, spelling in zip(call["arguments"], args)):
                continue
            stores = memory.get("assignments", ())
            if not any(s.get("target_usr") == target and s["value"].get("kind") == "CallExpr"
                       and s["value"].get("offset") == site["offset"] for s in stores):
                continue
            # A surviving local copy can retain the original allocation on failure.
            backups: set[str] = set()
            for store in sorted(stores, key=lambda s: s["location"]["offset"]):
                if store["location"]["offset"] >= site["offset"]:
                    break
                dest = store.get("target_usr")
                if not dest or dest == target:
                    continue
                if store["value"].get("usr") == target:
                    backups.add(dest)
                elif store["block"] == call["block"]:
                    backups.discard(dest)
            if not backups:
                yield site, api, old, event

    def _run_resource_state_machines(
        self,
        issues: List[Dict[str, Any]],
        func_name: str,
        file_path: str,
        lines: Sequence[ClangCfgLine],
        allowed_skills: Optional[Set[str]],
    ) -> None:
        lines = ordered_lines(lines, ClangCfgLine, self.program_facts)
        live: Dict[str, ResourceState] = {}
        uncertain_releases: Set[str] = set()
        null_values: Set[str] = set()
        freed: Dict[str, Tuple[ClangCfgLine, str]] = {}
        released_resources: Dict[str, ResourceState] = {}
        terminal_branch_freed: Dict[Tuple[int, str], Tuple[ClangCfgLine, str]] = {}
        emitted_null_deref: Set[str] = set()
        emitted_uaf: Set[str] = set()
        emitted_realloc: Set[Tuple[str, int]] = set()
        emitted_status_misuse: Set[str] = set()
        flow = ObjectFlow()
        bodies = self.program_facts.get("functions") or []
        native = (bodies[0] if len(bodies) == 1 and self.program_facts.get("complete")
                  and (bodies[0].get("memory_bounds") or {}).get("schema") == "zscope.memory-bounds-facts.v1" else None)
        if native:
            for site, api, old, event in self._native_realloc_overwrites(native):
                anchor = next((line for line in lines if line.number == site["line"]), None)
                if anchor:
                    self._emit(issues, func_name, file_path, lines, allowed_skills,
                               defect_class="realloc_misuse", rule="clang_cfg_realloc_lost_original",
                               line=anchor, description=f"`{api}` 的结果直接覆盖了原指针 `{old}`。",
                               root_cause="重新分配失败时，旧分配仍存活，原持有变量已被覆盖。",
                               suggested_fix="用临时指针接收结果，成功后再更新原持有变量。",
                               source=old, sink=str(event.get("expression") or api), confidence=0.83,
                               positive=[f"同一声明在 {site['line']} 行作为原指针输入和返回值目标。"],
                               negative=[], ast_cfg=self._ast_cfg_pack(lines, [event], [site["line"]]),
                               validation_required=True)
                    emitted_realloc.add((old, site["line"]))

        for line in lines:
            flow.observe(line.text)
            terminal_branch_line = self._is_terminal_conditional_branch_line(lines, line)
            reset_var = self._match_null_reset(line.text)
            if reset_var:
                freed.pop(reset_var, None)
                null_values.add(reset_var)

            reassigned = self._match_assignment_call(line.text, self._alloc_call_re)
            if reassigned:
                var, api, args = reassigned
                null_values.discard(var)
                if api in self._reallocator_names:
                    arguments = self._split_args(args)
                    old_object = self.semantics.contracts.reallocation_input(api, arguments)
                    preserves = self.semantics.contracts.reallocation_failure_preservation(
                        api, arguments
                    )
                    if (
                        old_object == var
                        and not any(re.search(rf"\b\w+\s*=\s*{re.escape(var)}\s*;", prior.text)
                                    for prior in lines if prior.index < line.index)
                        and preserves != "does_not_apply"
                        and (var, line.number) not in emitted_realloc
                    ):
                        self._emit(
                            issues,
                            func_name,
                            file_path,
                            lines,
                            allowed_skills,
                            defect_class="realloc_misuse",
                            rule="clang_cfg_realloc_lost_original",
                            line=line,
                            description=(f"`{var}` 在原始指针被确认保留之前就被 `{api}` 覆盖。"),
                            root_cause=(
                                "在 realloc 失败时原有分配仍保持存活，"
                                "但代码丢失了唯一的局部持有者。"
                            ),
                            suggested_fix=(
                                "将 realloc 赋值给临时指针，仅在调用成功后再更新持有者。"
                            ),
                            source=f"{api}({args})",
                            sink=f"{var} = {api}(...)",
                            confidence=0.83,
                            positive=[
                                f"line {line.number}: assignment overwrites `{var}` with `{api}` result",
                                f"line {line.number}: contract maps the original `{api}` object to `{var}`",
                            ],
                            negative=[],
                            ast_cfg=self._ast_cfg_pack(
                                lines,
                                [self._event("realloc_assign", line, var, api, line.text)],
                                [line.number],
                            ),
                        )
                        emitted_realloc.add((var, line.number))
                # Assignment directly into an explicit global lvalue transfers
                # this local acquisition to durable program ownership.  It may
                # still be subject to a separate global-lifetime analysis, but
                # it is not a leak on this function's return path.
                if self._is_global_owner_lvalue(var, line=line, api=api):
                    freed.pop(var, None)
                    continue
                domain, family = self.semantics.contracts.acquisition_domain(api, line.text)
                live[var] = ResourceState(
                    var=var,
                    api=api,
                    line=line,
                    carrier="return_value",
                    object_identity=flow.resolve(var),
                    resource_domain=flow.resolve(domain) if domain else "",
                    resource_family=family,
                )
                freed.pop(var, None)
                continue

            out_acquired = self._match_out_param_acquire(line.text)
            if out_acquired:
                var, api, args, status_var = out_acquired
                domain, family = self.semantics.contracts.acquisition_domain(api, line.text)
                live[var] = ResourceState(
                    var=var,
                    api=api,
                    line=line,
                    carrier="output_argument",
                    status_var=status_var,
                    object_identity=flow.resolve(var),
                    resource_domain=flow.resolve(domain) if domain else "",
                    resource_family=family,
                )
                freed.pop(var, None)

            for state_var, state in list(live.items()):
                if self._is_null_guard(line.text, state_var):
                    live[state_var] = replace(state, null_guarded=True)

            for state_var, state in list(live.items()):
                if not state.status_var:
                    continue
                if self._is_status_guard_line(line.text, state.status_var):
                    live[state_var] = replace(state, status_guarded=True)

            for state_var, state in list(live.items()):
                if (
                    state.carrier != "output_argument"
                    or not state.status_var
                    or state.status_guarded
                    or state.var in emitted_status_misuse
                    or line.index <= state.line.index
                    or self._is_status_guard_line(line.text, state.status_var)
                ):
                    continue
                if self._uses_resource_value(line.text, state.var):
                    self._emit(
                        issues,
                        func_name,
                        file_path,
                        lines,
                        allowed_skills,
                        defect_class="bad_parameter_or_api_misuse",
                        rule="clang_cfg_out_param_used_before_success_check",
                        line=line,
                        description=(
                            f"`{state.var}` 由输出参数 API `{state.api}` 产生，"
                            f"却在检查 `{state.status_var}` 是否成功之前就被使用了。"
                        ),
                        root_cause=(
                            "合成的 CFG 路径在产生该资源的 API 的状态返回约束成功路径之前，"
                            "就观察到了对输出资源的使用。"
                        ),
                        suggested_fix=(
                            "在使用或释放输出资源之前先检查状态返回，"
                            "并避免失败路径读取未定义的输出值。"
                        ),
                        source=f"{state.api}(..., &{state.var}) at line {state.line.number}",
                        sink=line.text,
                        confidence=0.78,
                        positive=[
                            f"line {state.line.number}: `{state.api}` writes `{state.var}` through an output argument",
                            f"line {line.number}: `{state.var}` is used before `{state.status_var}` success is established",
                        ],
                        negative=[
                            "Validator must confirm the API does not define the output argument on failure."
                        ],
                        ast_cfg=self._ast_cfg_pack(
                            lines,
                            [
                                self._event(
                                    "out_param_acquire",
                                    state.line,
                                    state.var,
                                    state.api,
                                    state.line.text,
                                ),
                                self._event(
                                    "use_before_status_guard", line, state.var, "", line.text
                                ),
                            ],
                            [state.line.number, line.number],
                        ),
                    )
                    emitted_status_misuse.add(state.var)

            release = self._match_release(line.text)
            if release:
                api, arg = release
                resource = next(
                    (s for s in live.values() if s.object_identity == flow.resolve(arg)), None
                )
                if resource is None:
                    resource = released_resources.get(flow.resolve(arg))
                if resource is not None and api not in self.semantics.contracts.releases(
                    resource.api
                ):
                    continue
                if resource is not None:
                    status = self.semantics.contracts.release_in_text(
                        resource.api,
                        api,
                        line.text,
                        resource.object_identity,
                        acquired_domain=resource.resource_domain,
                        acquired_family=resource.resource_family,
                        object_resolver=flow.resolve,
                    )
                else:
                    if self.semantics.contracts.find(api, "io_release"):
                        role = "io_release"
                    elif api in getattr(self, "_user_thread_release_names", ()):
                        role = "thread_release"
                    else:
                        role = "deallocator"
                    status = self.semantics.contracts.effect_status(
                        api, role, line.text, object_name=arg, acquired=True
                    )
                if status != "applies":
                    if status == "unknown":
                        uncertain_releases.add(arg)
                    continue
                uncertain_releases.discard(arg)
                if resource is not None:
                    arg = resource.var
                if arg.strip() in {"NULL", "nullptr", "0"} | null_values:
                    continue
                var = self._resource_expr(arg) or self._resource_var(arg)
                terminal_branch_release = bool(var and terminal_branch_line)
                terminal_key = (line.block_id, var) if terminal_branch_release and var else None
                if terminal_key and terminal_key in terminal_branch_freed:
                    previous_line, previous_api = terminal_branch_freed[terminal_key]
                    self._emit_double_free(
                        issues,
                        func_name,
                        file_path,
                        lines,
                        allowed_skills,
                        var,
                        previous_line,
                        previous_api,
                        line,
                        api,
                        arg,
                    )
                elif var and var in freed:
                    previous_line, previous_api = freed[var]
                    self._emit_double_free(
                        issues,
                        func_name,
                        file_path,
                        lines,
                        allowed_skills,
                        var,
                        previous_line,
                        previous_api,
                        line,
                        api,
                        arg,
                    )
                elif var:
                    if terminal_key:
                        terminal_branch_freed[terminal_key] = (line, api)
                    if not terminal_branch_release:
                        live.pop(var, None)
                        if resource is not None:
                            released_resources[resource.object_identity] = resource
                    return_line = self._return_line_after_release(lines, line)
                    if return_line is not None and self._uses_freed_var(
                        return_line.text, var, release_api_names=self._release_names
                    ):
                        self._emit_use_after_release(
                            issues,
                            func_name,
                            file_path,
                            lines,
                            allowed_skills,
                            var,
                            line,
                            api,
                            return_line,
                        )
                        emitted_uaf.add(var)
                    if not terminal_branch_release and return_line is None:
                        freed[var] = (line, api)

            for var, (free_line, free_api) in list(freed.items()):
                if var in emitted_uaf:
                    continue
                if line.index <= free_line.index:
                    continue
                if (
                    self._is_var_redefined(line.text, var)
                    or self._match_null_reset(line.text) == var
                ):
                    freed.pop(var, None)
                    continue
                async_handoff = self._released_member_async_handoff(line.text, var)
                if async_handoff is not None:
                    worker, owner = async_handoff
                    before = len(issues)
                    self._emit(
                        issues,
                        func_name,
                        file_path,
                        lines,
                        allowed_skills,
                        defect_class="use_after_free",
                        rule="clang_ast_release_then_call_argument_use",
                        line=line,
                        description=(
                            f"`{var}` 已通过别名释放，但所属对象 `{owner}` 随后仍被交给"
                            f"异步工作者 `{worker}`。"
                        ),
                        root_cause=(
                            "释放成员的别名没有清除所有者中的原始成员槽位；"
                            "pthread_create 成功后，工作者可观察到已经失效的指针代次。"
                        ),
                        suggested_fix=(
                            "将成员清空并让工作者在访问前检查，或把该成员的释放推迟到"
                            "工作者完成之后；不要把仍携带悬空成员的对象交给异步回调。"
                        ),
                        source=f"{free_api} releases {var} at line {free_line.number}",
                        sink=(
                            f"pthread_create hands `{owner}` to `{worker}` at line {line.number}"
                        ),
                        confidence=0.82,
                        impact_level="high",
                        positive=[
                            f"line {free_line.number}: an alias of `{var}` is released via `{free_api}`",
                            f"line {line.number}: `{owner}` is passed to pthread worker `{worker}` after that release",
                            f"line {line.number}: `{var}` is not cleared or reassigned before the async handoff",
                        ],
                        negative=[
                            "Validator must confirm the worker reads the retained member on a feasible pthread_create success path."
                        ],
                        ast_cfg=self._ast_cfg_pack(
                            lines,
                            [
                                self._event("release", free_line, var, free_api, free_line.text),
                                self._event(
                                    "async_owner_handoff",
                                    line,
                                    var,
                                    "pthread_create",
                                    line.text,
                                ),
                            ],
                            [free_line.number, line.number],
                        ),
                    )
                    if len(issues) != before:
                        pack = issues[-1]["evidence_pack"]
                        pack["async_handoff"] = {
                            "schema_version": "zscope.async-member-handoff.v1",
                            "owner": owner,
                            "released_member": var,
                            "worker": worker,
                            "release_line": free_line.number,
                            "handoff_line": line.number,
                            "create_success_required": True,
                            "worker_access_requires_validation": True,
                        }
                    emitted_uaf.add(var)
                    continue
                if self._uses_freed_var(line.text, var, release_api_names=self._release_names):
                    self._emit_use_after_release(
                        issues,
                        func_name,
                        file_path,
                        lines,
                        allowed_skills,
                        var,
                        free_line,
                        free_api,
                        line,
                    )
                    emitted_uaf.add(var)

            for var, state in list(live.items()):
                if var in emitted_null_deref:
                    continue
                if line.index <= state.line.index:
                    continue
                if self._is_transfer(line.text, var):
                    live[var] = replace(state, transferred=True)
                    continue
                if self._is_null_guard(line.text, var):
                    continue
                if state.null_guarded or not self._is_direct_deref(line.text, var):
                    continue
                prior = lines[state.line.index : line.index + 1]
                if not (self._within_member_null_guard(prior[:-1], var) or has_terminating_guard(
                    prior, len(prior) - 1,
                    lambda condition: null_condition_value(condition, var, assigned_call=state.api) == "applies",
                )):
                    self._emit(
                        issues,
                        func_name,
                        file_path,
                        lines,
                        allowed_skills,
                        defect_class="null_pointer_dereference",
                        rule="clang_cfg_alloc_result_deref_without_null_guard",
                        line=line,
                        description=f"`{var}` 在可见的空指针检查之前就被解引用了。",
                        root_cause=(
                            "分配/获取的结果在尚无守护证明其为非空的情况下，"
                            "就在局部 CFG 路径上被使用。"
                        ),
                        suggested_fix=(
                            "在解引用之前先检查分配结果，并将失败路径" "导向清理/错误处理。"
                        ),
                        source=f"{state.api}(...) at line {state.line.number}",
                        sink=line.text,
                        confidence=0.74,
                        positive=[
                            f"line {state.line.number}: `{var}` receives `{state.api}` result",
                            f"line {line.number}: `{var}` is dereferenced",
                        ],
                        negative=[
                            "No null guard for the acquired value appears before the dereference."
                        ],
                        ast_cfg=self._ast_cfg_pack(
                            lines,
                            [
                                self._event("acquire", state.line, var, state.api, state.line.text),
                                self._event("deref", line, var, "", line.text),
                            ],
                            [state.line.number, line.number],
                        ),
                    )
                    emitted_null_deref.add(var)

            if self._is_return(line.text):
                for var, state in list(live.items()):
                    if (
                        state.transferred
                        or self._return_excludes_resource(line.text, var)
                        or self._return_exits_null_failure_path(lines, line, state)
                        or self._resource_released_in_terminal_branch_before_return(
                            lines, line, var, state.api
                        )
                    ):
                        continue
                    if state.carrier == "output_argument" and self._return_is_status_failure_exit(
                        lines, line, state.status_var
                    ):
                        continue
                    self._emit_leak_on_exit(
                        issues,
                        func_name,
                        file_path,
                        lines,
                        allowed_skills,
                        state,
                        line,
                        is_return=True,
                    )
                    if not terminal_branch_line:
                        live.pop(var, None)
                if not terminal_branch_line:
                    live.clear()
                    freed.clear()

        if lines:
            exit_line = lines[-1]
            for state in list(live.values()):
                if state.transferred:
                    continue
                self._emit_leak_on_exit(
                    issues,
                    func_name,
                    file_path,
                    lines,
                    allowed_skills,
                    state,
                    exit_line,
                    is_return=False,
                )

    def _emit_double_free(
        self,
        issues: List[Dict[str, Any]],
        func_name: str,
        file_path: str,
        lines: Sequence[ClangCfgLine],
        allowed_skills: Optional[Set[str]],
        var: str,
        previous_line: ClangCfgLine,
        previous_api: str,
        line: ClangCfgLine,
        api: str,
        arg: str,
    ) -> None:
        # Never pair a single AST release site with itself (e.g. a ternary/macro
        # CallExpr mirrored across blocks in legacy facts).
        if (
            previous_line.spelling_key
            and previous_line.spelling_key == line.spelling_key
        ) or (
            not previous_line.spelling_key
            and not line.spelling_key
            and not previous_line.ordered
            and not line.ordered
            and previous_line.offset_basis == "file_utf8"
            and line.offset_basis == "file_utf8"
            and previous_line.number == line.number
            and previous_line.column == line.column
            and previous_line.offset == line.offset
            and previous_line.text == line.text
        ):
            return
        self._emit(
            issues,
            func_name,
            file_path,
            lines,
            allowed_skills,
            defect_class="double_free",
            rule="clang_cfg_same_object_released_twice",
            line=line,
            description=f"`{var}` 在同一条局部 CFG 路径上被释放了两次。",
            root_cause=(
                "资源状态在没有中间重分配、所有权转移或 NULL 重置的情况下" "达到了第二次释放。"
            ),
            suggested_fix=("仅释放资源一次，释放后清除持有者，或" "通过单一出口块合并清理路径。"),
            source=f"{previous_api}({var}) at line {previous_line.number}",
            sink=f"{api}({arg})",
            confidence=0.88,
            impact_level="high",
            positive=[
                f"line {previous_line.number}: first release of `{var}` via `{previous_api}`",
                f"line {line.number}: second release of `{var}` via `{api}`",
            ],
            negative=[],
            ast_cfg=self._ast_cfg_pack(
                lines,
                [
                    self._event("release", previous_line, var, previous_api, previous_line.text),
                    self._event("release", line, var, api, line.text),
                ],
                [previous_line.number, line.number],
            ),
        )

    def _emit_container_unlink_lifecycle_candidate(
        self,
        issues: List[Dict[str, Any]],
        func_name: str,
        file_path: str,
        lines: Sequence[ClangCfgLine],
        allowed_skills: Optional[Set[str]],
    ) -> None:
        """Find a detached container member that loses all visible ownership.

        This is deliberately based on the unlink/transfer/release protocol,
        not on container API names.  An unlink by itself is harmless when the
        member is returned, stored in another owner, or released locally.
        """

        body = structure_body(self.program_facts)
        checked_detaches: set = set()
        if "candidate_structure" in body:
            anchors = {line.number: line for line in lines}
            for category, witness in lifecycle_findings(body, self.semantics.contracts, checked_detaches=checked_detaches):
                if witness["kind"] == "close":
                    rule = "clang_cfg_fd_closed_without_owner_invalidation"
                elif witness["kind"] == "detach":
                    rule = "clang_cfg_container_unlink_without_release"
                else:
                    rule = "zscope.c_cpp.cpp_clang_cfg.typed_resource_leak"
                line = anchors.get(witness["location"]["line"])
                if line is None:
                    continue
                message = {
                    "close": "关闭持久描述符的路径可退出，同一槽位仍有 I/O 使用方。",
                    "detach": "堆节点从容器摘除后存在未释放或移交的退出路径。",
                    "release_sync_parent": "释放父对象的路径缺少对已初始化同步成员的配对销毁。",
                }[witness["kind"]]
                issue = self._emit(
                    issues, func_name, file_path, lines, allowed_skills, rule=rule, defect_class=category,
                    line=line, description=message, root_cause=message,
                    suggested_fix="在该路径完成相应的失效、所有权移交或成员销毁。",
                    source=witness["slot"], sink=f"[{witness['slot']}] {line.text}", confidence=0.83, impact_level="high",
                    positive=[message], negative=[], ast_cfg=self._ast_cfg_pack(lines, [
                        self._event(witness["kind"], line, witness["slot"], "", line.text)
                    ], [line.number]),
                )
                if issue is not None:
                    issue["evidence_pack"]["lifecycle_operation"] = witness
        for line in lines:
            unlink = re.search(
                r"^\s*(?P<link>[A-Za-z_]\w*(?:->|\.)[A-Za-z_]\w*)\s*=\s*"
                r"(?P<object>[A-Za-z_]\w*)\s*->\s*(?P<object_link>next|prev)\s*;",
                line.text,
            )
            if not unlink:
                continue
            obj = unlink.group("object")
            if (line.number, unlink.group("link"), obj) in checked_detaches:
                continue
            tail = "\n".join(item.text for item in lines[line.index + 1 :])
            # A link-to-link assignment is ordinary intrusive-list mutation
            # unless the detached node's own link is subsequently cleared.
            # Requiring that local detach marker prevents list repair and
            # insertion code such as ``e->next->prev = e->prev`` or
            # ``e->prev = list->prev`` from becoming ownership-loss
            # candidates.  Whether the container actually owns the object is
            # still a separate validation obligation; this pattern alone is
            # never a deterministic leak proof.
            object_link = unlink.group("object_link")
            if not re.search(
                rf"\b{re.escape(obj)}\s*->\s*{re.escape(object_link)}\s*=\s*"
                rf"(?:NULL|nullptr|0)\s*;",
                tail,
            ):
                continue
            if re.search(
                self._semantic_api_pattern(rf"\b(?:free|close)\s*\([^;]*\b{re.escape(obj)}\b"),
                tail,
                re.IGNORECASE,
            ):
                continue
            if re.search(
                rf"\breturn\s+{re.escape(obj)}\s*;|"
                rf"\b[A-Za-z_]\w*(?:->|\.)[A-Za-z_]\w*\s*=\s*{re.escape(obj)}\s*;",
                tail,
            ):
                continue
            self._emit(
                issues,
                func_name,
                file_path,
                lines,
                allowed_skills,
                defect_class="memory_leak",
                rule="clang_cfg_container_unlink_without_release",
                line=line,
                description=(f"容器成员 `{obj}` 被解除链接，却缺少可见的释放或所有权转移。"),
                root_cause=(
                    "该对象已无法从其容器到达，且后续没有任何局部操作"
                    "为其建立新的持有者或将其释放。"
                ),
                suggested_fix="在返回之前释放被分离的对象，或将其转移给显式的持有者。",
                source=f"{obj} ownership before line {line.number}",
                sink=line.text,
                confidence=0.86,
                impact_level="high",
                positive=[
                    f"line {line.number}: a link is reassigned around `{obj}`",
                    f"the detached `{obj}->{object_link}` link is cleared locally",
                    "no local release or ownership transfer follows the unlink",
                ],
                negative=[
                    "Validator must establish that the container owned the detached object.",
                    "Validator must confirm no caller or callee retains ownership of it.",
                ],
                ast_cfg=self._ast_cfg_pack(
                    lines,
                    [
                        self._event("container_unlink", line, obj, "unlink", line.text),
                        self._event("exit_without_release", lines[-1], obj, "", lines[-1].text),
                    ],
                    [line.number, lines[-1].number],
                ),
            )
            return

    def _emit_incomplete_owner_cleanup_candidate(
        self,
        issues: List[Dict[str, Any]],
        func_name: str,
        file_path: str,
        lines: Sequence[ClangCfgLine],
        allowed_skills: Optional[Set[str]],
    ) -> None:
        """Emit only when initialized owner fields and cleanup are explicit."""

        initialized: Dict[Tuple[str, str], ClangCfgLine] = {}
        released: Dict[Tuple[str, str], ClangCfgLine] = {}
        for line in lines:
            assign = re.search(
                self._semantic_api_pattern(
                    r"(?P<owner>[A-Za-z_]\w*)\s*(?:->|\.)\s*(?P<field>[A-Za-z_]\w*)\s*=\s*"
                    r"[^;]*(?:malloc|calloc|realloc|strdup|open|create|dup(?:licate)?)\s*\("
                ),
                line.text,
                re.IGNORECASE,
            )
            if assign:
                initialized[(assign.group("owner"), assign.group("field"))] = line
            release = re.search(
                self._semantic_api_pattern(
                    r"\b(?:free|close)\s*\(\s*"
                    r"(?P<owner>[A-Za-z_]\w*)\s*(?:->|\.)\s*(?P<field>[A-Za-z_]\w*)"
                ),
                line.text,
                re.IGNORECASE,
            )
            if release:
                released[(release.group("owner"), release.group("field"))] = line
        owners = sorted({owner for owner, _field in initialized})
        for owner in owners:
            owned = {
                (candidate_owner, field)
                for candidate_owner, field in initialized
                if candidate_owner == owner
            }
            cleaned = owned & set(released)
            missing = sorted(
                field for candidate_owner, field in owned - cleaned if candidate_owner == owner
            )
            if len(owned) < 2 or not cleaned or not missing:
                continue
            cleanup_line = min((released[item] for item in cleaned), key=lambda item: item.index)
            first_init = min((initialized[item] for item in owned), key=lambda item: item.index)
            self._emit(
                issues,
                func_name,
                file_path,
                lines,
                allowed_skills,
                defect_class="incomplete_cleanup",
                rule="clang_cfg_incomplete_owned_member_cleanup",
                line=cleanup_line,
                description=(
                    f"持有者 `{owner}` 初始化了多个资源字段，但其可见清理遗漏了 "
                    f"`{', '.join(missing)}`。"
                ),
                root_cause="复合持有者只重置了其显式获取的资源中的一部分。",
                suggested_fix="在 destroy/reset 路径上释放或转移每个已初始化的持有字段。",
                source=f"{owner} owned fields at line {first_init.number}",
                sink=cleanup_line.text,
                confidence=0.88,
                impact_level="high",
                positive=[
                    f"line {first_init.number}: `{owner}` initializes {len(owned)} owned fields",
                    f"line {cleanup_line.number}: cleanup releases only a strict subset of those fields",
                ],
                negative=[
                    "Validator must confirm omitted fields are not released by an owner destructor called on this path."
                ],
                ast_cfg=self._ast_cfg_pack(
                    lines,
                    [
                        self._event("owner_init", first_init, owner, "", first_init.text),
                        self._event(
                            "partial_owner_cleanup", cleanup_line, owner, "", cleanup_line.text
                        ),
                    ],
                    [first_init.number, cleanup_line.number],
                ),
            )
            return

    def _track_heap_thread_argument_owner(
        self,
        line: ClangCfgLine,
        allocations: Dict[str, ClangCfgLine],
        released: Set[str],
        thread_sinks: Dict[str, Tuple[ClangCfgLine, str]],
    ) -> None:
        alloc = re.search(
            self._semantic_api_pattern(
                r"\b(?P<var>[A-Za-z_]\w*)\s*=\s*(?:\([^)]*\)\s*)?"
                r"(?P<api>(?:malloc|calloc|realloc|strdup))\s*\("
            ),
            line.text,
            re.IGNORECASE,
        )
        if alloc:
            allocations.setdefault(alloc.group("var"), line)

        for api, args in self._calls(line.text):
            split = self._split_args(args)
            if api in self._release_names or (api == "free" and not self.restrict_to_semantics):
                if split:
                    var = self._resource_var(split[0])
                    if var:
                        released.add(var)
                continue
            if (
                api != "pthread_create"
                or len(split) < 4
                or not self._semantic_call_allowed(api, "thread_create")
            ):
                continue
            thread_arg = split[3]
            for var in allocations:
                if re.search(rf"&\s*{re.escape(var)}\s*(?:\[|\b)", thread_arg):
                    worker = split[2].strip() if len(split) >= 3 else ""
                    thread_sinks[var] = (line, worker)

    def _emit_heap_thread_argument_owner_leaks(
        self,
        issues: List[Dict[str, Any]],
        func_name: str,
        file_path: str,
        lines: Sequence[ClangCfgLine],
        allowed_skills: Optional[Set[str]],
        allocations: Dict[str, ClangCfgLine],
        released: Set[str],
        thread_sinks: Dict[str, Tuple[ClangCfgLine, str]],
    ) -> None:
        for var, alloc_line in allocations.items():
            sink_data = thread_sinks.get(var)
            if not sink_data or var in released:
                continue
            sink_line, worker = sink_data
            self._emit(
                issues,
                func_name,
                file_path,
                lines,
                allowed_skills,
                defect_class="memory_leak",
                rule="clang_cfg_heap_thread_argument_owner_not_released",
                line=alloc_line,
                description=(
                    f"`{var}` 被堆分配，且其元素地址被传给 `pthread_create`，"
                    "但持有者的分配在此所有权作用域中从未被释放。"
                ),
                root_cause="线程参数存储仍由初始化者持有，而工作线程只接收到元素地址。",
                suggested_fix="将持有者数组存入分发者状态并在关闭期间释放，或以明确的工作线程侧释放契约为每线程分配参数。",
                source=f"{var} allocation at line {alloc_line.number}",
                sink=sink_line.text,
                confidence=0.82,
                impact_level="high",
                positive=[
                    f"line {alloc_line.number}: `{var}` receives heap storage",
                    f"line {sink_line.number}: `pthread_create` passes an address derived from `{var}` to `{worker}`",
                    "no matching configured release for the owner allocation appears in the function",
                ],
                negative=[
                    "Validator must confirm ownership is not intentionally retained in a global field."
                ],
                ast_cfg=self._ast_cfg_pack(
                    lines,
                    [
                        self._event("heap_thread_arg_owner", alloc_line, var, "", alloc_line.text),
                        self._event("thread_arg_escape", sink_line, var, worker, sink_line.text),
                    ],
                    [alloc_line.number, sink_line.number],
                ),
            )

    def _maybe_emit_role_release_mismatch(
        self,
        issues: List[Dict[str, Any]],
        func_name: str,
        file_path: str,
        lines: Sequence[ClangCfgLine],
        allowed_skills: Optional[Set[str]],
        line: ClangCfgLine,
    ) -> None:
        release = re.search(
            r"\b(?P<api>[A-Za-z_]\w*release_by_role)\s*\(\s*(?P<node>[A-Za-z_]\w*)\s*,\s*(?P<release_role>\d+)\s*\)",
            line.text,
        )
        if not release:
            return
        node = release.group("node")
        release_role = release.group("release_role")
        role_line = None
        role_value = ""
        for item in reversed(lines[max(0, line.index - 8) : line.index]):
            match = re.search(
                rf"\b{re.escape(node)}->role\s*==\s*(?P<role>\d+)",
                item.text,
            )
            if match:
                role_line = item
                role_value = match.group("role")
                break
        if role_line is None or role_value == release_role:
            return
        if any("release_by_role" in item.text for item in lines[role_line.index + 1 : line.index]):
            return
        self._emit(
            issues,
            func_name,
            file_path,
            lines,
            allowed_skills,
            defect_class="memory_leak",
            rule="clang_cfg_role_specific_release_argument_mismatch",
            line=line,
            description="角色特定清理忽略了存储的角色，并调用了不匹配的释放路径。",
            root_cause="清理辅助函数仅释放由其字面角色参数选定的资源类，却把实际存储角色对应的资源遗留了下来。",
            suggested_fix="将存储的角色传给释放辅助函数，或显式释放每个角色占有的成员。",
            source=role_line.text,
            sink=line.text,
            confidence=0.84,
            impact_level="high",
            positive=[
                f"line {role_line.number}: branch checks stored role `{role_line.text.strip()}`",
                f"line {line.number}: `{release.group('api')}` is called with literal role `{release_role}`",
            ],
            negative=[],
            ast_cfg=self._ast_cfg_pack(
                lines,
                [
                    self._event(
                        "role_check", role_line, f"{node}->role", role_value, role_line.text
                    ),
                    self._event("role_release", line, node, release_role, line.text),
                ],
                [role_line.number, line.number],
            ),
        )

    def _maybe_emit_owned_member_leak_on_parent_release(
        self,
        issues: List[Dict[str, Any]],
        func_name: str,
        file_path: str,
        lines: Sequence[ClangCfgLine],
        allowed_skills: Optional[Set[str]],
        line: ClangCfgLine,
    ) -> None:
        release = self._match_release(line.text)
        if not release:
            return
        _api, raw_parent = release
        parent = self._resource_var(raw_parent)
        if not parent or "->" in raw_parent or "." in raw_parent:
            return

        explicit = self._find_owned_member_assignment(lines, line, parent)
        if explicit is not None:
            member_line, member, rhs = explicit
            if self._owned_member_has_cleanup(
                lines, member_line.index + 1, line.index, parent, member
            ):
                return
            resource = f"{parent}->{member}"
            description = f"父对象 `{parent}` 被释放，而所占有的成员 `{resource}` 仍保持存活。"
            source = f"{resource} = {rhs} at line {member_line.number}"
            positive = [
                f"line {member_line.number}: `{resource}` receives an owned child/list resource",
                f"line {line.number}: parent `{parent}` is released without releasing `{resource}`",
            ]
        else:
            missing_common = self._find_missing_common_owned_member_cleanup(lines, line, parent)
            if missing_common is not None:
                member_line, member = missing_common
                resource = f"{parent}->{member}"
                description = f"父对象 `{parent}` 被释放，而共同的持有成员 `{resource}` 未被清理。"
                source = member_line.text
                positive = [
                    f"line {member_line.number}: `{parent}` is created by an allocator/helper that initializes owned members",
                    f"line {line.number}: parent `{parent}` is released without releasing `{resource}`",
                ]
            else:
                # A destructor-shaped function or a type/member spelling is
                # not ownership evidence.  Without an acquisition assignment
                # or an explicit contract carrier, leave this to validation
                # instead of inventing a child/list member.
                return

        self._emit(
            issues,
            func_name,
            file_path,
            lines,
            allowed_skills,
            defect_class="memory_leak",
            rule="clang_cfg_parent_release_without_owned_member_cleanup",
            line=line,
            description=description,
            root_cause="释放容器对象并不会释放所占有的子节点/链表成员，除非清理先遍历并释放这些成员。",
            suggested_fix="在释放父对象之前先释放或转移每个持有子节点/链表成员。",
            source=source,
            sink=line.text,
            confidence=0.78,
            impact_level="high",
            positive=positive,
            negative=[
                "Validator must confirm the member is owned by the parent and no out-of-line destructor dominates this release."
            ],
            ast_cfg=self._ast_cfg_pack(
                lines,
                [self._event("owned_member_leak", line, resource, "", line.text)],
                [line.number],
            ),
        )

    def _maybe_emit_error_log_allocation_leak(
        self,
        issues: List[Dict[str, Any]],
        func_name: str,
        file_path: str,
        lines: Sequence[ClangCfgLine],
        allowed_skills: Optional[Set[str]],
        line: ClangCfgLine,
    ) -> None:
        alloc = re.search(
            self._semantic_api_pattern(
                r"\b(?P<var>[A-Za-z_]\w*)\s*=\s*(?:\([^)]*\)\s*)?"
                r"(?P<api>(?:malloc|calloc|realloc|strdup))\s*\("
            ),
            line.text,
            re.IGNORECASE,
        )
        if not alloc:
            return
        var = alloc.group("var")
        later = lines[line.index + 1 : line.index + 16]
        release_re = re.compile(
            self._semantic_api_pattern(rf"\b(?:free)\s*\(\s*{re.escape(var)}\s*\)")
        )
        log_line: Optional[ClangCfgLine] = None
        for item in later:
            if release_re.search(item.text):
                return
            if re.search(rf"\bLOG_[A-Z_]*\s*\([^;]*\b{re.escape(var)}\b", item.text):
                log_line = item
                continue
            if log_line and re.search(r"\breturn\s+-1\s*;", item.text):
                self._emit(
                    issues,
                    func_name,
                    file_path,
                    lines,
                    allowed_skills,
                    defect_class="memory_leak",
                    rule="clang_cfg_log_error_path_allocation_not_released",
                    line=line,
                    description=f"`{var}` 为日志记录而被分配，而某个错误分支在未释放它的情况下就返回了。",
                    root_cause="错误日志路径消费了已分配的消息，却在返回前既未转移也未释放所有权。",
                    suggested_fix="在错误返回之前释放已分配的日志缓冲区，或改用栈上/静态日志缓冲区。",
                    source=line.text,
                    sink=item.text,
                    confidence=0.84,
                    impact_level="high",
                    positive=[
                        f"line {line.number}: `{var}` receives allocated storage",
                        f"line {log_line.number}: error logging uses `{var}`",
                        f"line {item.number}: error return occurs before a matching configured release",
                    ],
                    negative=[],
                    ast_cfg=self._ast_cfg_pack(
                        lines,
                        [
                            self._event(
                                "log_buffer_alloc", line, var, alloc.group("api"), line.text
                            ),
                            self._event("log_error_use", log_line, var, "LOG", log_line.text),
                            self._event("error_return", item, var, "", item.text),
                        ],
                        [line.number, log_line.number, item.number],
                    ),
                )
                return

    def _maybe_emit_refcount_free_without_protocol(
        self,
        issues: List[Dict[str, Any]],
        func_name: str,
        file_path: str,
        lines: Sequence[ClangCfgLine],
        allowed_skills: Optional[Set[str]],
        line: ClangCfgLine,
        idx: int,
    ) -> None:
        release = re.search(
            self._semantic_api_pattern(r"\b(?:free)\s*\(\s*(?P<var>[A-Za-z_]\w*)\s*\)"), line.text
        )
        if not release:
            return
        var = release.group("var")
        window_lines = lines[max(0, idx - 30) : idx + 1]
        known_fields = self._known_refcount_fields() | {"ref_count"}
        evidence = None
        for item in reversed(window_lines):
            field_match = re.search(
                rf"\b{re.escape(var)}\s*->\s*(?P<field>[A-Za-z_]\w*)\b", item.text
            )
            if field_match and field_match.group("field") in known_fields:
                evidence = item, field_match.group("field")
                break
        if evidence is None:
            return
        ref_line, ref_field = evidence
        member = rf"\b{re.escape(var)}\s*->\s*{re.escape(ref_field)}\b"
        before_free = window_lines[:-1]

        def proves_last_reference(condition: str) -> bool:
            updated_to_zero = re.search(
                rf"(?:(?:--\s*{member}|{member}\s*--)\s*==\s*0|"
                rf"0\s*==\s*(?:--\s*{member}|{member}\s*--))",
                condition,
            )
            rejects_updated_nonzero = re.search(
                rf"(?:(?:--\s*{member}|{member}\s*--)\s*!=\s*0|"
                rf"0\s*!=\s*(?:--\s*{member}|{member}\s*--))",
                condition,
            )
            rejects_nonlast = re.search(rf"{member}\s*(?:!=|>)\s*1\b", condition)
            return bool(updated_to_zero or rejects_updated_nonzero or rejects_nonlast)

        if has_terminating_guard(
            before_free,
            len(before_free),
            proves_last_reference,
            lookback=len(before_free) or 1,
        ):
            return
        if any(
            re.search(
                rf"\bif\s*\([^)]*(?:--\s*{member}|{member}\s*--)[^)]*==\s*0[^)]*\)",
                item.text,
            )
            for item in before_free
        ):
            return
        self._emit(
            issues,
            func_name,
            file_path,
            lines,
            allowed_skills,
            defect_class="missing_refcount",
            rule="clang_cfg_shared_resource_freed_without_refcount_protocol",
            line=line,
            description=f"共享资源 `{var}` 在未检查或更新其引用计数协议的情况下就被释放了。",
            root_cause="关闭路径在释放共享/入表对象之前绕过了对未决引用的核算。",
            suggested_fix="在释放资源之前先递减/检查引用计数并将其取消链接。",
            source=f"reference-count field evidence at line {ref_line.number}",
            sink=line.text,
            confidence=0.82,
            impact_level="high",
            positive=[
                f"line {ref_line.number}: `{var}->{ref_field}` is maintained as the configured reference-count field",
                f"line {line.number}: `{var}` is freed without proof that `{var}->{ref_field}` reached zero",
            ],
            negative=[
                "Validator must confirm no helper on the same path performs the refcount protocol."
            ],
            ast_cfg=self._ast_cfg_pack(
                lines,
                [
                    self._event("refcount_state", ref_line, var, ref_field, ref_line.text),
                    self._event("free_without_refcount", line, var, "", line.text),
                ],
                [ref_line.number, line.number],
            ),
        )

    def _maybe_emit_fd_leak_on_error_return(
        self,
        issues: List[Dict[str, Any]],
        func_name: str,
        file_path: str,
        lines: Sequence[ClangCfgLine],
        allowed_skills: Optional[Set[str]],
        line: ClangCfgLine,
    ) -> None:
        if not self._is_return(line.text):
            return
        fd_data = self._find_open_fd_without_close(lines, line)
        if fd_data is None:
            return
        open_line, fd, api = fd_data
        if api in getattr(self, "_user_io_acquire_names", ()) and any(
            existing.get("rule") == "clang_cfg_acquire_without_release_on_exit"
            and existing.get("location") == f"{file_path}:{line.number}"
            and f"`{fd}`" in str(existing.get("description") or "")
            for existing in issues
        ):
            return
        self._emit(
            issues,
            func_name,
            file_path,
            lines,
            allowed_skills,
            defect_class="fd_leak",
            rule="clang_cfg_fd_open_return_without_close",
            line=line,
            description=f"由 `{api}` 打开的文件描述符 `{fd}` 可能在缺少对应 close 的情况下从函数返回。",
            root_cause="错误/提前返回路径在描述符持有者仍存活的情况下退出了。",
            suggested_fix="在每个返回路径上关闭描述符，或让退出都经过共享清理。",
            source=open_line.text,
            sink=line.text,
            confidence=0.78,
            impact_level="high",
            positive=[
                f"line {open_line.number}: `{fd}` receives `{api}` descriptor",
                f"line {line.number}: return occurs before a visible `close({fd})`",
            ],
            negative=[
                "Validator must confirm the descriptor was not transferred to a durable owner before this return."
            ],
            ast_cfg=self._ast_cfg_pack(
                lines,
                [
                    self._event("fd_open", open_line, fd, api, open_line.text),
                    self._event("return_without_fd_close", line, fd, "", line.text),
                ],
                [open_line.number, line.number],
            ),
        )

    def _maybe_emit_slot_overwrite_leak(
        self,
        issues: List[Dict[str, Any]],
        func_name: str,
        file_path: str,
        lines: Sequence[ClangCfgLine],
        allowed_skills: Optional[Set[str]],
        line: ClangCfgLine,
    ) -> None:
        body_hint = f"{self._function_name_hint(func_name, lines)}\n" + "\n".join(
            item.text for item in lines[: min(len(lines), 6)]
        )
        if not re.search(
            r"(?:register|upsert|insert|set|install|add|registry|slot|plugin)",
            body_hint,
            re.IGNORECASE,
        ):
            return
        assign = re.search(
            r"\b(?P<slot>[A-Za-z_]\w*)\s*->\s*(?P<field>context|ctx|cleanup)\s*=\s*(?P<rhs>[^;]+);",
            line.text,
        )
        if not assign:
            return
        slot = assign.group("slot")
        if not self._slot_pointer_is_indexed_registry(lines, line, slot):
            return
        region = "\n".join(item.text for item in lines[max(0, line.index - 12) : line.index])
        if re.search(
            self._semantic_api_pattern(rf"\b(?:free)\s*\([^;]*\b{re.escape(slot)}\s*->"),
            region,
            re.I,
        ):
            return
        if re.search(
            rf"\bif\s*\([^)]*\b{re.escape(slot)}\s*->\s*(?:context|ctx|cleanup|handle|name)", region
        ):
            return
        self._emit(
            issues,
            func_name,
            file_path,
            lines,
            allowed_skills,
            defect_class="memory_leak",
            rule="clang_cfg_slot_overwrite_without_existing_owner_cleanup",
            line=line,
            description=f"注册表槽位 `{slot}` 在未清理其现有持有字段的情况下被覆盖。",
            root_cause="当冲突或重名复用槽位时，哈希/注册表槽位更新可能使其先前的插件或上下文状态失去所有引用。",
            suggested_fix="检查该槽位是否已被占用，并在覆盖持有字段之前先运行旧的清理/释放路径。",
            source=self._slot_pointer_source(lines, line, slot) or slot,
            sink=line.text,
            confidence=0.76,
            impact_level="high",
            positive=[
                f"line {line.number}: `{slot}->{assign.group('field')}` is overwritten in a registration/update path",
                "no cleanup of the previous slot owner is visible before the overwrite",
            ],
            negative=[
                "Validator must confirm the slot can already contain an owned context or plugin instance."
            ],
            ast_cfg=self._ast_cfg_pack(
                lines,
                [self._event("slot_overwrite", line, slot, assign.group("field"), line.text)],
                [line.number],
            ),
        )

    def _maybe_emit_stale_fd(
        self,
        issues: List[Dict[str, Any]],
        func_name: str,
        file_path: str,
        lines: Sequence[ClangCfgLine],
        allowed_skills: Optional[Set[str]],
        line: ClangCfgLine,
    ) -> None:
        match = re.search(
            self._literal_api_pattern(r"\bclose\s*\(\s*(?P<fd>[A-Za-z_]\w*)\s*\)\s*;"), line.text
        )
        if not match:
            return
        fd = match.group("fd")
        # A matching compiled close has already been checked, including safe
        # invalidation, exclusive branches and parent disposal. Other closes
        # still use the existing watcher/owner detector.
        if compiled_close_handled(structure_body(self.program_facts), line.number, fd, self.semantics.contracts):
            return
        if not fd.startswith("g_") and self._release_followed_by_failure_return(lines, line):
            return
        if not fd.startswith("g_") and not self._fd_has_shared_owner_or_later_use(lines, line, fd):
            return
        later = "\n".join(item.text for item in lines[line.index + 1 : line.index + 8])
        if re.search(r"(?:g_[A-Za-z_]\w*fd|fd)\s*=\s*-1", later):
            return
        self._emit(
            issues,
            func_name,
            file_path,
            lines,
            allowed_skills,
            defect_class="stale_fd",
            rule="clang_cfg_fd_closed_without_owner_invalidation",
            line=line,
            description="文件描述符被关闭，却未在附近使持有/被监视的描述符失效。",
            root_cause="后续的事件分发可能在 close 之后重用陈旧的 fd 值。",
            suggested_fix="在 close 之后的同一同步下立即将持有描述符置为 -1。",
            source=fd,
            sink=line.text,
            confidence=0.7,
            positive=[f"line {line.number}: close without nearby fd=-1 invalidation"],
            negative=["Validator must confirm whether the fd is stored in shared watcher state."],
            ast_cfg=self._ast_cfg_pack(
                lines, [self._event("fd_close", line, fd, "close", line.text)], [line.number]
            ),
        )

    def _emit_leak_on_exit(
        self,
        issues: List[Dict[str, Any]],
        func_name: str,
        file_path: str,
        lines: Sequence[ClangCfgLine],
        allowed_skills: Optional[Set[str]],
        state: ResourceState,
        line: ClangCfgLine,
        *,
        is_return: bool,
    ) -> None:
        carrier_text = "output argument" if state.carrier == "output_argument" else "return value"
        exit_text = "return edge" if is_return else "function exit"
        before = len(issues)
        self._emit(
            issues,
            func_name,
            file_path,
            lines,
            allowed_skills,
            defect_class="memory_leak",
            rule="clang_cfg_acquire_without_release_on_exit",
            line=line,
            description=f"`{state.var}` 从 `{state.api}` 获取，却未释放地到达了 {exit_text}。",
            root_cause=(
                "局部 CFG 状态存在获取事件，但在到达退出边之前" "没有匹配的释放或所有权转移。"
            ),
            suggested_fix=("在所有退出路径上释放该资源，或显式将所有权" "转移给调用者/容器。"),
            source=f"{state.api}(...) at line {state.line.number}",
            sink=line.text or exit_text,
            confidence=0.76 if is_return else 0.7,
            positive=[
                f"line {state.line.number}: `{state.var}` acquired from `{state.api}` ({carrier_text})",
                f"line {line.number}: {exit_text} without a matching release in this function",
            ],
            negative=[
                "Validator must confirm whether ownership is transferred outside this local body."
            ],
            ast_cfg=self._ast_cfg_pack(
                lines,
                [
                    {
                        **self._event("acquire", state.line, state.var, state.api, state.line.text),
                        "object_identity": state.object_identity,
                        "resource_domain": state.resource_domain,
                        "resource_family": state.resource_family,
                    },
                    self._event("exit", line, state.var, "", line.text),
                ],
                [state.line.number, line.number],
            ),
        )
        if len(issues) != before:
            # Several obligations can reach the same return edge. Discovering
            # an additional wrapper must not replace an earlier resource just
            # because their sinks share a line and spelling.
            identity = [
                state.object_identity,
                state.var,
                state.api,
                state.line.number,
                state.resource_domain,
                state.resource_family,
            ]
            suffix = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()[:20]
            issue = issues[-1]
            for key in ("id", "candidate_id", "dedup_key"):
                issue[key] = str(issue[key]) + ":" + suffix
            issue["evidence_pack"]["candidate_id"] = issue["candidate_id"]

    def _allocation_is_short_lived(
        self,
        lines: Sequence[ClangCfgLine],
        line: ClangCfgLine,
    ) -> Tuple[bool, str, Optional[ClangCfgLine]]:
        assigned = re.search(
            self._semantic_api_pattern(
                r"\b(?P<var>[A-Za-z_]\w*)\s*=\s*(?:\([^)]*\)\s*)?"
                r"(?:malloc|calloc|realloc|strdup)\s*\("
            ),
            line.text,
            re.IGNORECASE,
        )
        if not assigned:
            return False, "", None
        var = assigned.group("var")
        for item in lines[line.index + 1 : line.index + 20]:
            if re.search(
                self._semantic_api_pattern(rf"\b(?:free)\s*\(\s*{re.escape(var)}\s*\)"),
                item.text,
            ):
                return True, var, item
        return False, var, None

    def _allocation_has_total_local_lifetime_proof(
        self,
        lines: Sequence[ClangCfgLine],
        line: ClangCfgLine,
        count_expr: str,
    ) -> bool:
        short_lived, var, release_line = self._allocation_is_short_lived(lines, line)
        if not short_lived or not var or release_line is None:
            return False
        if self._is_lifetime_sensitive_allocation_expr(
            count_expr, line.text
        ) and not self._has_narrowing_bound_proof(lines, line, count_expr):
            return False
        later = lines[line.index + 1 : release_line.index + 1]
        later_text = "\n".join(item.text for item in later)
        escapes = re.search(
            rf"\b(?:return\s+{re.escape(var)}|g_[A-Za-z_0-9]+\s*=\s*{re.escape(var)}|"
            rf"[A-Za-z_]\w*(?:->|\.)[A-Za-z_0-9]+\s*=\s*{re.escape(var)}|"
            rf"\*\s*[A-Za-z_]\w+\s*=\s*{re.escape(var)})",
            later_text,
        )
        if escapes:
            return False
        for item in later:
            if item.index >= release_line.index:
                break
            text = item.text.strip()
            if re.search(
                rf"\bif\s*\(\s*(?:!\s*{re.escape(var)}|{re.escape(var)}\s*==\s*(?:NULL|nullptr|0)|(?:NULL|nullptr|0)\s*==\s*{re.escape(var)})\s*\)\s*return\b",
                text,
            ):
                continue
            if re.search(r"\b(?:return|goto|break|continue)\b", text):
                return False
            if self._is_conditional_branch_header(text):
                return False
        return True

    @staticmethod
    def _is_lifetime_sensitive_allocation_expr(count_expr: str, line_text: str = "") -> bool:
        text = f"{count_expr} {line_text}".lower()
        return bool(
            re.search(
                r"\b[a-z0-9_]*(?:quota|limit|reserve|reserved|segment|window|cache|tls|thread|pool|"
                r"global|session|client|wire|header|packet|frame|record|payload|mmap|map)[a-z0-9_]*\b",
                text,
            )
            and not re.search(r"\b(?:uint8_t|uint16_t|unsigned\s+char|unsigned\s+short)\b", text)
        )

    @staticmethod
    def _resolve_recent_assignment_expr(
        lines: Sequence[ClangCfgLine],
        line: ClangCfgLine,
        expr: str,
    ) -> str:
        name = str(expr or "").strip()
        if not re.fullmatch(r"[A-Za-z_]\w*", name):
            return ""
        for item in reversed(lines[max(0, line.index - 10) : line.index]):
            match = re.search(
                rf"\b{re.escape(name)}\s*=\s*(?P<rhs>[^;]+);",
                item.text,
            )
            if match:
                return match.group("rhs").strip()
            decl = re.search(
                rf"\b(?:size_t|uint(?:32|64)_t|int|unsigned(?:\s+int)?|long|unsigned\s+long)\s+"
                rf"{re.escape(name)}\s*=\s*(?P<rhs>[^;]+);",
                item.text,
            )
            if decl:
                return decl.group("rhs").strip()
        return ""

    def _is_owned_pointer_array_element_release(
        self,
        lines: Sequence[ClangCfgLine],
        line: ClangCfgLine,
        expr: str,
    ) -> bool:
        match = re.match(r"(?P<base>.+?)\s*\[[^\]]+\]\s*$", expr.strip())
        if not match:
            return False
        base = re.sub(r"\s+", "", match.group("base"))
        previous = "\n".join(item.text for item in lines[max(0, line.index - 80) : line.index])
        later = "\n".join(item.text for item in lines[line.index + 1 : line.index + 20])
        base_re = re.escape(base)
        element_allocated = re.search(
            self._semantic_api_pattern(
                rf"{base_re}\s*\[[^\]]+\]\s*=\s*(?:\([^)]*\)\s*)?"
                r"(?:malloc|calloc|realloc|strdup)\s*\("
            ),
            previous,
            re.IGNORECASE,
        )
        base_released = re.search(
            self._semantic_api_pattern(rf"\b(?:free)\s*\(\s*{base_re}\s*\)"),
            later,
        )
        conventional_pointer_array = re.search(
            r"(?:args|argv|items|children|entries|array|list)$", base
        )
        return bool(element_allocated or (base_released and conventional_pointer_array))

    def _loop_redefines_fd_before_use(
        self,
        lines: Sequence[ClangCfgLine],
        close_line: ClangCfgLine,
        fd: str,
        io_use_pattern: str,
    ) -> bool:
        """Return true if the loop enclosing `close_line` reassigns `fd` before any I/O use."""
        depth = 0
        loop_index = -1
        for pos in range(close_line.index - 1, -1, -1):
            text = lines[pos].text
            for ch in reversed(text):
                if ch == "}":
                    depth += 1
                elif ch == "{":
                    depth -= 1
            if depth < 0:
                if re.search(r"\b(?:for|while)\s*\(|\bdo\b", text):
                    loop_index = pos
                    break
                # Check preceding line if `{` was placed on its own line.
                if pos > 0 and re.search(r"\b(?:for|while)\s*\(|\bdo\b", lines[pos - 1].text):
                    loop_index = pos - 1
                    break
                depth = 0
        if loop_index < 0:
            return False
        escaped = re.escape(fd)
        assign_re = re.compile(rf"(?<!->)(?<!\.)\b{escaped}\s*=\s*(?!=)")
        io_re = re.compile(io_use_pattern)
        for item in lines[loop_index + 1 : close_line.index]:
            text = item.text
            if assign_re.search(text):
                return True
            if io_re.search(text):
                return False
        return False

    def _fd_has_shared_owner_or_later_use(
        self,
        lines: Sequence[ClangCfgLine],
        line: ClangCfgLine,
        fd: str,
    ) -> bool:
        before = "\n".join(item.text for item in lines[max(0, line.index - 16) : line.index])
        if re.search(
            rf"(?:\bg_[A-Za-z_0-9]*fd\b|->[A-Za-z_0-9]*fd\b|\.[A-Za-z_0-9]*fd\b)\s*=\s*{re.escape(fd)}\b",
            before,
        ):
            return True
        if re.search(
            rf"\b(?:watch|register|cache|store)[A-Za-z_0-9]*\s*\([^;]*\b{re.escape(fd)}\b",
            before,
            re.I,
        ):
            return True
        user_io = self._names_pattern(
            set(getattr(self, "_user_io_release_names", set()) or set())
            | set(getattr(self, "_user_send_sink_names", set()) or set())
            | set(getattr(self, "_user_recv_source_names", set()) or set())
        )
        io_use_pattern = self._literal_api_pattern(
            rf"\b(?:read|recv|write|send|close|dup|fcntl|ioctl|mmap|munmap|{user_io})\s*"
            rf"\([^;]*\b{re.escape(fd)}\b"
        )
        assign_re = re.compile(rf"(?<!->)(?<!\.)\b{re.escape(fd)}\s*=\s*(?!=)")
        later_lines = []
        for item in lines[line.index + 1 : line.index + 10]:
            stripped = item.text.strip()
            if self._is_return(stripped):
                break
            if re.match(r"continue\s*;", stripped):
                # Control jumps back to loop header without falling through to labels below.
                # Only treat as a later use if the enclosing loop does not redefine `fd` first.
                if not self._loop_redefines_fd_before_use(lines, line, fd, io_use_pattern):
                    return True
                break
            if re.match(r"break\s*;", stripped):
                break
            if assign_re.search(stripped) and not re.search(io_use_pattern, stripped):
                break
            later_lines.append(item.text)
        later = "\n".join(later_lines)
        return bool(
            re.search(io_use_pattern, later)
            or re.search(rf"\bg_[A-Za-z_0-9]*fd\b", later)
        )

    def _emit_use_after_release(
        self,
        issues: List[Dict[str, Any]],
        func_name: str,
        file_path: str,
        lines: Sequence[ClangCfgLine],
        allowed_skills: Optional[Set[str]],
        var: str,
        free_line: ClangCfgLine,
        free_api: str,
        use_line: ClangCfgLine,
    ) -> None:
        self._emit(
            issues,
            func_name,
            file_path,
            lines,
            allowed_skills,
            defect_class="use_after_free",
            rule="clang_cfg_use_after_release",
            line=use_line,
            description=f"`{var}` 在其已被释放之后仍被使用。",
            root_cause=(
                "局部 CFG 状态将该资源标记为已释放，且在使用之前"
                "没有出现重置、重分配或所有权重新获取。"
            ),
            suggested_fix=(
                "将使用移到释放之前，保留一个有效的持有引用，或" "在释放之后清除并守护该指针。"
            ),
            source=f"{free_api}({var}) at line {free_line.number}",
            sink=use_line.text,
            confidence=0.86,
            impact_level="high",
            positive=[
                f"line {free_line.number}: `{var}` released via `{free_api}`",
                f"line {use_line.number}: `{var}` is dereferenced or passed after release",
            ],
            negative=[],
            ast_cfg=self._ast_cfg_pack(
                lines,
                [
                    self._event("release", free_line, var, free_api, free_line.text),
                    self._event("use", use_line, var, "", use_line.text),
                ],
                [free_line.number, use_line.number],
            ),
        )

    def _released_member_async_handoff(
        self,
        text: str,
        released_expr: str,
    ) -> Optional[Tuple[str, str]]:
        """Return the pthread worker/owner when a released member escapes.

        The released identity must be a concrete member expression, the exact
        owner must be pthread_create's context argument, and pthread_create
        must be authorized by the current semantics registry.  The caller has
        already excluded a reassignment or NULL clear before this check.
        """

        member = re.fullmatch(
            r"(?P<owner>[A-Za-z_]\w*)(?:->|\.)[A-Za-z_]\w*",
            str(released_expr or ""),
        )
        if member is None or not self._semantic_call_allowed("pthread_create", "thread_create"):
            return None
        owner = member.group("owner")
        for api, raw_args in self._calls(text):
            if api != "pthread_create":
                continue
            args = self._split_args(raw_args)
            if len(args) < 4 or self._resource_var(args[3]) != owner:
                continue
            worker = self._resource_var(args[2])
            if worker:
                return worker, owner
        return None

    def _slot_pointer_is_indexed_registry(
        self,
        lines: Sequence[ClangCfgLine],
        line: ClangCfgLine,
        slot: str,
    ) -> bool:
        return bool(self._slot_pointer_source(lines, line, slot))

    def _slot_pointer_source(
        self,
        lines: Sequence[ClangCfgLine],
        line: ClangCfgLine,
        slot: str,
    ) -> str:
        escaped = re.escape(slot)
        for item in reversed(lines[max(0, line.index - 16) : line.index]):
            if re.search(
                rf"\b{escaped}\s*=\s*&?\s*[A-Za-z_]\w*(?:->|\.)[A-Za-z_]\w*\s*\[[^\]]+\]",
                item.text,
            ):
                return item.text
        return ""

    def _find_open_fd_without_close(
        self,
        lines: Sequence[ClangCfgLine],
        line: ClangCfgLine,
    ) -> Optional[Tuple[ClangCfgLine, str, str]]:
        fd_open_pattern = self._names_pattern(self._fd_open_names())
        fd_close_pattern = self._names_pattern(self._fd_close_names())
        for item in reversed(lines[max(0, line.index - 28) : line.index]):
            match = re.search(
                rf"\b(?P<fd>[A-Za-z_]\w*)\s*=\s*(?P<api>{fd_open_pattern})\s*\(",
                item.text,
            )
            if not match or self._is_global_owner_lvalue(match["fd"], line=item, api=match["api"]):
                continue
            fd = match.group("fd")
            api_name = match.group("api")
            between = "\n".join(next_line.text for next_line in lines[item.index + 1 : line.index])
            if re.search(rf"\b{re.escape(fd)}\s*(?:<\s*0|==\s*-1)\b[^;]*\breturn\b", line.text):
                continue
            is_int_fd_api = api_name in {
                "open",
                "openat",
                "socket",
                "accept",
                "accept4",
                "dup",
                "dup2",
                "dup3",
                "creat",
                "epoll_create",
                "epoll_create1",
                "eventfd",
                "signalfd",
                "timerfd_create",
                "inotify_init",
                "inotify_init1",
                "shm_open",
                "mq_open",
            } or any(
                isinstance(c.protocol, Mapping)
                and isinstance(c.protocol.get("handle_validity"), Mapping)
                and c.protocol["handle_validity"].get("kind") == "nonnegative"
                for c in self.semantics.contracts.find(api_name, "io_acquire")
            )
            if not is_int_fd_api and self._return_exits_null_failure_path(
                lines, line, ResourceState(var=fd, api=api_name, line=item, carrier="return_value")
            ):
                continue
            if re.search(rf"\b(?:{fd_close_pattern})\s*\([^;]*\b{re.escape(fd)}\b", between):
                return None
            # A callee's spelling does not prove ownership transfer. The
            # object-sensitive checker resolves contract and exit obligations.
            return item, fd, api_name
        return None

    def _match_assignment_call(
        self, text: str, call_re: re.Pattern[str]
    ) -> Optional[Tuple[str, str, str]]:
        call = call_re.search(text)
        if not call:
            return None
        prefix = text[: call.start()]
        assign = re.search(
            rf"(?P<lhs>{ASSIGNMENT_CALL_LVALUE})\s*=\s*(?:\([^)]*\)\s*)?$",
            prefix,
        )
        if not assign:
            return None
        lhs = re.sub(r"\s+", "", assign.group("lhs"))
        contracts = [
            c
            for c in self.semantics.contracts.find(call.group("api"))
            if c.role in {"allocator", "calloc", "reallocator", "io_acquire", "thread_create"}
            and c.carrier.kind == "return"
            and not c.conditions
        ]
        objects = {c.carrier.resolve(self._split_args(call.group("args")), lhs) for c in contracts}
        if objects and lhs not in objects:
            if len(objects) != 1:
                return None
            lhs = next(iter(objects))
        return lhs, call.group("api"), call.group("args")

    def _match_out_param_acquire(self, text: str) -> Optional[Tuple[str, str, str, str]]:
        if not self._out_param_acquirers:
            return None
        call = self._out_acquire_call_re.search(text)
        if not call:
            return None
        status_var = ""
        prefix = text[: call.start()]
        assign = re.search(r"(?P<lhs>[A-Za-z_]\w*)\s*=\s*(?:\([^)]*\)\s*)?$", prefix)
        if assign:
            status_var = assign.group("lhs")
        api = call.group("api")
        arguments = self._split_args(call.group("args"))
        objects = {
            contract.carrier.resolve(arguments)
            for contract in self.semantics.contracts.find(api)
            if contract.carrier.kind == "output_argument" and not contract.conditions
        }
        if len(objects) == 1 and next(iter(objects)):
            return next(iter(objects)), api, call.group("args"), status_var
        return None

    def _match_null_reset(self, text: str) -> str:
        match = re.search(
            r"(?:^|[;{\s])\(*\s*(?P<var>[A-Za-z_]\w*(?:(?:\s*(?:->|\.)\s*[A-Za-z_]\w*)|(?:\s*\[[^\]]+\]))*)"
            r"\s*\)*\s*=\s*\(*\s*(?:\(\s*(?:(?:const|volatile)\s+)?[A-Za-z_]\w*(?:\s+\w+)*\s*\*+\s*\)\s*)*"
            r"(?:NULL|nullptr|0[uUlL]*|VOS_NULL_PTR|NULL_PTR)\s*\)*\s*;",
            text,
        )
        return re.sub(r"\s+", "", match.group("var")) if match else ""

    def _uses_freed_var(self, text: str, var: str, *, release_api_names: Set[str]) -> bool:
        if self._is_call_to(text, release_api_names):
            return False
        if self._is_var_redefined(text, var):
            return False
        if self._is_direct_deref(text, var):
            return True
        for api, args in self._calls(text):
            if api in release_api_names:
                continue
            if any(
                self._resource_var(arg) == var or self._resource_expr(arg) == var
                for arg in self._split_args(args)
            ):
                return True
        return False

    def _is_direct_deref(self, text: str, var: str) -> bool:
        escaped = re.escape(var)
        if re.search(rf"\b{escaped}\s*->", text):
            return True
        if re.search(rf"\*\s*{escaped}\b", text):
            return True
        if re.search(rf"\b{escaped}\s*\[", text):
            return True
        return False

    @staticmethod
    def _within_member_null_guard(lines: Sequence[ClangCfgLine], var: str) -> bool:
        """Recognize a braced truthiness check that encloses a member access."""
        if "." not in var and "->" not in var:
            return False
        subject = code_tokens(var)
        depth = 0
        for line in reversed(lines):
            tokens = code_tokens(line.text)
            if any(tokens[i - len(subject):i] == subject for i, token in enumerate(tokens) if token == "="):
                return False
            depth += tokens.count("}") - tokens.count("{")
            if depth >= 0:
                continue
            depth = 0
            if tokens == ["if", "(", *subject, ")", "{"]:
                return True
        return False

    def _return_excludes_resource(self, text: str, var: str) -> bool:
        escaped = re.escape(var)
        if re.search(rf"\breturn\s+\*?\s*{escaped}\s*;", text):
            return True
        if re.search(rf"\bif\s*\(\s*!\s*\*?\s*{escaped}\s*\)\s*return\b", text):
            return True
        return False

    def _return_exits_null_failure_path(
        self,
        lines: Sequence[ClangCfgLine],
        line: ClangCfgLine,
        state: ResourceState,
    ) -> bool:
        branch, header_text, is_else = enclosing_if_branch_header(lines, line.index)
        if branch is None:
            branch = self._enclosing_branch_start(lines, line)
            header_text = branch.text if branch is not None else ""
            is_else = False
        if branch is None or branch.index < state.line.index:
            return False
        parsed = _if_condition_and_tail(header_text or branch.text)
        if parsed is None:
            return False
        condition, tail = parsed
        non_null_eval = null_condition_value(
            condition, state.var, assigned_call=state.api, non_null=True
        )
        if non_null_eval == "unknown":
            # Dereferenced output parameter form: `*freeptr = CRYPTO_malloc(...); if (*freeptr == NULL) return NULL;`
            non_null_eval = null_condition_value(
                condition, f"*{state.var}", assigned_call=state.api, non_null=True
            )
        is_failure_guard = (
            non_null_eval == "applies" if is_else else non_null_eval == "does_not_apply"
        )
        if not is_failure_guard and not is_else:
            escaped = re.escape(state.var)
            for contract in self.semantics.contracts.find(state.api, "io_acquire"):
                validity = (
                    contract.protocol.get("handle_validity")
                    if isinstance(contract.protocol, Mapping)
                    else None
                )
                if not isinstance(validity, Mapping):
                    continue
                vkind = validity.get("kind")
                invalid_val = validity.get("invalid_value")
                if vkind == "nonnegative" and re.search(
                    rf"(?:(?<![A-Za-z0-9_]){escaped}\s*<\s*0\b|\b0\s*>\s*{escaped}(?![A-Za-z0-9_])"
                    rf"|(?<![A-Za-z0-9_]){escaped}\s*==\s*-1\b|-1\s*==\s*{escaped}(?![A-Za-z0-9_]))",
                    condition,
                ):
                    is_failure_guard = True
                    break
                if vkind in {"nonzero", "not_equal"} and type(invalid_val) is int:
                    lit = re.escape(str(invalid_val))
                    if re.search(
                        rf"(?:(?<![A-Za-z0-9_]){escaped}\s*==\s*{lit}\b|{lit}\s*==\s*{escaped}(?![A-Za-z0-9_]))",
                        condition,
                    ):
                        is_failure_guard = True
                        break
        if not is_failure_guard:
            return False
        if branch.index == line.index:
            return bool(re.search(r"\breturn\b", tail))
        return bool(self._is_return(line.text))

    def _resource_released_in_terminal_branch_before_return(
        self,
        lines: Sequence[ClangCfgLine],
        line: ClangCfgLine,
        var: str,
        acquire_api: str,
    ) -> bool:
        if not self._is_terminal_conditional_branch_line(lines, line):
            return False
        branch_start = self._enclosing_branch_start(lines, line)
        if branch_start is not None:
            start_idx = branch_start.index
        elif line.conditional_macro_branch:
            start_idx = next(
                (item.index for item in lines if item.block_id == line.block_id),
                line.index,
            )
        else:
            start_idx = line.index
        for item in lines[start_idx : line.index + 1]:
            if item.block_id != line.block_id:
                continue
            if self._line_releases_resource_before_return(item.text, var, acquire_api):
                return True
        return False

    def _line_releases_resource_before_return(self, text: str, var: str, acquire_api: str) -> bool:
        release = self._release_call_re.search(text)
        if not release:
            return False
        resolved = self._match_release(text)
        if (
            not resolved
            or resolved[1] != var
            or self.semantics.contracts.release_in_text(acquire_api, resolved[0], text, var)
            != "applies"
        ):
            return False
        ret = re.search(r"\breturn\b", text)
        return ret is None or release.start() < ret.start()

    def _return_line_after_release(
        self, lines: Sequence[ClangCfgLine], line: ClangCfgLine
    ) -> Optional[ClangCfgLine]:
        for item in lines[line.index + 1 : line.index + 5]:
            text = item.text.strip()
            if not text or text in {"}", "};"}:
                continue
            if self._match_unlock(text) and not re.search(r"\breturn\b", text):
                continue
            return item if re.search(r"\breturn\b", text) else None
        return None

    @staticmethod
    def _release_followed_by_failure_return(
        lines: Sequence[ClangCfgLine], line: ClangCfgLine
    ) -> bool:
        for item in lines[line.index + 1 : line.index + 5]:
            text = item.text.strip()
            if not text or text in {"}", "};"}:
                continue
            return bool(re.search(r"\breturn\s+(?:NULL|nullptr|-1)\s*;", text))
        return False

    def _is_status_failure_return(self, text: str, status_var: str) -> bool:
        return self._is_status_failure_condition(text, status_var) and bool(
            re.search(r"\breturn\b", text)
        )

    def _return_is_status_failure_exit(
        self,
        lines: Sequence[ClangCfgLine],
        line: ClangCfgLine,
        status_var: str,
    ) -> bool:
        if self._is_status_failure_return(line.text, status_var):
            return True
        if not self._is_return(line.text):
            return False
        branch_start, header_text, is_else = enclosing_if_branch_header(lines, line.index)
        if branch_start is None:
            branch_start = self._enclosing_branch_start(lines, line)
            header_text = branch_start.text if branch_start is not None else ""
            is_else = False
        if not branch_start:
            return False
        text = header_text or branch_start.text
        if is_else:
            return self._is_status_success_guard(text, status_var)
        return self._is_status_failure_condition(text, status_var)

    def _is_status_guard_line(self, text: str, status_var: str) -> bool:
        return self._is_status_failure_condition(text, status_var) or self._is_status_success_guard(
            text, status_var
        )

    def _is_status_failure_condition(self, text: str, status_var: str) -> bool:
        if not status_var:
            return False
        escaped = re.escape(status_var)
        ok_const = r"(?:0|VOS_OK|OK|EOK|RET_OK|ERR_OK|STATUS_OK|SUCCESS|S_OK|OS_OK|ERROR_SUCCESS|[A-Z][A-Z0-9_]*_(?:OK|SUCCESS))"
        err_const = r"(?:VOS_ERR|ERR|ERROR|FAIL|FAILED|FAILURE|RET_ERR|[A-Z][A-Z0-9_]*_(?:ERR|ERROR|FAIL|FAILED|FAILURE))"
        patterns = [
            rf"\bif\s*\(\s*{escaped}\s*!=\s*{ok_const}\b",
            rf"\bif\s*\(\s*{ok_const}\s*!=\s*{escaped}\b",
            rf"\bif\s*\(\s*{escaped}\s*==\s*{err_const}\b",
            rf"\bif\s*\(\s*{err_const}\s*==\s*{escaped}\b",
            rf"\bif\s*\(\s*{escaped}\s*<\s*0\s*\)",
            rf"\bif\s*\(\s*{escaped}\s*\)",
            self._literal_api_pattern(rf"\bif\s*\(\s*(?:FAILED|IS_ERR)\s*\(\s*{escaped}\s*\)\s*\)"),
        ]
        return any(re.search(pattern, text) for pattern in patterns)

    def _is_status_success_guard(self, text: str, status_var: str) -> bool:
        if not status_var:
            return False
        escaped = re.escape(status_var)
        ok_const = r"(?:0|VOS_OK|OK|EOK|RET_OK|ERR_OK|STATUS_OK|SUCCESS|S_OK|OS_OK|ERROR_SUCCESS|[A-Z][A-Z0-9_]*_(?:OK|SUCCESS))"
        patterns = [
            rf"\bif\s*\(\s*{escaped}\s*==\s*{ok_const}\b",
            rf"\bif\s*\(\s*{ok_const}\s*==\s*{escaped}\b",
            rf"\bif\s*\(\s*{escaped}\s*>=\s*0\s*\)",
            self._literal_api_pattern(rf"\bif\s*\(\s*(?:SUCCEEDED|OK)\s*\(\s*{escaped}\s*\)\s*\)"),
        ]
        return any(re.search(pattern, text) for pattern in patterns)

    def _is_transfer(self, text: str, var: str) -> bool:
        escaped = re.escape(var)
        transfer_patterns = [
            rf"\breturn\s+{escaped}\s*;",
            rf"^\s*\*\s*[A-Za-z_]\w*\s*=\s*{escaped}\s*;",
            rf"\b[A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*)+\s*=\s*{escaped}\s*;",
            rf"\b[A-Za-z_]\w*\s*\[[^\]]+\]\s*=\s*{escaped}\s*;",
        ]
        if any(re.search(pattern, text) for pattern in transfer_patterns):
            return True
        return any(
            event.object == var and event.applicability == "applies"
            for api, args in self._calls(text)
            for event in self.semantics.contracts.match_call(
                api, "ownership_transfer", self._split_args(args)
            )
        )

    def _uses_resource_value(self, text: str, var: str) -> bool:
        if self._is_var_redefined(text, var):
            return False
        if self._is_direct_deref(text, var):
            return True
        for _api, args in self._calls(text):
            if any(self._resource_var(arg) == var for arg in self._split_args(args)):
                return True
        return False

    def _is_global_owner_lvalue(self, value: str, *, line: ClangCfgLine, api: str) -> bool:
        """Identify explicit global storage, not a naming-only local alias."""

        return persistent_call_assignment(structure_body(self.program_facts), line.number, value, api) or any(
            c.effects_trusted
            and c.carrier.kind == "global"
            and c.carrier.resolve([]) == re.sub(r"\s+", "", value)
            for c in self.semantics.contracts.contracts
        )

    def _is_call_to(self, text: str, names: Set[str]) -> bool:
        if not names:
            return False
        return any(api in names for api, _ in self._calls(text))
