"""Conservative lexical events with physical source coordinates.

This is a fallback, not a control-flow proof. Semicolons inside parentheses,
strings and macro bodies are never treated as statement boundaries.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
import re
from typing import Any, Callable, Iterable, Sequence


@dataclass(frozen=True)
class SourceEvent:
    number: int
    column: int
    offset: int
    ordinal: int
    text: str
    raw: str
    ordered: bool = True


_TOKEN = re.compile(
    r'(?P<raw>(?:u8|u|U|L)?R"(?P<delim>[^ ()\\\t\r\n]{0,16})\([\s\S]*?\)(?P=delim)")'
    r'|(?P<string>(?:u8|u|U|L)?"(?:\\[\s\S]|[^"\\])*"|\'(?:\\[\s\S]|[^\'\\])*\')'
    r"|(?P<comment>//[^\n]*|/\*[\s\S]*?\*/)"
    r"|(?P<directive>^[ \t]*\#(?:[^\n]*\\\n)*[^\n]*)",
    re.MULTILINE,
)


def strip_comments_preserve_literals(code: str) -> str:
    """Remove comments without changing coordinates or string literals.

    Java rules need string contents for sink matching, while comments must never
    satisfy either a sink or a guard.  Reusing the lexer here keeps the two
    behaviours separate and preserves physical line/column coordinates.
    """

    chars = list(str(code or ""))
    for match in _TOKEN.finditer(str(code or "")):
        if match.group("comment") is None:
            continue
        for index in range(match.start(), match.end()):
            if chars[index] != "\n":
                chars[index] = " "
    return "".join(chars)


def _if_condition_and_tail(text: str) -> tuple[str, str] | None:
    match = re.search(r"\bif\s*\(", str(text or ""))
    if not match:
        return None
    opening = str(text).find("(", match.start())
    depth = 0
    for index in range(opening, len(str(text))):
        char = str(text)[index]
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return str(text)[opening + 1 : index], str(text)[index + 1 :].strip()
    return None


def _is_terminal_statement(text: str) -> bool:
    candidate = str(text or "").lstrip("{} \t")
    return bool(
        re.match(r"(?:return|throw|goto|break|continue)\b", candidate)
        or re.match(r"(?:abort|exit|_Exit)\s*\(", candidate)
    )


def has_terminating_guard(
    lines: Sequence[Any],
    sink_index: int,
    condition_matches: Callable[[str], bool],
    *,
    lookback: int = 12,
) -> bool:
    """Return true only for a matching guard whose rejected branch terminates.

    This is deliberately a conservative source-level fallback.  It recognizes
    the common ``if (bad) return/throw`` forms but does not infer safety from a
    comparison, a log call, or a comment alone.  Native CFG evidence remains
    available to the downstream validator for more complex control flow.
    """

    begin = max(0, int(sink_index) - max(1, int(lookback)))
    end = min(len(lines), int(sink_index))
    for position in range(begin, end):
        parsed = _if_condition_and_tail(getattr(lines[position], "text", ""))
        if parsed is None:
            continue
        condition, tail = parsed
        if not condition_matches(condition):
            continue
        if _is_terminal_statement(tail):
            return True
        # For both braced and one-line-following forms, accept only an
        # immediately terminal first statement.  A preceding log/check call is
        # not proof that the unsafe path is blocked.
        next_position = position + 1
        while next_position < end:
            following = str(getattr(lines[next_position], "text", "") or "").strip()
            if following in {"", "{"}:
                next_position += 1
                continue
            if following.startswith("}"):
                break
            if _is_terminal_statement(following):
                return True
            break
    return False


def null_rejection_condition(condition: str, variable: str) -> bool:
    return null_condition_value(condition, variable) == "applies"


def null_condition_value(
    condition: str, variable: str, *, assigned_call: str = "", non_null: bool = False
) -> str:
    """Evaluate a branch with the resource known null or symbolically non-null."""
    from zscope.semantics.contract_compiler import source_predicate
    from zscope.semantics.contract_conditions import evaluate
    from zscope.semantics.contracts import code_tokens

    from zscope.semantics.contract_compiler import closing

    tokens = code_tokens(condition)
    subject = code_tokens(variable)
    if not subject:
        return "unknown"
    pos = 0
    while pos < len(tokens):
        if tokens[pos : pos + len(subject)] != subject or (pos and tokens[pos - 1] in {".", "->"}):
            pos += 1
            continue
        end = pos + len(subject)
        if assigned_call and tokens[end : end + 3] == ["=", assigned_call, "("]:
            end = closing(tokens, end + 2) + 1
        tokens[pos:end] = ["$object"]
        pos += 1
    null_aliases = {
        "VOS_NULL_PTR": {"kind": "literal", "value": None},
        "NULL_PTR": {"kind": "literal", "value": None},
    }
    predicate = source_predicate(tokens, ["$object"], null_aliases)
    return evaluate(
        predicate,
        ["$object"],
        facts={"$object": object() if non_null else None},
    )


_STATUS_OK_CONSTANTS = frozenset(
    {
        "OK",
        "EOK",
        "VOS_OK",
        "RET_OK",
        "ERR_OK",
        "STATUS_OK",
        "SUCCESS",
        "S_OK",
        "OS_OK",
        "ERROR_SUCCESS",
        "NO_ERROR",
        "ESP_OK",
        "PJ_SUCCESS",
        "APR_SUCCESS",
        "thrd_success",
    }
)
_STATUS_ERR_CONSTANTS = frozenset(
    {
        "EBUSY",
        "ETIMEDOUT",
        "EDEADLK",
        "EAGAIN",
        "EINVAL",
        "EPERM",
        "ENOMEM",
        "EINTR",
        "EWOULDBLOCK",
        "ENOTRECOVERABLE",
        "EFAULT",
        "VOS_ERR",
        "ERR",
        "ERROR",
        "FAIL",
        "FAILED",
        "FAILURE",
        "RET_ERR",
        "thrd_busy",
        "thrd_timedout",
        "thrd_error",
        "thrd_nomem",
    }
)
_BOOL_TRYLOCK_APIS = frozenset(
    {
        "try_lock",
        "try_lock_shared",
        "try_lock_for",
        "try_lock_until",
        "spin_trylock",
        "spin_trylock_irq",
        "spin_trylock_bh",
        "spin_trylock_irqsave",
        "raw_spin_trylock",
        "read_trylock",
        "write_trylock",
        "mutex_trylock",
        "TryEnterCriticalSection",
        "TryAcquireSRWLockExclusive",
        "TryAcquireSRWLockShared",
    }
)
_OK_MACRO_RE = re.compile(r"^[A-Z][A-Z0-9_]*_(?:OK|SUCCESS)$")
_ERR_MACRO_RE = re.compile(
    r"^[A-Z][A-Z0-9_]*_(?:ERR|ERROR|FAIL|FAILED|FAILURE|TIMEOUT|BUSY|INVALID)$"
)


def _is_ok_status_token(name: str) -> bool:
    if name in _STATUS_OK_CONSTANTS:
        return True
    if "NOT_OK" in name or "UNSUCCESS" in name:
        return False
    return bool(_OK_MACRO_RE.fullmatch(name))


def _is_err_status_token(name: str) -> bool:
    return name in _STATUS_ERR_CONSTANTS or bool(_ERR_MACRO_RE.fullmatch(name))


def _collect_if_header_text(lines: Sequence[Any], start_index: int) -> str:
    """Join continuation lines of a multi-line `if (...)` header."""
    parts: list[str] = []
    depth = 0
    seen_open = False
    for item in lines[start_index : min(len(lines), start_index + 6)]:
        chunk = str(getattr(item, "text", "") or "").strip()
        if not chunk:
            continue
        parts.append(chunk)
        for ch in chunk:
            if ch == "(":
                depth += 1
                seen_open = True
            elif ch == ")" and depth > 0:
                depth -= 1
        if seen_open and depth == 0:
            break
        if "{" in chunk or ";" in chunk:
            break
    return " ".join(parts)


def _preceding_if_for_else(lines: Sequence[Any], else_index: int) -> str:
    """Find the matching `if (...)` header for an `else` clause at `else_index`."""
    # If `else` is preceded by `}` on the same line or the previous line, walk
    # backward over its braced block to reach the matching `if (...)`.
    depth = 0
    started = False
    line_text = str(getattr(lines[else_index], "text", "") or "").strip()
    if line_text.startswith("}"):
        depth = 1
        started = True
    for pos in range(else_index - 1, -1, -1):
        text = str(getattr(lines[pos], "text", "") or "").strip()
        if not text:
            continue
        if not started and depth == 0:
            if re.match(r"(?:}\s*)?(?:else\s+)?if\b", text):
                return _collect_if_header_text(lines, pos)
            if text.endswith("}"):
                started = True
        for ch in reversed(text):
            if ch == "}":
                depth += 1
                started = True
            elif ch == "{":
                depth -= 1
                if started and depth <= 0:
                    if re.match(r"(?:}\s*)?(?:else\s+)?if\b", text):
                        return _collect_if_header_text(lines, pos)
                    # Allman brace: look one line above `{`.
                    for above in range(pos - 1, max(-1, pos - 6), -1):
                        prev = str(getattr(lines[above], "text", "") or "").strip()
                        if not prev:
                            continue
                        if re.match(r"(?:}\s*)?(?:else\s+)?if\b", prev):
                            return _collect_if_header_text(lines, above)
                        if prev.endswith(";") or prev.endswith("}"):
                            return ""
                    return ""
    return ""


def enclosing_if_branch_header(
    lines: Sequence[Any], index: int
) -> tuple[Any | None, str, bool]:
    """Return `(header_line, full_header_text, is_else)` for the enclosing `if`/`else` branch.

    Unlike `block_id`-only lookup, this tracks `{`/`}` nesting backward so nested
    `if`/`for`/logging blocks inside an error-handling `if (...) { ... return; }`
    body do not hide the enclosing guard condition.
    """
    if not (0 <= index < len(lines)):
        return None, "", False
    current = lines[index]
    cur_text = str(getattr(current, "text", "") or "").strip()
    if re.match(r"(?:}\s*)?(?:else\s+)?if\b", cur_text):
        return current, _collect_if_header_text(lines, index), False
    if re.match(r"(?:}\s*)?else\b(?!\s+if\b)", cur_text):
        return current, _preceding_if_for_else(lines, index), True

    depth = 0
    for pos in range(index - 1, -1, -1):
        text = str(getattr(lines[pos], "text", "") or "").strip()
        if not text:
            continue
        if depth == 0 and pos == index - 1 and "{" not in text and "}" not in text and ";" not in text:
            if re.match(r"(?:}\s*)?(?:else\s+)?if\b", text):
                return lines[pos], _collect_if_header_text(lines, pos), False
            if re.match(r"(?:}\s*)?else\b(?!\s+if\b)", text):
                return lines[pos], _preceding_if_for_else(lines, pos), True
        opened = False
        for ch in reversed(text):
            if ch == "}":
                depth += 1
            elif ch == "{":
                depth -= 1
                if depth < 0:
                    opened = True
                    break
        if not opened:
            continue
        if re.match(r"(?:}\s*)?(?:else\s+)?if\b", text):
            return lines[pos], _collect_if_header_text(lines, pos), False
        if re.match(r"(?:}\s*)?else\b(?!\s+if\b)", text):
            return lines[pos], _preceding_if_for_else(lines, pos), True
        # Allman brace `{` or multi-line condition closing `) {`: walk upward to find `if`/`else`.
        if text == "{" or re.match(r"^[^;{}]*\)\s*\{$", text):
            for above in range(pos - 1, max(-1, pos - 10), -1):
                prev = str(getattr(lines[above], "text", "") or "").strip()
                if not prev:
                    continue
                if re.match(r"(?:}\s*)?(?:else\s+)?if\b", prev):
                    return lines[above], _collect_if_header_text(lines, above), False
                if re.match(r"(?:}\s*)?else\b(?!\s+if\b)", prev):
                    return lines[above], _preceding_if_for_else(lines, above), True
                if prev.endswith(";") or prev.endswith("}") or prev.endswith("{"):
                    break
        # Enclosing block is a function body, loop, switch, or plain compound block.
        return None, "", False
    return None, "", False


def _lock_api_uses_boolean_success(api: str, contracts: Any = None) -> bool:
    if contracts is not None:
        from zscope.semantics.contract_conditions import evaluate

        for contract in contracts.find(api, "lock"):
            if not getattr(contract, "effects_trusted", False):
                continue
            cases = getattr(contract, "effect_cases", None) or []
            for case in cases:
                if not isinstance(case, dict) or case.get("effect") != "applies":
                    continue
                when = case.get("when")
                if not isinstance(when, dict) or when.get("op") in {"true", "unknown"}:
                    continue
                zero_ok = evaluate(when, [], "0", {"0": 0})
                one_ok = evaluate(when, [], "1", {"1": 1})
                if zero_ok == "does_not_apply" and one_ok == "applies":
                    return True
                if zero_ok == "applies":
                    return False
    leaf = api.rsplit("::", 1)[-1]
    return leaf in _BOOL_TRYLOCK_APIS


def is_lock_failure_guard(
    lines: Sequence[Any],
    lock_line: Any,
    lock_api: str,
    header_line: Any,
    *,
    header_text: str = "",
    is_else: bool = False,
    contracts: Any = None,
) -> bool:
    """Return True when entering the `header_line` branch proves lock acquisition failed."""
    from zscope.semantics.contract_compiler import closing, source_predicate
    from zscope.semantics.contract_conditions import evaluate
    from zscope.semantics.contracts import code_tokens

    text = str(header_text or getattr(header_line, "text", "") or "")
    tokens = code_tokens(text)
    if tokens[:1] == ["}"]:
        tokens = tokens[1:]
    if tokens[:1] == ["else"]:
        tokens = tokens[1:]
    if tokens[:2] != ["if", "("]:
        return False
    close_idx = closing(tokens, 1)
    condition = tokens[2:close_idx]
    if not condition:
        return False

    lock_text = str(getattr(lock_line, "text", "") or "")
    assigned_status = re.search(
        rf"\b([A-Za-z_]\w*)\s*=\s*(?:\(\s*[^()]*\)\s*)*\(*\s*"
        rf"(?:[A-Za-z_]\w*(?:\.|->|::))*{re.escape(lock_api)}\s*\(",
        lock_text,
    )
    status = assigned_status.group(1) if assigned_status else ""
    lock_idx = getattr(lock_line, "index", 0)
    header_idx = getattr(header_line, "index", 0)

    if header_idx == lock_idx and lock_api in condition:
        start = condition.index(lock_api)
        # Include receiver prefix like `mtx.try_lock(...)` or `m->try_lock(...)`.
        while start >= 2 and condition[start - 1] in {".", "->", "::"}:
            start -= 2
        call_open = condition.index(lock_api) + 1
        end = closing(condition, call_open) if call_open < len(condition) and condition[call_open] == "(" else call_open
        # Strip surrounding casts like `(int)lock(...)` or `((rc = (int)lock(...)))`.
        while start >= 3 and condition[start - 1] == ")" and "(" in condition[:start]:
            open_pos = start - 1
            while open_pos > 0 and condition[open_pos] != "(":
                open_pos -= 1
            cast_body = condition[open_pos + 1 : start - 1]
            if cast_body and all(
                re.fullmatch(r"[A-Za-z_]\w*|\*|const|volatile|unsigned|signed|long|short|struct", tok)
                for tok in cast_body
            ):
                start = open_pos
            else:
                break
        if status and condition[max(0, start - 2) : start] == [status, "="]:
            start -= 2
        status = status or "lock_result"
        condition = condition[:start] + [status] + condition[end + 1 :]
    elif not status or header_idx <= lock_idx or any(
        re.search(rf"\b{re.escape(status)}\s*=(?!=)", str(getattr(step, "text", "") or ""))
        for step in lines[lock_idx + 1 : header_idx]
    ):
        return False

    bool_success = _lock_api_uses_boolean_success(lock_api, contracts)

    # Recognize FAILED(status)/IS_ERR(status) and SUCCEEDED(status)/OK(status) macros.
    if len(condition) == 4 and condition[1] == "(" and condition[2] == status and condition[3] == ")":
        macro_name = condition[0]
        if macro_name in {"FAILED", "IS_ERR"}:
            return not is_else
        if macro_name in {"SUCCEEDED", "OK"}:
            return is_else

    # Strip simple C casts around status/constant operands, e.g. `(VOS_UINT32)VOS_OK`.
    cleaned: list[str] = []
    idx = 0
    while idx < len(condition):
        if condition[idx] == "(":
            c_end = closing(condition, idx)
            inner = condition[idx + 1 : c_end]
            if (
                inner
                and c_end + 1 < len(condition)
                and condition[c_end + 1] not in {"(", ")", "==", "!=", "<", "<=", ">", ">=", "&&", "||"}
                and all(
                    re.fullmatch(r"[A-Za-z_]\w*|\*|const|volatile|unsigned|signed|long|short|struct", tok)
                    for tok in inner
                )
                and not any(tok == status for tok in inner)
            ):
                idx = c_end + 1
                continue
        cleaned.append(condition[idx])
        idx += 1
    condition = cleaned

    # Collapse negated error constants like `-EBUSY` / `-EINVAL` to `-1`.
    folded: list[str] = []
    idx = 0
    while idx < len(condition):
        if (
            condition[idx] == "-"
            and idx + 1 < len(condition)
            and condition[idx + 1].isidentifier()
            and _is_err_status_token(condition[idx + 1])
        ):
            folded.extend(["-", "1"])
            idx += 2
            continue
        folded.append(condition[idx])
        idx += 1
    condition = folded

    const_facts: dict[str, Any] = {"true": 1, "TRUE": 1, "VOS_TRUE": 1, "false": 0, "FALSE": 0, "VOS_FALSE": 0}
    for tok in condition:
        if tok == status or not tok.isidentifier():
            continue
        if _is_ok_status_token(tok):
            const_facts[tok] = 0
        elif _is_err_status_token(tok):
            const_facts[tok] = 1
    aliases = {name: {"kind": "literal", "value": value} for name, value in const_facts.items()}

    success_arg = "1" if bool_success else "0"
    outcome = evaluate(source_predicate(condition, [status], aliases), [success_arg], facts=const_facts)
    if is_else:
        return outcome == "applies"
    return outcome == "does_not_apply"


def overflow_rejection_condition(condition: str, operands: Iterable[str]) -> bool:
    names = [str(item).strip() for item in operands if str(item).strip()]
    text = str(condition or "")
    if len(names) < 2:
        return False
    left, right = names[0], names[1]
    escaped_left, escaped_right = re.escape(left), re.escape(right)
    maximum = r"(?:SIZE_MAX|UINT(?:8|16|32|64)?_MAX|UINT_MAX|INT_MAX)"
    multiplication = (
        rf"\b{escaped_left}\b\s*>\s*{maximum}\s*/\s*\b{escaped_right}\b",
        rf"\b{escaped_right}\b\s*>\s*{maximum}\s*/\s*\b{escaped_left}\b",
    )
    addition = (
        rf"\b{escaped_left}\b\s*>\s*{maximum}\s*-\s*\b{escaped_right}\b",
        rf"\b{escaped_right}\b\s*>\s*{maximum}\s*-\s*\b{escaped_left}\b",
    )
    if any(re.search(pattern, text) for pattern in (*multiplication, *addition)):
        return True
    builtin = re.search(r"\b__builtin_(?:add|mul)_overflow\s*\((?P<args>[^)]*)\)", text)
    return bool(
        builtin
        and re.search(rf"\b{escaped_left}\b", builtin.group("args"))
        and re.search(rf"\b{escaped_right}\b", builtin.group("args"))
    )


def _ordered_expression(fragment: str) -> bool:
    if re.search(r"\?|&&|\|\|", fragment):
        return False
    if "," not in fragment:
        return True
    # Commas separating plain arguments do not introduce another call.
    # Inside a grouping expression the comma is an operator instead.
    stack: list[bool] = []
    previous = ""
    calls = 0
    for token in re.findall(r"[A-Za-z_]\w*|\S", fragment):
        if token in {"(", "["}:
            call = token == "(" and previous.isidentifier() and previous not in {
                "if", "while", "for", "switch", "return", "sizeof", "_Alignof", "alignof", "typeof",
            }
            calls += int(call)
            stack.append(call)
        elif token in {")", "]"} and stack:
            stack.pop()
        elif token == "," and (not stack or not stack[-1]):
            return False
        previous = token
    return calls <= 1


_NULL_VALUE_RE = re.compile(
    r"^\(*\s*(?:\(\s*(?:(?:const|volatile)\s+)?[A-Za-z_]\w*(?:\s+\w+)*\s*\*+\s*\)\s*)*"
    r"(?:NULL|nullptr|0[uUlL]*|VOS_NULL_PTR|NULL_PTR)\s*\)*$"
)


def _strip_outer_parens(text: str) -> str:
    value = str(text or "").strip()
    while len(value) > 1 and value.startswith("(") and value.endswith(")"):
        depth = 0
        wraps = True
        for idx, ch in enumerate(value):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and idx != len(value) - 1:
                    wraps = False
                    break
        if not wraps or depth != 0:
            break
        value = value[1:-1].strip()
    return value


def _spelling_key(event: dict[str, Any]) -> tuple[str, int, int, int] | tuple[()]:
    spl = event.get("spelling_location") or {}
    if (
        isinstance(spl, dict)
        and spl.get("file")
        and isinstance(spl.get("line"), int)
        and isinstance(spl.get("column"), int)
        and isinstance(spl.get("offset"), int)
    ):
        return (str(spl["file"]), spl["line"], spl["column"], spl["offset"])
    return ()


def _distinct_call_events(events: Iterable[dict]) -> list[dict]:
    result: list[dict] = []
    seen: dict[tuple, int] = {}
    for event in events:
        loc = event.get("location") or {}
        end = event.get("end") or {}
        usr = (event.get("callee") or {}).get("usr")
        if (event.get("event_kind") == "call" and event.get("ast_kind") == "CallExpr" and usr
                and isinstance(event.get("block"), int) and event["block"] >= 0
                and loc.get("file") and all(isinstance(loc.get(k), int) for k in ("line", "column", "offset"))
                and isinstance(end.get("offset"), int)):
            spl_key = _spelling_key(event)
            spl_end = (event.get("spelling_end") or {}).get("offset")
            scope_key: tuple[Any, ...] = (spl_key, spl_end) if spl_key else (event["block"],)
            key = (scope_key, loc["file"], loc["line"], loc["column"], loc["offset"],
                   end["offset"], usr, event["operation"], event.get("macro_expansion"))
            if key in seen:
                prior = result[seen[key]]
                if not prior.get("object") or not event.get("object") or prior["object"] == event["object"]:
                    if not prior.get("object") and event.get("object"):
                        result[seen[key]] = event
                    continue
            seen[key] = len(result)
        result.append(event)
    return result


def _cfg_block_order(facts: Any) -> tuple[dict[int, int], dict[int, list[int]], dict[int, list[int]]]:
    bodies = facts.get("functions") if isinstance(facts, dict) else None
    if not isinstance(bodies, list) or len(bodies) != 1 or not isinstance(bodies[0], dict):
        return {}, {}, {}
    body = bodies[0]
    edges = body.get("cfg_edges") or []
    entry = body.get("cfg_entry")
    if not isinstance(entry, int) or not isinstance(edges, list) or not edges:
        return {}, {}, {}
    succs: dict[int, list[int]] = {}
    preds: dict[int, list[int]] = {}
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        src, dst = edge.get("from"), edge.get("to")
        if isinstance(src, int) and isinstance(dst, int):
            succs.setdefault(src, []).append(dst)
            preds.setdefault(dst, []).append(src)
    # Reverse post-order from cfg_entry places branch blocks before their merge block.
    visited: set[int] = set()
    postorder: list[int] = []
    stack: list[tuple[int, int]] = [(entry, 0)]
    while stack:
        node, idx = stack[-1]
        if idx == 0:
            if node in visited:
                stack.pop()
                continue
            visited.add(node)
        children = succs.get(node, ())
        if idx < len(children):
            stack[-1] = (node, idx + 1)
            nxt = children[idx]
            if nxt not in visited:
                stack.append((nxt, 0))
        else:
            stack.pop()
            postorder.append(node)
    postorder.reverse()
    return {block: rank for rank, block in enumerate(postorder)}, succs, preds


def _synthesized_event_text(event: dict[str, Any]) -> str:
    operation = str(event.get("operation") or "").strip()
    if operation:
        return operation + ";"
    if not event.get("macro_expansion"):
        return ""
    kind = str(event.get("event_kind") or "")
    if kind == "return":
        returned = str(event.get("return_value") or "").strip()
        return f"return {returned};" if returned else "return;"
    if kind in {"assignment", "declaration_initializer"}:
        target = _strip_outer_parens(str(event.get("assignment_target") or ""))
        value = str(event.get("assignment_value") or "").strip()
        if not target:
            return ""
        if event.get("null_pointer_constant") is True or _NULL_VALUE_RE.fullmatch(value):
            return f"{target} = NULL;"
        if value:
            return f"{target} = {value};"
    return ""


def source_events(code: str) -> list[SourceEvent]:
    physical: list[int] = []
    clean_lines: list[str] = []
    for i, raw in enumerate(code.splitlines()):
        match = re.match(r"^\s*(\d+)\s*\|\s?(.*)$", raw)
        physical.append(int(match[1]) if match else i + 1)
        clean_lines.append(match[2] if match else raw)
    source = "\n".join(clean_lines)
    chars = list(source)
    lexical = list(source)
    for match in _TOKEN.finditer(source):
        for i in range(match.start(), match.end()):
            if source[i] != "\n":
                lexical[i] = " "
                chars[i] = " "
    text = "".join(chars)
    masked = "".join(lexical)
    positions: list[tuple[int, int]] = []
    byte_offsets: list[int] = []
    byte_offset = 0
    row, column = 0, 1
    for ch in source:
        positions.append((physical[row] if row < len(physical) else row + 1, column))
        byte_offsets.append(byte_offset)
        width = len(ch.encode("utf-8"))
        byte_offset += width
        if ch == "\n":
            row, column = row + 1, 1
        else:
            column += width
    result: list[SourceEvent] = []
    start = 0
    paren = bracket = 0

    def emit(end: int) -> None:
        nonlocal start
        while start < end and text[start].isspace():
            start += 1
        if start < end:
            number, col = positions[start]
            fragment = text[start:end].strip()
            # Expression sequencing/ternaries require compiler facts.
            ordered = _ordered_expression(masked[start:end])
            raw = source[start:end].strip()
            result.append(
                SourceEvent(number, col, byte_offsets[start], len(result), fragment, raw, ordered)
            )
        start = end

    for i, ch in enumerate(masked):
        if ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket = max(0, bracket - 1)
        elif not paren and not bracket and ch in ";{}":
            if ch == "}" and text[start:i].strip():
                emit(i)
            emit(i + 1)
    emit(len(source))
    return result


def ordered_lines(lines: Sequence[Any], line_type: Any, facts: Any = None) -> list[Any]:
    source = "\n".join(
        line.raw if re.match(r"^\s*\d+\s*\|", line.raw) else f"{line.number} | {line.raw}"
        for line in lines
    )
    result = []
    block = 0
    for lexical in source_events(source):
        if re.match(r"(?:if|else|while|for|switch|case|default)\b|}", lexical.text):
            block += 1
        args = dict(
            number=lexical.number,
            raw=lexical.raw,
            text=lexical.text,
            index=lexical.ordinal,
            column=lexical.column,
            offset=lexical.offset,
            ordinal=lexical.ordinal,
            ordered=lexical.ordered,
        )
        if "block_id" in line_type.__dataclass_fields__:
            args["block_id"] = block
        result.append(line_type(**args))
        if re.search(r"\breturn\b", lexical.text) or lexical.text.endswith(":"):
            block += 1
    if not facts or not facts.get("complete"):
        return result
    # Compiler expansion is essential for macros and multiple expression
    # operations. Keep lexical control statements as context; CFG order is
    # evidence, never a proof that operations from different paths coexecute.
    block_order, succs, preds = _cfg_block_order(facts)
    raw_events = [
        event
        for event in facts.get("events", [])
        if isinstance(event, dict) and _synthesized_event_text(event)
    ]
    operations = sorted(
        _distinct_call_events(raw_events),
        key=lambda event: (
            event["location"]["line"],
            event["location"]["column"],
            block_order.get(event.get("block", -1), event.get("block", 0))
            if block_order
            else event.get("block", 0),
            event.get("ordinal", 0),
        ),
    )
    has_block_id = "block_id" in line_type.__dataclass_fields__
    has_spelling_key = "spelling_key" in line_type.__dataclass_fields__
    has_cond_macro = "conditional_macro_branch" in line_type.__dataclass_fields__
    next_block = (max((getattr(item, "block_id", 0) for item in result), default=0) + 1) if has_block_id else 0
    expanded = []
    cursor = 0
    for i, line in enumerate(result):
        begin = (line.number, line.column)
        end = (result[i + 1].number, result[i + 1].column) if i + 1 < len(result) else (10**12, 0)
        selected = []
        while (
            cursor < len(operations)
            and (operations[cursor]["location"]["line"], operations[cursor]["location"]["column"])
            < end
        ):
            event = operations[cursor]
            if (event["location"]["line"], event["location"]["column"]) >= begin:
                selected.append(event)
            cursor += 1
        has_macro = any(event.get("macro_expansion") for event in selected)
        if not has_macro:
            selected = [event for event in selected if event.get("operation")]
        if selected and (has_macro or (len(selected) > 1 and not line.ordered)):
            macro_blocks: list[int] = [
                int(event["block"])
                for event in selected
                if isinstance(event.get("block"), int) and event["block"] >= 0
            ]
            distinct_blocks = list(dict.fromkeys(macro_blocks))
            return_blocks: set[int] = {
                int(event["block"])
                for event in selected
                if event.get("event_kind") == "return"
                and isinstance(event.get("block"), int)
                and event["block"] >= 0
            }
            conditional_return_blocks: set[int] = set()
            if has_macro and return_blocks:
                for rb in return_blocks:
                    if len(distinct_blocks) > len(return_blocks) or any(
                        len(succs.get(pred, ())) >= 2 for pred in preds.get(rb, ())
                    ):
                        conditional_return_blocks.add(rb)
            block_map: dict[int, int] = {}
            if has_block_id and len(distinct_blocks) > 1:
                for blk in distinct_blocks:
                    block_map[blk] = next_block
                    next_block += 1
            for event in selected:
                location = event["location"]
                synth = _synthesized_event_text(event)
                if not synth:
                    continue
                updates: dict[str, Any] = {
                    "number": location["line"],
                    "column": location["column"],
                    "offset": location.get("offset", line.offset),
                    "offset_basis": "file_utf8",
                    "text": synth,
                    "ordered": False,
                }
                event_blk = event.get("block")
                if has_block_id and isinstance(event_blk, int) and event_blk in block_map:
                    updates["block_id"] = block_map[event_blk]
                if has_spelling_key:
                    updates["spelling_key"] = _spelling_key(event)
                if (
                    has_cond_macro
                    and isinstance(event_blk, int)
                    and event_blk in conditional_return_blocks
                ):
                    updates["conditional_macro_branch"] = True
                expanded.append(replace(line, **updates))
        else:
            expanded.append(line)
    return [replace(line, index=i, ordinal=i) for i, line in enumerate(expanded)]
