"""Read-only public API inventory built from Clang's per-TU navigation records.

Nothing in this module produces executable interfaces or modifies the function
summaries. In particular, an API heading is a description, not a proof.
"""

from __future__ import annotations

from bisect import bisect_right
from collections import defaultdict
from functools import lru_cache
import re
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from ..config.project_semantics import canonical_digest
from .api_vocabulary import data_forwarder, describe, move_operation, words

Row = dict[str, Any]
_CALL = re.compile(r"\b([a-zA-Z_]\w*)\s*\(")
_DEFINE = re.compile(r"^\s*#\s*define\s+(\w+)\(([^)]*)\)\s*(.*)$", re.S)
_NOISE = {
    "if",
    "while",
    "for",
    "switch",
    "return",
    "sizeof",
    "alignof",
    "defined",
    "__alignof__",
    "typeof",
    "do",
    "static_cast",
    "reinterpret_cast",
}
_COMMENT = re.compile(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', re.S)
_HEADERS = {".h", ".hpp", ".hh", ".hxx", ".inc", ".inl", ".ipp"}
_DIRECTIVE = re.compile(r"^\s*#\s*(if|ifdef|ifndef|elif|else|endif|define)\b(.*)")


def _branches(lines: list[str]) -> dict[int, list[str]]:
    """Display the enclosing directives of definitions already seen by Clang.

    This is deliberately not a second preprocessor. In particular, a #else
    branch does not tell us which numeric value was passed on the command line.
    """
    stack: list[list[str]] = []
    branches = {}
    for line, raw in enumerate(lines, 1):
        match = _DIRECTIVE.match(raw)
        if not match:
            continue
        op, expr = match.groups()
        directive = "#" + op + " " + _COMMENT.sub("", expr).strip()
        if op in {"if", "ifdef", "ifndef"}:
            stack.append([directive.strip()])
        elif op in {"elif", "else"} and stack:
            stack[-1].append(directive.strip())
        elif op == "endif" and stack:
            stack.pop()
        elif op == "define" and stack and re.match(r"\s+\w+\(", expr):
            branches[line] = [
                " → ".join(branch)
                for branch in stack
                if not (
                    len(branch) == 1 and re.fullmatch(r"#ifndef \w+_H(?:PP)?_*", branch[0], re.I)
                )
            ]
    return branches


def _macro_objects(text: str, form: str, parameters: list[str], arguments: str) -> list[str]:
    """Show explicit fixed objects. Formal parameters and local variables are not globals."""
    if form == "fixed":
        match = re.fullmatch(r"[\s(&*]*(\w+(?:(?:\.|->)\w+)*)[\s)]*", arguments)
        if match and not match[1][0].isdigit() and match[1] not in {"NULL", "nullptr"}:
            return [match[1]]
    if form != "pure":
        return []
    locals_ = set(re.findall(r"(?:^|[{;])\s*(?:\w+\s+)+[*&\s]*(\w+)\s*=", text))
    roots = re.findall(r"(?<![\w.>])([a-zA-Z_]\w*)\s*(?:->|\.)\s*\w+", text)
    return sorted(set(roots).difference(parameters, locals_))


def digest(*parts: Any) -> str:
    return canonical_digest(parts)[:32]


def _added_arguments(body: str, call: str, parameters: list[str]) -> list[Row]:
    """Source spellings of added call arguments, numbered from one for display."""
    text = _COMMENT.sub(lambda m: " " * len(m[0]), body)
    start = re.search(r"\b" + re.escape(call) + r"\s*\(", text)
    if not start:
        return []
    first = start.end()
    depth = 0
    index = 1
    result = []
    names = {p.removesuffix("...") for p in parameters} | {"__VA_ARGS__", "__VA_OPT__"}
    for pos in range(first, len(text)):
        ch = text[pos]
        if depth == 0 and ch in ",)":
            spelling = body[first:pos].strip()
            if spelling and names.isdisjoint(re.findall(r"\w+", text[first:pos])):
                result.append({"position": index, "text": spelling})
            if ch == ")":
                return result
            index += 1
            first = pos + 1
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
    return []


def _macro(row: Row) -> Row | None:
    raw = str(row.get("definition") or "")
    match = _DEFINE.match(re.sub(r"\\\r?\n", " ", raw))
    if not match or not row.get("is_function_like") or not row.get("usr"):
        return None
    name, params, body = match.groups()
    if name != row.get("name") or not body.strip():
        return None
    parameters = [s.strip() for s in params.split(",") if s.strip()]
    text = _COMMENT.sub(" ", body)
    calls = [
        n
        for n in _CALL.findall(text)
        if n not in _NOISE and n not in parameters and not ("DEPRECATED" in n and n.isupper())
    ]
    arguments = text.partition("(")[2].rpartition(")")[0]
    used = {p for p in parameters if p in re.findall(r"\w+", arguments)}
    if not calls:
        form = "pure"
    elif len(calls) > 1 or ";" in text.strip().rstrip(";") or "?" in text:
        form = "compound"
    elif not used and "..." not in parameters and arguments.strip():
        form = "fixed"
    elif re.sub(r"[\s()]", "", arguments) == ",".join(parameters):
        form = "forward"
    else:
        form = "adapt"
    return {
        "definition": raw,
        "parameters": parameters,
        "macro_form": form,
        "body": body,
        "calls": calls,
        "fixed_arguments": arguments.strip() if form == "fixed" else "",
        "added_arguments": _added_arguments(body, calls[0], parameters) if form == "adapt" else [],
        "object_names": _macro_objects(text, form, parameters, arguments),
    }


def _pool_headings(macros: Iterable[Row]) -> None:
    """A visible free-list pop/push is more descriptive than an alloc/free spelling."""
    pairs: dict[tuple[str, str], dict[str, list[Row]]] = defaultdict(lambda: defaultdict(list))
    for api in macros:
        hint = api.get("heading")
        if not hint or hint[0] != "memory" or hint[1] not in {"allocate", "free"}:
            continue
        if api["macro_form"] != "pure" or len(api["object_names"]) != 1:
            continue
        root = re.escape(api["object_names"][0])
        text = re.sub(r"[\s()]", "", _COMMENT.sub("", api["body"]))
        head = re.search(r"\b" + root + r"(?:\.|->)(?:head|free_list|freelist|first)\b", text)
        if not head:
            continue
        slot = re.escape(head[0])
        if hint[1] == "allocate":
            valid = bool(
                re.search(r"=" + slot + r";", text) and re.search(slot + r"=\w+->next\b", text)
            )
        else:
            valid = any(
                re.search(re.escape(p) + r"->next=" + slot + r";", text)
                and re.search(slot + "=" + re.escape(p) + r"\b", text)
                for p in api["parameters"]
            )
        if valid:
            pairs[hint[2], head[0]][hint[1]].append(api)
    for (stem, _), roles in pairs.items():
        if len(roles["allocate"]) == len(roles["free"]) == 1:
            roles["allocate"][0]["heading"] = "memory", "borrow", stem
            roles["free"][0]["heading"] = "memory", "return", stem


def _macro_tree(api: Row, by_name: dict[str, list[Row]], observed: set[str]) -> None:
    """Record only unambiguous nested references. Never expand code ourselves."""
    visited: set[str] = set()
    nested: list[Row] = []
    pending = list(reversed(api["calls"]))
    while pending:
        call = pending.pop()
        if call in visited:
            continue
        visited.add(call)
        matches = by_name.get(call, [])
        if len(matches) > 1:
            matches = [m for m in matches if m["usr"] in observed]
            if len(matches) != 1:
                api["missing_evidence"].append(f"嵌套宏 {call} 有多个定义，无法唯一对应")
                continue
        if matches:
            member = matches[0]
            if member is api:
                api["missing_evidence"].append("递归宏无法完整展示")
                continue
            nested.append({k: member[k] for k in ("name", "file", "line", "definition", "usr")})
            pending.extend(reversed(member["calls"]))
    if nested and api["macro_form"] in {"forward", "adapt"}:
        api["macro_form"] = "nested"
    api["nested"] = nested


def _position(loc: Row) -> tuple[int, int]:
    return (int(loc.get("line") or 0), int(loc.get("column") or 0))


def _invocation(lines: list[str], line: int, column: int, name: str) -> str:
    if not (1 <= line <= len(lines) and column > 0):
        return ""
    # Clang columns count bytes. Stop exactly at the balanced closing parenthesis.
    first = lines[line - 1].encode()[column - 1 :].decode(errors="replace")
    original = "\n".join([first, *lines[line : line + 15]])[:2048]
    text = _COMMENT.sub(lambda m: " " * len(m[0]), original)
    start = re.match(re.escape(name) + r"\s*\(", text)
    if not start:
        return ""
    depth = 1
    for i in range(start.end(), len(text)):
        depth += (text[i] == "(") - (text[i] == ")")
        if not depth:
            return original[: i + 1]
    return ""


def collect(
    root: Path,
    index: Any,
    builds: Iterable[str],
    summaries: Mapping[tuple[str, str], Row],
    gaps: list[str],
) -> Iterable[tuple[str, list[Row]]]:
    """Yield one build at a time, without mining inactive preprocessor branches."""
    getter = getattr(index, "get_compilation_facts", None)
    if not callable(getter):
        gaps.append("未提供编译实例，接口目录不可用")
        return
    root = root.resolve()

    @lru_cache(maxsize=8192)
    def relative(path: str) -> str:
        if not path:
            return ""
        try:
            return (root / path).resolve().relative_to(root).as_posix()
        except (OSError, ValueError):
            return ""

    @lru_cache(maxsize=16)
    def source(file: str) -> list[str]:
        try:
            return (root / file).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return []

    @lru_cache(maxsize=256)
    def branches(file: str) -> dict[int, list[str]]:
        return _branches(source(file))

    for build in sorted(set(builds)):
        try:
            rows = getter(build, kinds=("macro", "macro_reference", "function", "type", "call"))
        except (OSError, ValueError, RuntimeError, TypeError) as exc:
            gaps.append(f"构建 {build[:12]} 缺少目录资料（{type(exc).__name__}）")
            continue
        if not rows:
            gaps.append(f"构建 {build[:12]} 未返回接口资料")
            continue
        yield build, _build(build, rows, summaries, relative, source, branches)


def _build(
    build: str,
    rows: Iterable[Row],
    summaries: Mapping[tuple[str, str], Row],
    relative: Callable[[str], str],
    source: Callable[[str], list[str]],
    branches: Callable[[str], dict[int, list[str]]],
) -> list[Row]:
    functions: dict[str, Row] = {}
    macros: dict[str, Row] = {}
    callbacks: dict[str, Row] = {}
    uses: list[Row] = []
    direct: list[Row] = []
    spans: dict[str, list[tuple[tuple[int, int], tuple[int, int], str]]] = defaultdict(list)
    for row in rows:
        kind = row.get("kind")
        if kind == "macro_reference":
            uses.append(row)
            continue
        if kind == "call":
            direct.append(row)
            continue
        if kind not in {"function", "macro", "type"}:
            continue
        begin = row.get("begin") or row.get("location") or {}
        file = relative(str(begin.get("file") or ""))
        start = _position(begin)
        if not file or not start[0]:
            continue
        end = _position(row.get("end") or begin)
        target = row.get("target") or {}
        usr = str(row.get("usr") or target.get("usr") or "")
        name = str(row.get("name") or target.get("name") or "")
        if not usr or not name:
            continue
        api: Row = {
            "file": file,
            "line": start[0],
            "column": start[1],
            "name": name,
            "usr": usr,
            "build_context_id": build,
            "callers": {},
            "samples": [],
            "aliases": [],
            "missing_evidence": [],
            "entry_kind": kind,
            "signature": str(row.get("signature") or ""),
            "declaration_only": bool(row.get("is_declaration")),
            "macro_names": [],
            "public": Path(file).suffix.lower() in _HEADERS,
            "calls": [],
        }
        if kind == "macro":
            info = _macro(row)
            if info:
                api.update(info)
                api["build_conditions"] = branches(file).get(start[0], [])
                api["signature"] = name + "(" + ", ".join(api["parameters"]) + ")"
                macros[usr] = api
        elif kind == "type":
            decl = str(row.get("definition") or "")
            if row.get("type_kind") == "typedef" and re.search(
                r"\(\s*\*\s*" + re.escape(name) + r"\s*\)\s*\(", decl
            ):
                callbacks[usr] = {
                    **api,
                    "entry_kind": "callback",
                    "signature": decl,
                    "definition": decl,
                    "heading": ("callbacks", "callback", words(name).removesuffix("_cb")),
                    "missing_evidence": ["回调类型声明，实际绑定取决于调用方"],
                    "declaration_only": True,
                }
            for member in row.get("members") or []:
                field = str(member.get("name") or "")
                typ = str(member.get("type") or "")
                if not field or not (
                    re.search(r"\(\s*\*", typ) or re.search(r"(?:_cb|_callback|Handler)$", typ)
                ):
                    continue
                key = digest(file, start[0], name, field, typ)
                callbacks[key] = {
                    **api,
                    "usr": usr + "@" + field,
                    "entry_kind": "callback",
                    "name": f"{name}::{field}",
                    "signature": typ,
                    "definition": f"{name}::{field} · {typ}",
                    "heading": ("callbacks", "callback", words(name)),
                    "missing_evidence": ["字段声明，实际回调实现随绑定而异"],
                    "declaration_only": True,
                    "samples": [],
                    "callers": {},
                    "aliases": [],
                }
        else:
            prev = functions.get(usr)
            if not api["declaration_only"]:
                spans[file].append((start, end, usr))
            if prev and (api["declaration_only"] or not prev["declaration_only"]):
                prev["public"] |= api["public"]
                continue
            api["public"] |= bool(prev and prev["public"])
            api["_end"] = end
            # Clang gives functions emitted at a macro expansion the same
            # begin/end point. Count these separately from user-written clients.
            api["generated"] = start == end and not api["signature"]
            if row.get("is_inline"):
                api["entry_kind"] = "inline"
            functions[usr] = api

    for file in spans:
        spans[file].sort()
    starts = {file: [p[0] for p in values] for file, values in spans.items()}

    def caller_key(owner: str) -> str:
        f = functions.get(owner)
        if not f:
            return ""
        summary = summaries.get((build, owner), {})
        return str(
            summary.get("definition_id") or digest(owner, f["file"], f["line"], f["signature"])
        )

    def note(api: Row, record: Row, caller: str, loc: Row) -> None:
        file = relative(str(loc.get("file") or ""))
        if not file:
            return
        line, column = _position(loc)
        if not caller and file in starts:
            i = bisect_right(starts[file], (line, column)) - 1
            if i >= 0 and (line, column) <= spans[file][i][1]:
                caller = spans[file][i][2]
        key = caller_key(caller)
        if key and caller != api["usr"]:
            if functions[caller].get("generated"):
                api.setdefault("generated_callers", {})[key] = file
            else:
                api["callers"][key] = file
        if len(api["samples"]) < 3:
            sample = {
                "file": file,
                "line": line,
                "column": column,
                "caller": functions.get(caller, {}).get("name", ""),
                "invocation": str(
                    record.get("invocation") or _invocation(source(file), line, column, api["name"])
                )[:512],
                "parameter_map": record.get("parameter_map", []),
            }
            if sample not in api["samples"]:
                api["samples"].append(sample)

    macro_names: dict[str, list[Row]] = defaultdict(list)
    sites: dict[tuple[str, int, int], set[str]] = defaultdict(set)
    observed: dict[str, set[str]] = defaultdict(set)
    for api in macros.values():
        macro_names[api["name"]].append(api)
    for use in uses:
        usr = str((use.get("target") or {}).get("usr") or "")
        if usr in macros:
            loc = use.get("location") or {}
            site = (relative(str(loc.get("file") or "")), *_position(loc))
            sites[site].add(usr)
            note(macros[usr], use, str((use.get("owner") or {}).get("usr") or ""), loc)
    # Nested references may all point to the outer spelling. Only display it
    # when Clang also recorded that macro at this exact expansion site.
    for api in macros.values():
        for sample in api["samples"]:
            if sample["invocation"]:
                continue
            file, line, column = sample["file"], sample["line"], sample["column"]
            for usr in sorted(sites[file, line, column] - {api["usr"]}):
                text = _invocation(source(file), line, column, macros[usr]["name"])
                if text:
                    sample["outer_invocation"] = text[:512]
                    sample["outer_macro"] = macros[usr]["name"]
                    break
    for site_members in sites.values():
        if len(site_members) > 1:
            for usr in site_members:
                observed[usr].update(site_members)
    for call in direct:
        target = call.get("target") or call.get("callee") or {}
        usr = str(target.get("usr") or target.get("referenced_usr") or "")
        owner = call.get("owner") or {}
        if usr in functions:
            csig = str(target.get("canonical_signature") or "")
            if csig and not functions[usr].get("canonical_signature"):
                functions[usr]["canonical_signature"] = csig
            note(functions[usr], call, str(owner.get("usr") or ""), call.get("location") or {})

    by_name: dict[str, list[Row]] = defaultdict(list)
    generated = {caller_key(usr) for usr, fn in functions.items() if fn.get("generated")}
    for usr, api in functions.items():
        api["caller_identity"] = caller_key(usr)
        s = summaries.get((build, usr), {})
        if s.get("signature"):
            api["canonical_signature"] = str(s["signature"])
        if s.get("parameters"):
            api["parameters"] = list(s["parameters"])
        if s.get("return_kind"):
            api["return_kind"] = str(s["return_kind"])
        if s.get("domain_index") is not None:
            api["domain_index"] = s["domain_index"]
        if s.get("domain_name"):
            api["domain_name"] = str(s["domain_name"])
        if s.get("member_receiver"):
            api["member_receiver"] = True
        if s.get("returns"):
            api["returns"] = list(s["returns"])[:8]
        for c in s.get("callers", []):
            file = relative(str(c.get("file") or ""))
            if (
                c.get("id")
                and c["id"] not in generated
                and file
                and c.get("build_context_id") == build
            ):
                api["callers"][c["id"]] = file
        line, col = api["line"], api["column"]
        last, end_col = api.pop("_end")
        lines = source(api["file"])
        snippet = list(lines[line - 1 : last])
        if snippet and end_col:
            snippet[-1] = snippet[-1][:end_col]
        if snippet and col:
            snippet[0] = snippet[0][col - 1 :]
        body = "\n".join(snippet).strip() or api["signature"]
        api["definition"] = body
        if api["name"] in body and not api["signature"]:
            api["signature"] = body.partition("{")[0].strip()
        api["calls"] = list(dict.fromkeys(c["name"] for c in s.get("calls", []) if c.get("name")))
        api["heading"] = describe(api["name"], body, api["signature"])
        if not api["heading"] and "{" in body and "}" in body:
            api["heading"] = data_forwarder(
                api["name"], _COMMENT.sub(" ", body.partition("{")[2].rpartition("}")[0])
            )
        if api["generated"]:
            api["heading"] = None
        if api["heading"] and api["heading"][0] == "cpp":
            api["entry_kind"] = "cpp"
            if move := move_operation(api["name"], body.partition("{")[0]):
                api["cpp_operation"] = move
        elif "(*" in api["signature"].replace(" ", "") or re.search(
            r"\b\w+_cb\b", api["signature"]
        ):
            api["entry_kind"] = "callback"
        if api["declaration_only"]:
            api["missing_evidence"].append("当前构建仅见声明")
        by_name[api["name"]].append(api)
    # Project-specific operations with no vocabulary match may still have an
    # explicit shared public receiver. Offer a documentation topic, never a pair.
    families: dict[tuple[str, str], list[Row]] = defaultdict(list)
    for api in functions.values():
        if api["heading"] or not api["public"] or api["declaration_only"]:
            continue
        prefix, _, verb = words(api["name"]).rpartition("_")
        param = re.search(r"\(\s*(?:const\s+)?(?:struct\s+)?(\w+)\s*\*", api["signature"])
        if not param or not prefix or not verb or verb in {"get", "set", "is", "at"}:
            continue
        receiver = words(param[1]).removesuffix("_t")
        if len(receiver) > 3 and receiver == prefix:
            families[receiver, api["file"]].append(api)
    for (receiver, _), family in families.items():
        if len(family) > 1 and any(a["callers"] for a in family):
            for api in family:
                api["heading"] = "custom", "member", receiver
    for api in macros.values():
        _macro_tree(api, macro_names, observed[api["usr"]])
        file = api["file"]
        point = (api["line"], api["column"])
        j = bisect_right(starts.get(file, []), point) - 1
        if j >= 0 and point <= spans[file][j][1]:
            owner = caller_key(spans[file][j][2])
            if set(api["callers"]) <= {owner}:
                api["local_only"] = True
                api["missing_evidence"].append("定义在函数内部，未见外部使用")
        if len(macro_names[api["name"]]) > 1 and not api["samples"]:
            api["missing_evidence"].append("同名宏已重定义，本定义没有匹配的调用")
        if not api["samples"]:
            api["missing_evidence"].append("未观察到调用样例")
        api["heading"] = describe(api["name"], api["body"])
        if not api["heading"] and len(api["calls"]) == 1:
            api["heading"] = data_forwarder(api["name"], _COMMENT.sub(" ", api["body"]))
        if len(api["calls"]) == 1 and api["macro_form"] != "compound":
            target = describe(api["calls"][0], "")
            if target and (
                not api["heading"]
                or (
                    api["heading"][:2] == ("objects", "destroy")
                    and target[:2] == ("objects", "drop")
                )
            ):
                api["heading"] = target
        if api["name"] in {"LOCK", "UNLOCK", "ALLOC", "FREE"} and api["heading"]:
            # Complementary bare spellings need a local family too.
            api["heading"] = (*api["heading"][:2], api["file"])
        if api["macro_form"] == "pure" and not re.search(
            r"->|\[|\+\+|--|(?<![=!<>])=(?!=)|\w+\s*\.\s*\w+", api["body"]
        ):
            # Constants, identity macros and arithmetic helpers are not independent APIs.
            api["heading"] = None
        if (
            api["macro_form"] == "pure"
            and api["heading"]
            and api["heading"][0] in {"memory", "locks"}
            and api["heading"][1] not in {"state", "guard"}
            and not re.search(r"\+\+|--|(?<![=!<>])=(?!=)", _COMMENT.sub("", api["body"]))
        ):
            # An accessor such as is_free or a field called 'lock' may read
            # state without performing the operation suggested by its name.
            api["heading"] = None
        if api["macro_form"] == "compound":
            calls = [d for name in api["calls"] if (d := describe(name, "")) and d[0] == "locks"]
            if {"lock", "unlock"} <= {d[1] for d in calls} and len({d[2] for d in calls}) == 1:
                api["heading"] = ("locks", "guard", calls[0][2])
    _pool_headings(macros.values())
    _fold_aliases(macros, functions, by_name, macro_names)
    return [*functions.values(), *macros.values(), *callbacks.values()]


def _fold_aliases(
    macros: dict[str, Row],
    functions: dict[str, Row],
    by_name: dict[str, list[Row]],
    macro_names: dict[str, list[Row]],
) -> None:
    """A wrapper may stand in for a single unambiguous spelling, never a compound API."""
    links: dict[str, Row] = {}
    for api in [*macros.values(), *functions.values()]:
        targets: list[Row] = []
        if api["entry_kind"] == "macro":
            if api["macro_form"] not in {"forward", "adapt", "nested"} or len(api["calls"]) != 1:
                continue
            name = api["calls"][0]
            targets = macro_names.get(name) or by_name.get(name, [])
            if len(macro_names.get(api["name"], [])) > 1:
                continue
        elif api.get("heading") and len(api["calls"]) == 1 and "{" in api["definition"]:
            body = api["definition"].split("{", 1)[-1]
            name = api["calls"][0]
            if re.fullmatch(
                r"\s*(?:return\s+)?" + re.escape(name) + r"\s*\([\w\s,]*\)\s*;\s*}\s*", body
            ):
                targets = by_name.get(name, [])
        if len(targets) != 1 or targets[0] is api:
            continue
        target = targets[0]
        # Different visible operations sharing a helper deserve different cards.
        if (
            api.get("heading")
            and target.get("heading")
            and api["heading"][:2] != target["heading"][:2]
        ):
            continue
        if not target.get("heading") and (
            not api.get("heading")
            or api["entry_kind"] != "macro"
            or api["macro_form"] not in {"forward", "nested"}
            or target["name"].lower() in {"typeof", "glib_typeof", "assert", "likely", "unlikely"}
        ):
            continue
        links[api["usr"]] = target

    sources = {**functions, **macros}
    for usr, target in links.items():
        seen = {usr}
        while target["usr"] in links and target["usr"] not in seen:
            seen.add(target["usr"])
            target = links[target["usr"]]
        if target["usr"] in seen:
            continue
        api = sources[usr]
        if (
            api.get("heading")
            and target.get("heading")
            and api["heading"][:2] != target["heading"][:2]
        ):
            continue
        if not target.get("heading"):
            target["heading"] = api["heading"]
        if not target.get("heading"):
            continue
        if target["entry_kind"] == "macro" and target.get("macro_form") in {
            "fixed",
            "compound",
            "pure",
        }:
            continue
        api["folded"] = True
        if api["entry_kind"] != "macro":
            api["entry_kind"] = "inline"
        else:
            target["macro_names"].append(api["name"])
        target["aliases"].append(api)
