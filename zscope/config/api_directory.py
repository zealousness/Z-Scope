"""Public, display-only C/C++ API vocabulary. No executable semantic mappings."""

from __future__ import annotations

from collections import defaultdict
from pathlib import PurePosixPath
import re
from typing import Any, Mapping

CATEGORIES = {
    "memory": "内存与存储",
    "objects": "对象与引用",
    "handles": "句柄与系统资源",
    "locks": "锁与互斥",
    "sync": "同步与等待",
    "threads": "线程与任务",
    "callbacks": "回调与异步",
    "data": "数据与输入输出",
    "system": "进程与系统操作",
    "cpp": "C++ 对象协议",
    "custom": "项目自定义",
}
KINDS = {
    "function": "函数与成员函数",
    "inline": "内联与包装函数",
    "macro": "函数式宏",
    "callback": "回调与函数指针",
    "cpp": "C++ 隐式接口",
}
MACRO_FORMS = {
    "forward": "简单转发",
    "adapt": "参数适配",
    "fixed": "固定对象",
    "nested": "多层包装",
    "compound": "复合宏",
    "pure": "纯宏实现",
}

# One-way index into documentation sections. A section never confers a role.
ROLE_SECTIONS = {
    "memory": ("allocator", "calloc", "reallocator", "deallocator"),
    "objects": ("ownership_transfer", "reference_retention"),
    "handles": ("io_acquire", "io_release"),
    "locks": ("lock", "unlock", "lock_init", "lock_destroy", "lock_state"),
    "sync": ("lock_wait", "condition_init", "condition_destroy", "condition_signal"),
    "threads": ("thread_create", "thread_release"),
    "callbacks": ("callback_register",),
    "data": ("send_sink", "recv_source", "format_sink", "copy"),
    "system": ("command_sink", "standard_operation"),
}

Row = dict[str, Any]


def category_of(group: Mapping[str, Any]) -> str:
    if group.get("category"):
        return str(group["category"])
    return {"handle": "handles", "bounded_handle_table": "handles", "lifetime": "objects"}.get(
        str(group.get("protocol")), "memory"
    )


def directory_builds(
    contexts: list[Row], groups: list[Row], details: Mapping[str, Row]
) -> dict[str, Row]:
    """Project only the TU and relevant boolean switches, not raw compiler commands."""
    wanted: dict[str, set[str]] = defaultdict(set)
    for group in groups:
        members = (
            group.get("interfaces", [])
            if group.get("relations")
            else (details.get(group.get("id", ""), {}).get("public_entries", []))
        )
        for member in members:
            for source in [member, *member.get("aliases", [])]:
                names = re.findall(
                    r"\b[a-zA-Z_]\w*\b", " ".join(source.get("build_conditions", []))
                )
                for build in [*source.get("builds", []), *source.get("declaration_builds", [])]:
                    wanted[build].update(names)
    projected = {}
    for context in contexts:
        build = str(context.get("build_context_id", ""))
        if build not in wanted:
            continue
        source_path = PurePosixPath(str(context.get("source") or "").replace("\\", "/"))
        source = (
            source_path.as_posix()
            if not source_path.is_absolute() and ".." not in source_path.parts
            else source_path.name
        )
        command = context.get("command") or {}
        args = iter(command.get("arguments", []) if isinstance(command, dict) else [])
        flags = []
        for arg in args:
            if arg in ("-D", "-U"):
                arg += next(args, "")
            match = re.fullmatch(r"-(?:D|U)([a-zA-Z_]\w*)(?:=[01])?", arg)
            if match and match[1] in wanted[build]:
                flags.append(arg)
        projected[build] = {"source": source, "switches": flags}
    return projected


def kinds_of(group: Mapping[str, Any], public: list[Row] | None = None) -> list[str]:
    kinds = set(group.get("entry_kinds", []))
    for api in [*group.get("interfaces", []), *(public or [])]:
        kinds.update(api.get("entry_kinds", []))
        kinds.add(api.get("entry_kind", "function"))
        if api.get("macro_names"):
            kinds.add("macro")
        if api.get("callback_field"):
            kinds.add("callback")
        if api.get("wraps"):
            kinds.add("inline")
    return sorted(kinds)


def filter_cards(
    entries: list[Row],
    *,
    category: str = "",
    kind: str = "",
    query: str = "",
    details: Mapping[str, Row] | None = None,
) -> list[Row]:
    if category and category not in CATEGORIES:
        raise ValueError("未知的接口类别。")
    if kind and kind not in KINDS:
        raise ValueError("未知的接口类型。")
    query = query.strip().casefold()
    if not (category or kind or query):
        return entries

    def matches(g: Row) -> bool:
        if category and category_of(g) != category:
            return False
        public = (details or {}).get(g.get("id", ""), {}).get("public_entries", [])
        if kind and kind not in kinds_of(g, public):
            return False
        if not query:
            return True
        members = [
            g,
            *public,
            *g.get("interfaces", []),
            *g.get("primary_pairs", []),
            *g.get("other_pairs", []),
            *g.get("relations", []),
        ]
        members += [
            alias for api in members for alias in api.get("aliases", []) if isinstance(alias, dict)
        ]
        return query in CATEGORIES.get(category_of(g), "").casefold() or any(
            query in str(member.get(field) or "").casefold()
            for member in members
            for field in (
                "name",
                "file",
                "protocol",
                "resource_family",
                "record",
                "macro_names",
                "acquire",
                "release",
                "domain_name",
                "title",
                "role_label",
                "custom_label",
                "suggested_category",
                "qualified_name",
                "object_names",
                "build_conditions",
            )
        )

    return [entry for entry in entries if matches(entry)]
