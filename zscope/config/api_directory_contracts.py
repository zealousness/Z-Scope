"""Capability assessment and formal contract compilation for 10-category api_directory relations."""

from __future__ import annotations

from copy import deepcopy
from pathlib import Path
import re
from typing import Any, Mapping

from .project_semantics import (
    canonical_digest,
    file_sha256,
    stamp_reviewed_sources,
)
from ..semantics.contract_conditions import compare, negate

Row = dict[str, Any]

_LOCK_HINT_RE = re.compile(r"(?:mutex|mtx|lock|spin|rwlock)", re.I)
_COND_HINT_RE = re.compile(r"(?:cond|_cv\b|^cv\b)", re.I)
_FMT_HINT_RE = re.compile(r"(?:^|_)(?:fmt|format)(?:$|_)", re.I)
_CB_HINT_RE = re.compile(r"(?:^|_)(?:cb|callback|handler|func|fn|hook)(?:$|_)", re.I)
_UNSIGNED_RE = re.compile(r"\b(?:unsigned|uint\d+_t|size_t|uintptr_t)\b")
_TRAILING_QUAL_RE = re.compile(r"(?:\s+(?:const|volatile|noexcept|final|override)|&&?|\[[^\]]*\])+$")


def _split_top_level(text: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    angle = 0
    start = 0
    for idx, ch in enumerate(text):
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth = max(0, depth - 1)
        elif ch == "<":
            angle += 1
        elif ch == ">":
            angle = max(0, angle - 1)
        elif ch == "," and depth == 0 and angle == 0:
            part = text[start:idx].strip()
            if part:
                parts.append(part)
            start = idx + 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _parse_canonical_sig(signature: str) -> tuple[str, list[str], bool]:
    text = _TRAILING_QUAL_RE.sub("", str(signature or "").strip()).strip()
    if not text.endswith(")"):
        return text, [], False
    depth = 0
    open_idx = -1
    for idx in range(len(text) - 1, -1, -1):
        ch = text[idx]
        if ch == ")":
            depth += 1
        elif ch == "(":
            depth -= 1
            if depth == 0:
                open_idx = idx
                break
    if open_idx < 0:
        return text, [], False
    ret = text[:open_idx].strip()
    raw_args = text[open_idx + 1 : -1].strip()
    if not raw_args or raw_args == "void":
        return ret, [], False
    parts = _split_top_level(raw_args)
    variadic = bool(parts and parts[-1] == "...")
    if variadic:
        parts = parts[:-1]
    return ret, parts, variadic


def _canonical_signature(member: Mapping[str, Any]) -> str:
    csig = str(member.get("canonical_signature") or "").strip()
    if csig:
        return csig
    raw = str(member.get("signature") or "").strip()
    name = str(member.get("name") or "").strip()
    if raw and raw.endswith(")") and "(" in raw and (not name or f"{name}(" not in raw.replace(" ", "")):
        return raw
    return ""


def _rel_file(raw_file: str, root: Path) -> str:
    text = str(raw_file or "").strip()
    if not text:
        return ""
    path = Path(text)
    if path.is_absolute():
        try:
            return path.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            return path.as_posix()
    return text.replace("\\", "/")


def _endpoint_contract_id(member: Mapping[str, Any], role: str, root: Path) -> str:
    rel = _rel_file(str(member.get("file") or ""), root)
    return "project:catalog:" + canonical_digest(
        [rel, str(member.get("usr") or ""), _canonical_signature(member), role]
    )[:24]


def _is_integer_type(type_text: str) -> bool:
    cleaned = re.sub(r"\b(?:const|volatile|restrict|register)\b", "", type_text).strip()
    if "*" in cleaned or "&" in cleaned or not cleaned:
        return False
    tokens = set(cleaned.split())
    if tokens <= {"unsigned", "signed", "short", "long", "int", "char"}:
        return True
    return bool(re.fullmatch(r"(?:u?int(?:8|16|32|64)_t|s?size_t|u?intptr_t|ptrdiff_t|id_t|pid_t)", cleaned))


def _is_char_pointer(type_text: str) -> bool:
    norm = re.sub(r"\s+", " ", type_text).strip()
    return bool(re.search(r"\bchar\s*\*$", norm) and "**" not in norm)


def _is_byte_buffer_pointer(type_text: str, *, writable: bool) -> bool:
    norm = re.sub(r"\s+", " ", type_text).strip()
    if "*" not in norm or "**" in norm:
        return False
    if writable and re.search(r"\bconst\b", norm):
        return False
    return bool(re.search(r"\b(?:void|char|unsigned char|uint8_t|int8_t|byte)\s*\*$", norm))


def _is_callback_typedef_or_field(member: Mapping[str, Any]) -> bool:
    if member.get("role") == "callback":
        return True
    sig = str(member.get("signature") or "").lstrip()
    if sig.startswith("typedef "):
        return True
    usr = str(member.get("usr") or "")
    name = str(member.get("name") or "")
    if member.get("entry_kind") == "callback" and "::" in name and usr.count("@") >= 2 and "@" + name.rsplit("::", 1)[-1] in usr:
        return True
    return False


def _is_cpp_member_method(member: Mapping[str, Any]) -> bool:
    if member.get("member_receiver"):
        return True
    name = str(member.get("name") or "")
    if "::" in name:
        return True
    return False


def _pick_lock_index(member: Mapping[str, Any], ptypes: list[str]) -> int | None:
    params = list(member.get("parameters") or [])
    for idx, ptype in enumerate(ptypes):
        pname = params[idx] if idx < len(params) else ""
        if _LOCK_HINT_RE.search(pname) or _LOCK_HINT_RE.search(ptype):
            return idx
    for idx, ptype in enumerate(ptypes):
        if "*" in ptype:
            return idx
    return 0 if ptypes else None


def _pick_wait_mutex_index(member: Mapping[str, Any], ptypes: list[str]) -> int | None:
    if len(ptypes) < 2:
        return None
    params = list(member.get("parameters") or [])
    for idx, ptype in enumerate(ptypes):
        pname = params[idx] if idx < len(params) else ""
        if _LOCK_HINT_RE.search(pname) or _LOCK_HINT_RE.search(ptype):
            return idx
    if "*" in ptypes[0] and "*" in ptypes[1]:
        return 1
    return None


def _pick_format_index(member: Mapping[str, Any], ptypes: list[str]) -> int | None:
    params = list(member.get("parameters") or [])
    for idx, ptype in enumerate(ptypes):
        pname = params[idx] if idx < len(params) else ""
        if _FMT_HINT_RE.search(pname) and _is_char_pointer(ptype):
            return idx
    char_ptrs = [idx for idx, ptype in enumerate(ptypes) if _is_char_pointer(ptype)]
    if char_ptrs:
        return char_ptrs[-1]
    return None


def _pick_copy_dest_index(ptypes: list[str]) -> int | None:
    for idx, ptype in enumerate(ptypes):
        if "*" in ptype and not re.search(r"\bconst\b", ptype):
            return idx
    return 0 if ptypes else None


def _pick_buffer_index(ptypes: list[str], *, writable: bool) -> int | None:
    for idx, ptype in enumerate(ptypes):
        if _is_byte_buffer_pointer(ptype, writable=writable):
            return idx
    for idx, ptype in enumerate(ptypes):
        if "*" in ptype and (not writable or not re.search(r"\bconst\b", ptype)):
            return idx
    return 0 if ptypes else None


def _pick_callback_index(member: Mapping[str, Any], ptypes: list[str]) -> int | None:
    params = list(member.get("parameters") or [])
    for idx, ptype in enumerate(ptypes):
        if "(*" in ptype.replace(" ", ""):
            return idx
    for idx, ptype in enumerate(ptypes):
        pname = params[idx] if idx < len(params) else ""
        if _CB_HINT_RE.search(pname) or _CB_HINT_RE.search(ptype):
            return idx
    return 0 if ptypes else None


def _pick_command_index(ptypes: list[str]) -> int | None:
    for idx, ptype in enumerate(ptypes):
        if _is_char_pointer(ptype) or re.search(r"\bchar\s*\*", ptype):
            return idx
    return 0 if ptypes else None


def _pick_object_arg_index(
    member: Mapping[str, Any], ptypes: list[str], *, domain_index: int | None, is_handle: bool
) -> int | None:
    if not ptypes:
        return None
    if len(ptypes) == 1:
        return 0 if domain_index != 0 else None
    candidates = [i for i in range(len(ptypes)) if i != domain_index]
    if not candidates:
        return None
    if len(candidates) == 1:
        return candidates[0]
    if is_handle:
        for i in candidates:
            if _is_integer_type(ptypes[i]):
                return i
    for i in candidates:
        if "*" in ptypes[i]:
            return i
    return candidates[0]


def _pick_transfer_or_hold_index(ptypes: list[str]) -> int | None:
    ptrs = [i for i, p in enumerate(ptypes) if "*" in p]
    if len(ptrs) >= 2:
        return ptrs[1]
    if ptrs:
        return ptrs[0]
    return 0 if ptypes else None


def _shared_domain_indices(
    acq: Mapping[str, Any],
    rel: Mapping[str, Any],
    acq_ptypes: list[str],
    rel_ptypes: list[str],
) -> tuple[int | None, int | None]:
    acq_idx = acq.get("domain_index")
    rel_idx = rel.get("domain_index")
    if (
        isinstance(acq_idx, int)
        and not isinstance(acq_idx, bool)
        and isinstance(rel_idx, int)
        and not isinstance(rel_idx, bool)
        and 0 <= acq_idx < len(acq_ptypes)
        and 0 <= rel_idx < len(rel_ptypes)
    ):
        return acq_idx, rel_idx
    if (
        len(acq_ptypes) >= 1
        and len(rel_ptypes) >= 2
        and "*" in acq_ptypes[0]
        and acq_ptypes[0] == rel_ptypes[0]
    ):
        return 0, 0
    return None, None


def _relation_plan(
    group: Mapping[str, Any],
    relation: Mapping[str, Any],
    members: list[Row],
    *,
    root: Path,
    manual_by_usr_role: Mapping[tuple[str, str], Row] | None = None,
) -> tuple[list[Row], list[Row], list[Row]]:
    """Return ``(compiled_specs, supported_capabilities, missing_capabilities)``."""
    category = str(group.get("category") or "")
    roles = tuple(str(r) for r in (relation.get("roles") or []))
    kind = str(relation.get("kind") or "single")
    missing: list[Row] = []
    supported: list[Row] = []
    specs: list[Row] = []

    def add_missing(code: str, label: str, *, blocking: bool, endpoint: str, detail: str) -> None:
        if any(m["code"] == code and m["endpoint"] == endpoint for m in missing):
            return
        missing.append(
            {
                "code": code,
                "label": label,
                "blocking": blocking,
                "endpoint": endpoint,
                "detail": detail,
            }
        )

    def add_supported(code: str, label: str, detail: str) -> None:
        if any(s["code"] == code for s in supported):
            return
        supported.append({"code": code, "label": label, "detail": detail})

    if kind == "cooperation":
        add_missing(
            "cooperation_summary_not_atomic",
            "协作汇总关系不能整组直接转正",
            blocking=True,
            endpoint="pair",
            detail="协作关系汇总了多个同组接口，请对其中具体的配对或单项关系分别评估并转为正式契约。",
        )

    side_names = (
        ["acquire", "release"]
        if len(members) == 2
        else (["member"] if len(members) == 1 else [f"member_{i}" for i in range(len(members))])
    )

    for side, member in zip(side_names, members):
        if member.get("entry_kind") == "macro" or member.get("macro_form"):
            add_missing(
                "macro_definition_not_promotable",
                "纯宏或复合宏缺少独立函数签名，不能直接转为函数契约",
                blocking=True,
                endpoint=side,
                detail=f"{member.get('name')} 是宏定义（{member.get('macro_form') or 'macro'}），当前正式契约需要绑定精确 C/C++ 函数实例。",
            )
            continue
        if _is_callback_typedef_or_field(member):
            add_missing(
                "callback_type_not_callable_interface",
                "回调类型或结构体字段声明不是可调用函数接口",
                blocking=True,
                endpoint=side,
                detail=f"{member.get('name')} 是类型或字段声明，不能作为可调用接口编译为执行契约。",
            )
            continue
        if _is_cpp_member_method(member):
            add_missing(
                "member_receiver_domain_binding",
                "缺少 C++ 成员对象（this）归属域绑定",
                blocking=True,
                endpoint=side,
                detail=f"{member.get('name')} 为 C++ 成员方法；可执行契约的 ObjectPath 当前仅支持 return/argument/global，尚不支持隐式 this。",
            )
        csig = _canonical_signature(member)
        if not (member.get("name") and member.get("usr") and member.get("file") and csig and member.get("builds")):
            add_missing(
                "missing_exact_native_identity",
                "缺少精确函数签名、USR 或构建实例信息",
                blocking=True,
                endpoint=side,
                detail=f"{member.get('name') or side} 缺少 canonical_signature、USR、文件路径或构建实例，无法生成可重绑定的正式契约。",
            )
        if member.get("declaration_only"):
            add_missing(
                "external_declaration_assumption",
                "仅有声明无源码实现（按外部模型生效）",
                blocking=False,
                endpoint=side,
                detail=f"{member.get('name')} 在当前仓库仅有声明，转正后以 external_model 人工假定生效。",
            )
        macro_aliases = [
            a["name"] for a in (member.get("aliases") or []) if a.get("entry_kind") == "macro"
        ]
        if macro_aliases:
            add_missing(
                "macro_entry_wrapper_binding",
                "公共宏入口通过底层函数契约生效",
                blocking=False,
                endpoint=side,
                detail=f"正式契约绑定底层函数 {member.get('name')}；经公共宏（{', '.join(macro_aliases[:3])}）调用时依赖 Clang 展开事实匹配。",
            )

    # Category & role mapping across all 10 built-in categories + custom.
    family = f"dir:{category}:{group.get('name') or relation.get('id', '')[:12]}"

    if category == "memory":
        if roles in {("allocate", "free"), ("zero", "free"), ("borrow", "return"), ("map", "unmap")} and len(members) == 2:
            acq, rel = members
            acq_ret, acq_ptypes, _ = _parse_canonical_sig(_canonical_signature(acq))
            _rel_ret, rel_ptypes, _ = _parse_canonical_sig(_canonical_signature(rel))
            dom_a, dom_r = (
                _shared_domain_indices(acq, rel, acq_ptypes, rel_ptypes)
                if roles == ("borrow", "return")
                else (None, None)
            )
            rel_idx = _pick_object_arg_index(rel, rel_ptypes, domain_index=dom_r, is_handle=False)
            if rel_idx is None:
                add_missing(
                    "release_carrier_binding",
                    "缺少释放对象参数索引",
                    blocking=True,
                    endpoint="release",
                    detail=f"{rel.get('name')} 未找到被释放对象的参数。",
                )
            else:
                acq_role = "calloc" if roles == ("zero", "free") else "allocator"
                out_idx = next((i for i, t in enumerate(acq_ptypes) if "**" in t), None) if "*" not in acq_ret else None
                if out_idx is not None:
                    acq_carrier = {"root": "argument", "index": out_idx, "phase": "post", "dereference": 1, "members": []}
                    acq_pred = compare({"kind": "return"}, "==", 0)
                else:
                    acq_carrier = {"root": "return", "phase": "post", "dereference": 0, "members": []}
                    acq_pred = compare({"kind": "return"}, "!=", None)
                rel_carrier = {"root": "argument", "index": rel_idx, "phase": "pre", "dereference": 0, "members": []}
                rel_pred = compare({"kind": "argument", "index": rel_idx}, "!=", None)
                specs = [
                    {
                        "side": "acquire",
                        "member": acq,
                        "role": acq_role,
                        "domain": "resource",
                        "carrier": acq_carrier,
                        "resource_domain": (
                            {"root": "argument", "index": dom_a, "phase": "pre", "dereference": 0, "members": []}
                            if dom_a is not None
                            else None
                        ),
                        "cases": [{"when": acq_pred, "effect": "applies"}, {"when": negate(acq_pred), "effect": "no_effect"}],
                        "protocol": {"catalog_category": category, "catalog_roles": list(roles)},
                        "family": family,
                        "pair_with_other": True,
                    },
                    {
                        "side": "release",
                        "member": rel,
                        "role": "deallocator",
                        "domain": "resource",
                        "carrier": rel_carrier,
                        "resource_domain": (
                            {"root": "argument", "index": dom_r, "phase": "pre", "dereference": 0, "members": []}
                            if dom_r is not None
                            else None
                        ),
                        "cases": [{"when": rel_pred, "effect": "applies"}, {"when": negate(rel_pred), "effect": "no_effect"}],
                        "protocol": {"catalog_category": category, "catalog_roles": list(roles)},
                        "family": family,
                        "pair_with_other": True,
                    },
                ]
                add_supported("leak_detection", "泄漏检测（未释放/未归还）", "跟踪局部获取并在退出路径检查是否遗漏释放。")
                add_supported("double_release_detection", "重复释放检测", "同一对象被重复释放或归还时产生告警。")
                add_supported("uaf_detection", "释放后使用（UAF）检测", "检测对象释放后的解引用或继续传入使用。")
                if dom_a is not None and dom_r is not None:
                    add_supported("same_domain_enforcement", "同一归属池实例约束", "通过 resource_domain 校验归还池实例一致。")
                if roles == ("borrow", "return"):
                    add_missing(
                        "pool_slot_generation_and_capacity",
                        "不建模池容量、槽位代数复用与并发锁",
                        blocking=False,
                        endpoint="pair",
                        detail="支持借出泄漏、重复归还与 UAF 检查，不建模池耗尽、槽位代数或并发锁。",
                    )
                elif roles == ("map", "unmap"):
                    add_missing(
                        "memory_mapping_bounds_and_prot",
                        "不建模页保护属性与映射长度对齐",
                        blocking=False,
                        endpoint="pair",
                        detail="支持映射泄漏与重复解除映射检查，不建模 PROT/MAP 标志位与页大小对齐。",
                    )
        elif roles == ("resize",) and len(members) == 1:
            m = members[0]
            ret, _ptypes, _ = _parse_canonical_sig(_canonical_signature(m))
            pred = compare({"kind": "return"}, "!=", None)
            specs = [
                {
                    "side": "member",
                    "member": m,
                    "role": "reallocator",
                    "domain": "resource",
                    "carrier": {"root": "return", "phase": "post", "dereference": 0, "members": []},
                    "resource_domain": None,
                    "cases": [{"when": pred, "effect": "applies"}, {"when": negate(pred), "effect": "no_effect"}],
                    "protocol": {"catalog_category": category, "catalog_roles": list(roles)},
                    "family": family,
                    "pair_with_other": False,
                }
            ]
            add_supported("realloc_misuse_detection", "扩缩容覆盖原指针检查", "检测直接覆盖原指针导致失败路径泄漏的问题。")
            add_missing(
                "single_endpoint_no_declared_pair",
                "单项扩缩容接口尚未绑定释放配对",
                blocking=False,
                endpoint="member",
                detail="单项转正可启用 realloc 误用与返回所有权追踪；如需配对释放检测请在语义文档中关联释放接口。",
            )
            if "*" not in ret:
                add_missing(
                    "acquire_carrier_binding",
                    "扩缩容接口返回值不是指针载体",
                    blocking=True,
                    endpoint="member",
                    detail="reallocator 契约默认需要返回新缓冲区指针。",
                )
        elif "reset" in roles:
            add_missing(
                "bulk_domain_reclamation_consumer",
                "缺少整池/Arena 批量回收静态消费器",
                blocking=True,
                endpoint="release" if len(members) == 2 else "member",
                detail="当前资源状态机仅跟踪单对象释放，不能将整池 reset 建模为域内全部借出对象的统一释放。",
            )
        else:
            add_missing(
                "unpaired_lifecycle_endpoint",
                "仅识别到生命周期单端，缺少配对接口",
                blocking=True,
                endpoint="pair",
                detail="单端申请或释放缺少配对目标，请核对配对关系或在手工原语中显式声明 pairs。",
            )

    elif category == "objects":
        if roles == ("create", "destroy") and len(members) == 2:
            acq, rel = members
            acq_ret, acq_ptypes, _ = _parse_canonical_sig(_canonical_signature(acq))
            _rel_ret, rel_ptypes, _ = _parse_canonical_sig(_canonical_signature(rel))
            rel_idx = _pick_object_arg_index(rel, rel_ptypes, domain_index=None, is_handle=False)
            if rel_idx is None:
                add_missing("release_carrier_binding", "缺少销毁对象参数索引", blocking=True, endpoint="release", detail="销毁接口缺少对象参数。")
            else:
                out_idx = next((i for i, t in enumerate(acq_ptypes) if "**" in t), None) if "*" not in acq_ret else None
                if out_idx is not None:
                    acq_carrier = {"root": "argument", "index": out_idx, "phase": "post", "dereference": 1, "members": []}
                    acq_pred = compare({"kind": "return"}, "==", 0)
                else:
                    acq_carrier = {"root": "return", "phase": "post", "dereference": 0, "members": []}
                    acq_pred = compare({"kind": "return"}, "!=", None)
                rel_pred = compare({"kind": "argument", "index": rel_idx}, "!=", None)
                specs = [
                    {
                        "side": "acquire",
                        "member": acq,
                        "role": "allocator",
                        "domain": "resource",
                        "carrier": acq_carrier,
                        "resource_domain": None,
                        "cases": [{"when": acq_pred, "effect": "applies"}, {"when": negate(acq_pred), "effect": "no_effect"}],
                        "protocol": {"catalog_category": category, "catalog_roles": list(roles)},
                        "family": family,
                        "pair_with_other": True,
                    },
                    {
                        "side": "release",
                        "member": rel,
                        "role": "deallocator",
                        "domain": "resource",
                        "carrier": {"root": "argument", "index": rel_idx, "phase": "pre", "dereference": 0, "members": []},
                        "resource_domain": None,
                        "cases": [{"when": rel_pred, "effect": "applies"}, {"when": negate(rel_pred), "effect": "no_effect"}],
                        "protocol": {"catalog_category": category, "catalog_roles": list(roles)},
                        "family": family,
                        "pair_with_other": True,
                    },
                ]
                add_supported("leak_detection", "对象创建未销毁泄漏检测", "检查创建的对象在退出路径是否被配对销毁。")
                add_supported("double_release_detection", "重复销毁检测", "检测同一对象被重复销毁。")
                add_supported("uaf_detection", "销毁后使用（UAF）检测", "检测对象销毁后被继续解引用或传入。")
        elif roles == ("transfer",) and len(members) == 1:
            m = members[0]
            _ret, ptypes, _ = _parse_canonical_sig(_canonical_signature(m))
            idx = _pick_transfer_or_hold_index(ptypes)
            if idx is None:
                add_missing("release_carrier_binding", "缺少被移交对象参数索引", blocking=True, endpoint="member", detail="所有权移交接口需要目标对象参数。")
            else:
                pred = compare({"kind": "argument", "index": idx}, "!=", None)
                specs = [
                    {
                        "side": "member",
                        "member": m,
                        "role": "ownership_transfer",
                        "domain": "resource",
                        "carrier": {"root": "argument", "index": idx, "phase": "pre", "dereference": 0, "members": []},
                        "resource_domain": None,
                        "cases": [{"when": pred, "effect": "applies"}, {"when": negate(pred), "effect": "no_effect"}],
                        "protocol": {"catalog_category": category, "catalog_roles": list(roles)},
                        "family": family,
                        "pair_with_other": False,
                    }
                ]
                add_supported("ownership_transfer_tracking", "所有权移交追踪", "识别所有权转移，避免移交后的误报泄漏并检查未判空移交丢失。")
                add_missing("ownership_transfer_carrier_review", "请核对移交对象参数索引与失败回退语义", blocking=False, endpoint="member", detail=f"默认绑定参数 arg[{idx}]；若失败时不消费所有权，请在语义文档中补充返回条件。")
        elif roles == ("hold",) and len(members) == 1:
            m = members[0]
            _ret, ptypes, _ = _parse_canonical_sig(_canonical_signature(m))
            idx = _pick_transfer_or_hold_index(ptypes)
            if idx is None:
                add_missing("release_carrier_binding", "缺少被留存对象参数索引", blocking=True, endpoint="member", detail="引用留存接口需要目标对象参数。")
            else:
                pred = compare({"kind": "argument", "index": idx}, "!=", None)
                specs = [
                    {
                        "side": "member",
                        "member": m,
                        "role": "reference_retention",
                        "domain": "resource",
                        "carrier": {"root": "argument", "index": idx, "phase": "pre", "dereference": 0, "members": []},
                        "resource_domain": None,
                        "cases": [{"when": pred, "effect": "applies"}, {"when": negate(pred), "effect": "no_effect"}],
                        "protocol": {"catalog_category": category, "catalog_roles": list(roles)},
                        "family": family,
                        "pair_with_other": False,
                    }
                ]
                add_supported("reference_retention_tracking", "引用留存槽位追踪", "在生命周期路径与留存槽位规则中跟踪被留存的引用。")
                add_missing("reference_retention_slot_review", "请核对留存对象参数索引", blocking=False, endpoint="member", detail=f"默认绑定参数 arg[{idx}]，未建模槽位覆盖时的旧值析构。")
        elif any(r in {"retain", "drop", "count", "borrow_ref"} for r in roles):
            add_missing(
                "custom_refcount_protocol_consumer",
                "缺少通用自研引用计数（retain/drop/borrow_ref）静态消费器",
                blocking=True,
                endpoint="pair",
                detail="当前引用计数核验依赖固定结构字段自动发现，尚无通用自研引用增减与借用计数契约角色。",
            )
        else:
            add_missing("unpaired_lifecycle_endpoint", "仅识别到对象生命周期单端", blocking=True, endpoint="pair", detail="缺少配对的创建或销毁接口。")

    elif category == "handles":
        if roles == ("open", "close") and len(members) == 2:
            acq, rel = members
            acq_ret, acq_ptypes, _ = _parse_canonical_sig(_canonical_signature(acq))
            rel_ret, rel_ptypes, _ = _parse_canonical_sig(_canonical_signature(rel))
            is_int_handle = _is_integer_type(acq_ret)
            dom_a, dom_r = _shared_domain_indices(acq, rel, acq_ptypes, rel_ptypes)
            rel_idx = _pick_object_arg_index(rel, rel_ptypes, domain_index=dom_r, is_handle=is_int_handle)
            if rel_idx is None:
                add_missing("release_carrier_binding", "缺少关闭句柄参数索引", blocking=True, endpoint="release", detail="关闭接口缺少句柄参数。")
            else:
                if is_int_handle:
                    unsigned_ret = bool(_UNSIGNED_RE.search(acq_ret))
                    hv_kind = "nonzero" if unsigned_ret else "nonnegative"
                    invalid_val = 0 if unsigned_ret else -1
                    close_on_error = "consumes" if rel_ret == "void" else "unknown"
                    acq_pred = compare({"kind": "return"}, "!=" if unsigned_ret else ">=", 0)
                    rel_pred = compare({"kind": "argument", "index": rel_idx}, "!=" if unsigned_ret else ">=", 0)
                    proto = {
                        "catalog_category": category,
                        "catalog_roles": list(roles),
                        "handle_validity": {
                            "kind": hv_kind,
                            "invalid_value": invalid_val,
                            "close_on_error": close_on_error,
                        },
                    }
                    add_supported("handle_validity_guard", "整数句柄有效性失败路径识别", "自动过滤无效句柄返回分支并校验关闭参数。")
                    if close_on_error != "consumes":
                        add_missing("handle_close_error_semantics", "不建模关闭返回错误时的句柄残留重试", blocking=False, endpoint="release", detail="常规关闭按消费句柄处理。")
                else:
                    acq_pred = compare({"kind": "return"}, "!=", None)
                    rel_pred = compare({"kind": "argument", "index": rel_idx}, "!=", None)
                    proto = {"catalog_category": category, "catalog_roles": list(roles)}
                specs = [
                    {
                        "side": "acquire",
                        "member": acq,
                        "role": "io_acquire",
                        "domain": "handle",
                        "carrier": {"root": "return", "phase": "post", "dereference": 0, "members": []},
                        "resource_domain": (
                            {"root": "argument", "index": dom_a, "phase": "pre", "dereference": 0, "members": []}
                            if dom_a is not None
                            else None
                        ),
                        "cases": [{"when": acq_pred, "effect": "applies"}, {"when": negate(acq_pred), "effect": "no_effect"}],
                        "protocol": deepcopy(proto),
                        "family": family,
                        "pair_with_other": True,
                    },
                    {
                        "side": "release",
                        "member": rel,
                        "role": "io_release",
                        "domain": "handle",
                        "carrier": {"root": "argument", "index": rel_idx, "phase": "pre", "dereference": 0, "members": []},
                        "resource_domain": (
                            {"root": "argument", "index": dom_r, "phase": "pre", "dereference": 0, "members": []}
                            if dom_r is not None
                            else None
                        ),
                        "cases": [{"when": rel_pred, "effect": "applies"}, {"when": negate(rel_pred), "effect": "no_effect"}],
                        "protocol": deepcopy(proto),
                        "family": family,
                        "pair_with_other": True,
                    },
                ]
                add_supported("leak_detection", "句柄/系统资源泄漏检测", "检测文件、目录、动态库或自研句柄未关闭退出。")
                add_supported("double_release_detection", "重复关闭检测", "检测同一句柄被重复关闭。")
                add_missing("handle_table_slot_state_and_dup", "不建模句柄表槽位复用与 dup 共享", blocking=False, endpoint="pair", detail="支持泄漏、重复关闭与失败分支过滤，不建模底层槽位复用代数或 dup 共享。")
        elif roles == ("lookup",):
            add_missing("read_only_query_no_lifecycle_effect", "只读查找或有效性检查不产生资源义务", blocking=True, endpoint="member", detail="查找/检查接口不获取也不释放句柄，无需作为生命周期契约执行。")
        else:
            add_missing("unpaired_lifecycle_endpoint", "仅识别到句柄生命周期单端", blocking=True, endpoint="pair", detail="缺少配对的打开或关闭接口。")

    elif category == "locks":
        if roles in {
            ("lock", "unlock"),
            ("read_lock", "read_unlock"),
            ("read_lock", "unlock"),
            ("write_lock", "write_unlock"),
            ("write_lock", "unlock"),
            ("try", "unlock"),
        } and len(members) == 2:
            acq, rel = members
            acq_ret, acq_ptypes, _ = _parse_canonical_sig(_canonical_signature(acq))
            _rel_ret, rel_ptypes, _ = _parse_canonical_sig(_canonical_signature(rel))
            acq_idx = _pick_lock_index(acq, acq_ptypes)
            rel_idx = _pick_lock_index(rel, rel_ptypes)
            if acq_idx is None:
                add_missing("acquire_carrier_binding", "缺少加锁对象参数索引", blocking=True, endpoint="acquire", detail="加锁接口缺少锁对象参数。")
            if rel_idx is None:
                add_missing("release_carrier_binding", "缺少解锁对象参数索引", blocking=True, endpoint="release", detail="解锁接口缺少锁对象参数。")
            if acq_idx is not None and rel_idx is not None:
                lock_mode = "shared" if roles[0] == "read_lock" else "exclusive"
                if roles[0] == "try":
                    bool_ret = acq_ret in {"_Bool", "bool"} or bool(_UNSIGNED_RE.search(acq_ret))
                    acq_pred = compare({"kind": "return"}, "!=" if bool_ret else "==", 0)
                    acq_cases = [{"when": acq_pred, "effect": "applies"}, {"when": negate(acq_pred), "effect": "no_effect"}]
                    add_missing("trylock_return_convention", "尝试加锁按默认返回值约定编译（请核对成功码）", blocking=False, endpoint="acquire", detail="bool/无符号返回按 != 0 成功，有符号 int 按 == 0 成功；如项目约定相反请手工调整 cases。")
                else:
                    acq_pred = compare({"kind": "argument", "index": acq_idx}, "!=", None)
                    acq_cases = [{"when": acq_pred, "effect": "applies"}, {"when": negate(acq_pred), "effect": "no_effect"}]
                rel_pred = compare({"kind": "argument", "index": rel_idx}, "!=", None)
                specs = [
                    {
                        "side": "acquire",
                        "member": acq,
                        "role": "lock",
                        "domain": "lock",
                        "carrier": {"root": "argument", "index": acq_idx, "phase": "pre", "dereference": 0, "members": []},
                        "resource_domain": None,
                        "cases": acq_cases,
                        "protocol": {"catalog_category": category, "catalog_roles": list(roles), "lock_mode": lock_mode},
                        "family": family,
                        "pair_with_other": True,
                    },
                    {
                        "side": "release",
                        "member": rel,
                        "role": "unlock",
                        "domain": "lock",
                        "carrier": {"root": "argument", "index": rel_idx, "phase": "pre", "dereference": 0, "members": []},
                        "resource_domain": None,
                        "cases": [{"when": rel_pred, "effect": "applies"}, {"when": negate(rel_pred), "effect": "no_effect"}],
                        "protocol": {"catalog_category": category, "catalog_roles": list(roles)},
                        "family": family,
                        "pair_with_other": True,
                    },
                ]
                add_supported("lock_leak_detection", "持锁退出/遗漏解锁检测", "锁状态机跟踪加锁并在退出路径检查未解锁返回。")
                add_supported("unmatched_unlock_detection", "无匹配解锁检测", "检测未持锁即调用解锁的路径。")
                if lock_mode == "exclusive":
                    add_supported("exclusive_lock_shared_access_guard", "排他锁共享访问保护", "在共享状态访问分析中识别排他锁保护区间。")
                else:
                    add_missing("shared_lock_concurrency_boundary", "共享读锁不排斥并发写竞争", blocking=False, endpoint="pair", detail="读锁支持遗漏解锁与无匹配解锁检测，但在共享访问规则中不作为排他写保护。")
        elif roles == ("init", "destroy") and len(members) == 2:
            init_m, dest_m = members
            _, init_ptypes, _ = _parse_canonical_sig(_canonical_signature(init_m))
            _, dest_ptypes, _ = _parse_canonical_sig(_canonical_signature(dest_m))
            i_idx = _pick_lock_index(init_m, init_ptypes)
            d_idx = _pick_lock_index(dest_m, dest_ptypes)
            if i_idx is None or d_idx is None:
                add_missing("acquire_carrier_binding", "缺少锁对象参数索引", blocking=True, endpoint="pair", detail="锁初始化或销毁接口缺少锁对象参数。")
            else:
                specs = [
                    {
                        "side": "acquire",
                        "member": init_m,
                        "role": "lock_init",
                        "domain": "lock",
                        "carrier": {"root": "argument", "index": i_idx, "phase": "pre", "dereference": 0, "members": []},
                        "resource_domain": None,
                        "cases": [{"when": {"op": "true"}, "effect": "applies"}],
                        "protocol": {"catalog_category": category, "catalog_roles": list(roles)},
                        "family": family,
                        "pair_with_other": True,
                    },
                    {
                        "side": "release",
                        "member": dest_m,
                        "role": "lock_destroy",
                        "domain": "lock",
                        "carrier": {"root": "argument", "index": d_idx, "phase": "pre", "dereference": 0, "members": []},
                        "resource_domain": None,
                        "cases": [{"when": {"op": "true"}, "effect": "applies"}],
                        "protocol": {"catalog_category": category, "catalog_roles": list(roles)},
                        "family": family,
                        "pair_with_other": True,
                    },
                ]
                add_supported("shared_access_prefix_interrupt", "共享访问持锁前缀重置", "锁初始化/销毁会重置共享访问分析中的持锁前缀。")
                add_missing("lock_init_destroy_lifecycle_boundary", "不建模自定义锁初始化前使用与重复销毁", blocking=False, endpoint="pair", detail="当前消费器主要用于打断陈旧持锁前缀，未建立自定义锁初始化/销毁生命周期状态机。")
        elif roles == ("state",) and len(members) == 1:
            m = members[0]
            _, ptypes, _ = _parse_canonical_sig(_canonical_signature(m))
            idx = _pick_lock_index(m, ptypes)
            if idx is None:
                add_missing("acquire_carrier_binding", "缺少锁对象参数索引", blocking=True, endpoint="member", detail="锁状态接口缺少锁对象参数。")
            else:
                specs = [
                    {
                        "side": "member",
                        "member": m,
                        "role": "lock_state",
                        "domain": "lock",
                        "carrier": {"root": "argument", "index": idx, "phase": "pre", "dereference": 0, "members": []},
                        "resource_domain": None,
                        "cases": [{"when": {"op": "true"}, "effect": "applies"}],
                        "protocol": {"catalog_category": category, "catalog_roles": list(roles)},
                        "family": family,
                        "pair_with_other": False,
                    }
                ]
                add_supported("shared_access_prefix_interrupt", "锁状态检查与前缀隔离", "标记为锁状态接口而不错误授予持锁权限。")
                add_missing("lock_state_diagnostic_only", "仅隔离持锁前缀，不构成锁生命周期检查", blocking=False, endpoint="member", detail="锁状态查询/修复不授予持锁保护。")
        elif "guard" in roles:
            add_missing("scoped_lock_guard_consumer", "缺少作用域锁守卫静态消费器", blocking=True, endpoint="pair", detail="作用域锁守卫（如 for 宏或 RAII 守卫）尚无独立静态角色消费器。")
        else:
            add_missing("unpaired_lifecycle_endpoint", "仅识别到锁操作单端", blocking=True, endpoint="pair", detail="缺少配对的加锁或解锁接口。")

    elif category == "sync":
        cond_named = bool(_COND_HINT_RE.search(f"{group.get('name', '')} {relation.get('title', '')}"))
        if roles in {("wait", "notify"), ("try_wait", "notify"), ("timed", "notify")} and len(members) == 2:
            wait_m, notify_m = members
            _, wait_ptypes, _ = _parse_canonical_sig(_canonical_signature(wait_m))
            _, notify_ptypes, _ = _parse_canonical_sig(_canonical_signature(notify_m))
            mtx_idx = _pick_wait_mutex_index(wait_m, wait_ptypes)
            if mtx_idx is None:
                add_missing(
                    "custom_sync_semaphore_or_event_consumer",
                    "缺少自定义信号量、事件或屏障静态消费器",
                    blocking=True,
                    endpoint="pair",
                    detail="等待接口未携带配对互斥锁参数（如信号量/事件/屏障），当前引擎尚无通用跨线程计数/唤醒状态机。",
                )
            else:
                cond_idx = 0 if notify_ptypes else None
                if cond_idx is None:
                    add_missing("release_carrier_binding", "缺少条件变量参数索引", blocking=True, endpoint="release", detail="通知接口缺少同步对象参数。")
                else:
                    specs = [
                        {
                            "side": "acquire",
                            "member": wait_m,
                            "role": "lock_wait",
                            "domain": "lock",
                            "carrier": {"root": "argument", "index": mtx_idx, "phase": "pre", "dereference": 0, "members": []},
                            "resource_domain": None,
                            "cases": [{"when": {"op": "true"}, "effect": "applies"}],
                            "protocol": {"catalog_category": category, "catalog_roles": list(roles)},
                            "family": family,
                            "pair_with_other": False,
                        },
                        {
                            "side": "release",
                            "member": notify_m,
                            "role": "condition_signal",
                            "domain": "lock",
                            "carrier": {"root": "argument", "index": cond_idx, "phase": "pre", "dereference": 0, "members": []},
                            "resource_domain": None,
                            "cases": [{"when": {"op": "true"}, "effect": "applies"}],
                            "protocol": {"catalog_category": category, "catalog_roles": list(roles)},
                            "family": family,
                            "pair_with_other": False,
                        },
                    ]
                    add_supported("lock_wait_interrupt", "条件等待释锁中断识别", "在共享访问分析中识别 wait 释放互斥锁并打断持锁保护前缀。")
                    add_missing(
                        "custom_sync_wake_and_semaphore_consumer",
                        "跨线程条件唤醒与队列交错当前仅对标准 pthread_cond_* 生效",
                        blocking=False,
                        endpoint="pair",
                        detail="wait 端已接入共享访问锁中断；自定义条件的跨线程丢唤醒/超时协议尚未接入通用异步状态机。",
                    )
        elif roles == ("init", "destroy") and len(members) == 2 and cond_named:
            init_m, dest_m = members
            _, init_ptypes, _ = _parse_canonical_sig(_canonical_signature(init_m))
            _, dest_ptypes, _ = _parse_canonical_sig(_canonical_signature(dest_m))
            if not init_ptypes or not dest_ptypes:
                add_missing("acquire_carrier_binding", "缺少条件变量参数索引", blocking=True, endpoint="pair", detail="初始化或销毁接口缺少对象参数。")
            else:
                specs = [
                    {
                        "side": "acquire",
                        "member": init_m,
                        "role": "condition_init",
                        "domain": "lock",
                        "carrier": {"root": "argument", "index": 0, "phase": "pre", "dereference": 0, "members": []},
                        "resource_domain": None,
                        "cases": [{"when": {"op": "true"}, "effect": "applies"}],
                        "protocol": {"catalog_category": category, "catalog_roles": list(roles)},
                        "family": family,
                        "pair_with_other": True,
                    },
                    {
                        "side": "release",
                        "member": dest_m,
                        "role": "condition_destroy",
                        "domain": "lock",
                        "carrier": {"root": "argument", "index": 0, "phase": "pre", "dereference": 0, "members": []},
                        "resource_domain": None,
                        "cases": [{"when": {"op": "true"}, "effect": "applies"}],
                        "protocol": {"catalog_category": category, "catalog_roles": list(roles)},
                        "family": family,
                        "pair_with_other": True,
                    },
                ]
                add_supported("condition_lifecycle_contract", "条件变量初始化/销毁契约登记", "写入正式契约供共享访问与后续同步规则复用。")
                add_missing("custom_sync_wake_and_semaphore_consumer", "跨线程唤醒与信号量计数尚未接入通用异步状态机", blocking=False, endpoint="pair", detail="仅完成契约建模，非 pthread 异步唤醒队列分析暂不支持。")
        elif roles in {("wait",), ("timed",), ("try_wait",)} and len(members) == 1:
            m = members[0]
            _, ptypes, _ = _parse_canonical_sig(_canonical_signature(m))
            mtx_idx = _pick_wait_mutex_index(m, ptypes)
            if mtx_idx is None:
                add_missing("custom_sync_semaphore_or_event_consumer", "缺少自定义信号量、事件或屏障静态消费器", blocking=True, endpoint="member", detail="未识别到配对互斥锁参数，当前引擎无通用信号量/事件/屏障等待消费器。")
            else:
                specs = [
                    {
                        "side": "member",
                        "member": m,
                        "role": "lock_wait",
                        "domain": "lock",
                        "carrier": {"root": "argument", "index": mtx_idx, "phase": "pre", "dereference": 0, "members": []},
                        "resource_domain": None,
                        "cases": [{"when": {"op": "true"}, "effect": "applies"}],
                        "protocol": {"catalog_category": category, "catalog_roles": list(roles)},
                        "family": family,
                        "pair_with_other": False,
                    }
                ]
                add_supported("lock_wait_interrupt", "条件等待释锁中断识别", "打断共享访问分析中的陈旧持锁前缀。")
                add_missing("custom_sync_wake_and_semaphore_consumer", "跨线程条件唤醒协议当前仅对标准 pthread_cond_* 生效", blocking=False, endpoint="member", detail="wait 端已接入共享访问锁中断。")
        elif roles == ("state",):
            add_missing("read_only_query_no_lifecycle_effect", "只读同步状态查询不产生生命周期效果", blocking=True, endpoint="member", detail="状态查询接口不会获取或释放锁与同步对象。")
        else:
            add_missing("custom_sync_semaphore_or_event_consumer", "缺少自定义信号量、事件、屏障及跨线程唤醒静态消费器", blocking=True, endpoint="pair", detail="当前引擎仅对含互斥锁参数的条件等待（lock_wait）及标准 pthread 条件变量提供静态消费。")

    elif category == "threads":
        if roles in {("start", "join"), ("start", "detach")} and len(members) == 2:
            acq, rel = members
            acq_ret, acq_ptypes, _ = _parse_canonical_sig(_canonical_signature(acq))
            _rel_ret, rel_ptypes, _ = _parse_canonical_sig(_canonical_signature(rel))
            if not rel_ptypes:
                add_missing("release_carrier_binding", "缺少线程句柄释放参数", blocking=True, endpoint="release", detail="等待/分离接口缺少线程句柄参数。")
            else:
                returns_handle = "*" in acq_ret or (_is_integer_type(acq_ret) and (not acq_ptypes or "*" not in acq_ptypes[0]))
                if returns_handle:
                    acq_carrier = {"root": "return", "phase": "post", "dereference": 0, "members": []}
                    acq_pred = compare({"kind": "return"}, "!=", None) if "*" in acq_ret else compare({"kind": "return"}, ">=", 0)
                    acq_cases = [{"when": acq_pred, "effect": "applies"}, {"when": negate(acq_pred), "effect": "no_effect"}]
                elif acq_ptypes and "*" in acq_ptypes[0]:
                    acq_carrier = {"root": "argument", "index": 0, "phase": "post", "dereference": 1, "members": []}
                    if acq_ret == "void":
                        acq_cases = [{"when": {"op": "true"}, "effect": "applies"}]
                    else:
                        acq_pred = compare({"kind": "return"}, "==", 0)
                        acq_cases = [{"when": acq_pred, "effect": "applies"}, {"when": negate(acq_pred), "effect": "no_effect"}]
                else:
                    acq_carrier = None
                    acq_cases = []
                if acq_carrier is None:
                    add_missing("acquire_carrier_binding", "缺少线程句柄获取载体", blocking=True, endpoint="acquire", detail="未识别到返回线程句柄或输出参数线程句柄。")
                else:
                    rel_is_ptr = "*" in rel_ptypes[0]
                    rel_cases = (
                        [
                            {"when": compare({"kind": "argument", "index": 0}, "!=", None), "effect": "applies"},
                            {"when": compare({"kind": "argument", "index": 0}, "==", None), "effect": "no_effect"},
                        ]
                        if rel_is_ptr
                        else [{"when": {"op": "true"}, "effect": "applies"}]
                    )
                    specs = [
                        {
                            "side": "acquire",
                            "member": acq,
                            "role": "thread_create",
                            "domain": "process",
                            "carrier": acq_carrier,
                            "resource_domain": None,
                            "cases": acq_cases,
                            "protocol": {"catalog_category": category, "catalog_roles": list(roles)},
                            "family": family,
                            "pair_with_other": True,
                        },
                        {
                            "side": "release",
                            "member": rel,
                            "role": "thread_release",
                            "domain": "process",
                            "carrier": {"root": "argument", "index": 0, "phase": "pre", "dereference": 0, "members": []},
                            "resource_domain": None,
                            "cases": rel_cases,
                            "protocol": {"catalog_category": category, "catalog_roles": list(roles)},
                            "family": family,
                            "pair_with_other": True,
                        },
                    ]
                    add_supported("thread_handle_leak_detection", "线程句柄泄漏检测（未 join/detach）", "跟踪自定义线程创建并在退出路径检查是否遗漏 join 或 detach。")
                    add_supported("double_thread_release_detection", "重复 join/detach 检测", "检测同一线程句柄被重复等待或分离。")
                    add_missing("custom_thread_async_interleaving_consumer", "工作线程体跨线程竞争与取消点交错当前仅支持标准 pthread_*", blocking=False, endpoint="pair", detail="已接入自定义线程句柄泄漏与重复 join/detach 检查；异步队列交错仍限于标准 pthread。")
        elif any(r in {"dispatch", "test"} for r in roles):
            add_missing("task_scheduler_async_consumer", "缺少自定义任务调度与轮询静态消费器", blocking=True, endpoint="pair", detail="线程池/任务分发与异步轮询尚无通用静态状态机消费器。")
        elif "cancel" in roles:
            add_missing("thread_cancellation_consumer", "缺少自定义线程取消静态消费器", blocking=True, endpoint="member", detail="线程取消点与清理栈分析当前仅支持标准 pthread_cancel。")
        elif "tls" in roles:
            add_missing("tls_lifecycle_consumer", "缺少线程局部存储（TLS）生命周期静态消费器", blocking=True, endpoint="member", detail="TLS 键创建、读写与析构回调尚无静态规则消费器。")
        elif "identity" in roles:
            add_missing("read_only_query_no_lifecycle_effect", "只读线程标识/信息查询不产生生命周期效果", blocking=True, endpoint="member", detail="线程 ID/名称查询无需转为生命周期契约。")
        else:
            add_missing("unpaired_lifecycle_endpoint", "仅识别到线程生命周期单端", blocking=True, endpoint="pair", detail="缺少配对的线程启动与等待/分离接口。")

    elif category == "callbacks":
        if roles == ("register",) and len(members) == 1:
            m = members[0]
            _, ptypes, _ = _parse_canonical_sig(_canonical_signature(m))
            cb_idx = _pick_callback_index(m, ptypes)
            if cb_idx is None:
                add_missing("acquire_carrier_binding", "缺少回调函数参数索引", blocking=True, endpoint="member", detail="回调注册接口缺少函数指针或上下文参数。")
            else:
                specs = [
                    {
                        "side": "member",
                        "member": m,
                        "role": "callback_register",
                        "domain": "callback",
                        "carrier": {"root": "argument", "index": cb_idx, "phase": "pre", "dereference": 0, "members": []},
                        "resource_domain": None,
                        "cases": [{"when": {"op": "true"}, "effect": "applies"}],
                        "protocol": {"catalog_category": category, "catalog_roles": list(roles)},
                        "family": family,
                        "pair_with_other": False,
                    }
                ]
                add_supported("callback_registration_tracking", "回调注册点追踪", "在协议所有权与异步规则中识别自定义回调注册点。")
                add_missing("callback_lifetime_boundary", "不追踪回调注销状态与回调体内部异步生命周期", blocking=False, endpoint="member", detail=f"默认绑定回调参数 arg[{cb_idx}]；未建模注销后悬空回调检查。")
        elif roles == ("register", "unregister"):
            add_missing("callback_unregister_consumer", "缺少配对的回调注销（unregister）静态消费器", blocking=True, endpoint="release", detail="当前引擎支持单端 callback_register，但尚无配对注销状态机；如需仅标记注册点可在手工原语中声明 callback_register。")
        elif any(r in {"produce", "consume"} for r in roles):
            add_missing("async_queue_protocol_consumer", "缺少自定义异步队列/通道生产消费静态消费器", blocking=True, endpoint="pair", detail="无锁/SPSC/MPSC 队列的入队出队对象所有权交接尚无通用静态消费器。")
        elif any(r in {"yield", "resume"} for r in roles):
            add_missing("coroutine_context_switch_consumer", "缺少协程/纤程挂起与恢复静态消费器", blocking=True, endpoint="pair", detail="协程/纤程上下文切换状态机尚未接入静态检测引擎。")
        elif "callback" in roles:
            add_missing("callback_type_not_callable_interface", "回调类型定义不是可调用函数接口", blocking=True, endpoint="member", detail="函数指针类型或字段声明不能转为调用契约。")
        else:
            add_missing("callback_unregister_and_subscription_consumer", "缺少回调注销、替换与订阅退订静态消费器", blocking=True, endpoint="pair", detail="当前引擎尚未实现订阅/退订及回调替换的静态状态机。")

    elif category == "data":
        if roles == ("copy",) and len(members) == 1:
            m = members[0]
            _, ptypes, _ = _parse_canonical_sig(_canonical_signature(m))
            idx = _pick_copy_dest_index(ptypes)
            if idx is None:
                add_missing("acquire_carrier_binding", "缺少目标缓冲区参数索引", blocking=True, endpoint="member", detail="拷贝接口缺少缓冲区参数。")
            else:
                specs = [
                    {
                        "side": "member",
                        "member": m,
                        "role": "copy",
                        "domain": "copy",
                        "carrier": {"root": "argument", "index": idx, "phase": "pre", "dereference": 0, "members": []},
                        "resource_domain": None,
                        "cases": [{"when": {"op": "true"}, "effect": "applies"}],
                        "protocol": {"catalog_category": category, "catalog_roles": list(roles)},
                        "family": family,
                        "pair_with_other": False,
                    }
                ]
                add_supported("buffer_copy_bounds_tracking", "缓冲区拷贝与越界检查", "接入 memory_bounds_integer 与 Clang CFG 拷贝汇点。")
                add_missing("data_carrier_index_review", "请核对目标缓冲区参数索引与长度边界约定", blocking=False, endpoint="member", detail=f"默认绑定目标缓冲区参数 arg[{idx}]。")
        elif roles == ("format",) and len(members) == 1:
            m = members[0]
            _, ptypes, _ = _parse_canonical_sig(_canonical_signature(m))
            idx = _pick_format_index(m, ptypes)
            if idx is None:
                add_missing("acquire_carrier_binding", "缺少格式字符串参数索引", blocking=True, endpoint="member", detail="未找到 char * 格式字符串参数。")
            else:
                specs = [
                    {
                        "side": "member",
                        "member": m,
                        "role": "format_sink",
                        "domain": "taint",
                        "carrier": {"root": "argument", "index": idx, "phase": "pre", "dereference": 0, "members": []},
                        "resource_domain": None,
                        "cases": [{"when": {"op": "true"}, "effect": "applies"}],
                        "protocol": {"catalog_category": category, "catalog_roles": list(roles)},
                        "family": family,
                        "pair_with_other": False,
                    }
                ]
                add_supported("format_string_injection_detection", "非字面量格式串注入检测", "在 Clang CFG 中检测传入非字面量格式串的调用点。")
                add_missing("format_arg_index_review", "请核对格式字符串参数索引", blocking=False, endpoint="member", detail=f"默认绑定格式串参数 arg[{idx}]。")
        elif roles in {("read",), ("write",), ("read", "write")}:
            entries_to_build = list(zip(side_names, roles, members))
            for side, rname, m in entries_to_build:
                _, ptypes, _ = _parse_canonical_sig(_canonical_signature(m))
                is_read = rname == "read"
                idx = _pick_buffer_index(ptypes, writable=is_read)
                if idx is None:
                    add_missing("acquire_carrier_binding", "缺少数据缓冲区参数索引", blocking=True, endpoint=side, detail=f"{m.get('name')} 缺少缓冲区参数。")
                    continue
                specs.append(
                    {
                        "side": side,
                        "member": m,
                        "role": "recv_source" if is_read else "send_sink",
                        "domain": "taint",
                        "carrier": {"root": "argument", "index": idx, "phase": "post" if is_read else "pre", "dereference": 0, "members": []},
                        "resource_domain": None,
                        "cases": [{"when": {"op": "true"}, "effect": "applies"}],
                        "protocol": {"catalog_category": category, "catalog_roles": list(roles)},
                        "family": family,
                        "pair_with_other": False,
                    }
                )
            if "read" in roles:
                add_supported("recv_source_taint_tracking", "外部输入/读取源点污点追踪", "将读取缓冲区标记为外部数据来源。")
            if "write" in roles:
                add_supported("send_sink_tracking", "发送/写出汇点分析", "将写出缓冲区标记为数据发送汇点。")
            add_missing("data_carrier_index_review", "请核对读写缓冲区参数索引", blocking=False, endpoint="pair" if len(members) > 1 else "member", detail="按常见签名推导缓冲区参数索引，如与项目实际顺序不同请在语义文档中调整。")
        else:
            add_missing("data_transform_protocol_consumer", "缺少字符串辅助、解析转换与序列化通用静态消费器", blocking=True, endpoint="pair", detail="普通字符串工具、解析转换与序列化接口暂无通用静态缺陷规则。")

    elif category == "system":
        if roles == ("spawn",) and len(members) == 1:
            m = members[0]
            _, ptypes, _ = _parse_canonical_sig(_canonical_signature(m))
            idx = _pick_command_index(ptypes)
            if idx is None:
                add_missing("acquire_carrier_binding", "缺少命令字符串参数索引", blocking=True, endpoint="member", detail="未找到命令字符串参数。")
            else:
                specs = [
                    {
                        "side": "member",
                        "member": m,
                        "role": "command_sink",
                        "domain": "process",
                        "carrier": {"root": "argument", "index": idx, "phase": "pre", "dereference": 0, "members": []},
                        "resource_domain": None,
                        "cases": [{"when": {"op": "true"}, "effect": "applies"}],
                        "protocol": {"catalog_category": category, "catalog_roles": list(roles)},
                        "family": family,
                        "pair_with_other": False,
                    }
                ]
                add_supported("command_injection_detection", "非字面量命令执行注入检测", "在 Clang CFG 中检测传入非字面量命令文本的调用点。")
                add_missing("command_arg_index_review", "请核对命令参数索引", blocking=False, endpoint="member", detail=f"默认绑定命令参数 arg[{idx}]。")
        elif roles == ("spawn", "wait_process"):
            add_missing("process_reap_lifecycle_consumer", "缺少自定义子进程创建与 waitpid 回收生命周期状态机", blocking=True, endpoint="pair", detail="当前引擎无自定义子进程句柄回收状态机；如需检测命令注入，可在手工原语中单独声明 command_sink。")
        else:
            add_missing("system_operation_consumer", "缺少时间、路径、属性查询与系统控制通用静态消费器", blocking=True, endpoint="pair", detail="时间/休眠、路径操作、属性查询与 ioctl/fcntl 等暂无通用自定义规则；特定标准委托可在手工原语中选择 standard_operation。")

    elif category == "cpp":
        if any(r in {"construct", "destruct", "scope", "disarm"} for r in roles):
            add_missing(
                "cpp_raii_scope_lifecycle_consumer",
                "缺少 C++ RAII 构造/析构与作用域守卫静态消费器",
                blocking=True,
                endpoint="pair",
                detail="目录已识别 C++ 构造、析构、作用域守卫与 release/dismiss，但静态引擎尚无通用自定义 C++ RAII 生命周期消费器。",
            )
        else:
            add_missing(
                "cpp_smart_ptr_move_reset_consumer",
                "缺少 C++ 智能指针、移动后使用与重置静态消费器",
                blocking=True,
                endpoint="pair",
                detail="目录已识别智能指针、移动构造/赋值与 reset/swap，但静态引擎尚无通用 use-after-move 与自定义智能指针消费器。",
            )

    else:
        add_missing(
            "custom_protocol_role_mapping",
            "缺少项目自定义协议的静态角色映射",
            blocking=True,
            endpoint="pair",
            detail="项目自定义业务类别尚未映射到内置可执行契约角色。",
        )

    # Check conflicts with existing manual (non-catalog) formal contracts.
    if manual_by_usr_role and specs:
        for spec in specs:
            usr = str(spec["member"].get("usr") or "")
            role = str(spec["role"])
            conflict = manual_by_usr_role.get((usr, role)) if usr else None
            if conflict is not None:
                add_missing(
                    "existing_manual_contract_conflict",
                    "语义文档中已存在同符号正式契约",
                    blocking=True,
                    endpoint=spec["side"],
                    detail=f"zscope.semantics.yaml 中已存在条目 {conflict.get('id')}，请直接在语义文档中维护。",
                )

    return specs, supported, missing


def relation_spec_digest(
    group: Mapping[str, Any],
    relation: Mapping[str, Any],
    members: list[Row],
    condition: str,
    note: str,
) -> str:
    return canonical_digest(
        [
            group.get("category"),
            relation.get("id"),
            relation.get("roles"),
            [(m.get("usr"), _canonical_signature(m), m.get("builds")) for m in members],
            condition,
            note,
        ]
    )


def assess_relation_support(
    group: Mapping[str, Any],
    relation: Mapping[str, Any],
    members: list[Row],
    *,
    root: Path,
    relation_key: str,
    promoted_rows: list[Row] | None = None,
    manual_by_usr_role: Mapping[tuple[str, str], Row] | None = None,
    condition: str = "",
    note: str = "",
) -> Row:
    from .catalog_reviews import SUPPORT_LEVELS

    specs, supported, missing = _relation_plan(
        group, relation, members, root=root, manual_by_usr_role=manual_by_usr_role
    )
    blocking = [m for m in missing if m["blocking"]]
    can_promote = bool(specs) and not blocking
    if not can_promote:
        level = "catalog_only"
        supported = []
    elif missing:
        level = "partial_executable"
    else:
        level = "executable"

    expected_ids = (
        sorted({_endpoint_contract_id(s["member"], s["role"], root) for s in specs})
        if can_promote
        else []
    )
    active_promoted = [r for r in (promoted_rows or []) if r.get("status") == "confirmed"]
    promoted_ids = sorted(str(r.get("id") or "") for r in active_promoted if r.get("id"))
    promoted = bool(promoted_ids) and (
        len(promoted_ids) >= len(expected_ids) if expected_ids else len(promoted_ids) >= 1
    )
    current_digest = relation_spec_digest(group, relation, members, condition, note)
    promoted_stale = False
    if promoted:
        stored_digests = {
            (r.get("catalog_spec_digests") or {}).get(relation_key) for r in active_promoted
        }
        promoted_stale = (
            not can_promote
            or stored_digests != {current_digest}
            or promoted_ids != expected_ids
        )

    roles_map: dict[str, str | None] = {}
    endpoints: dict[str, Row] = {}
    spec_by_side = {s["side"]: s for s in specs}
    side_names = (
        ["acquire", "release"]
        if len(members) == 2
        else (["member"] if len(members) == 1 else [f"member_{i}" for i in range(len(members))])
    )
    for side, member in zip(side_names, members):
        sp = spec_by_side.get(side)
        role = sp["role"] if (can_promote and sp) else None
        roles_map[side] = role
        side_missing = [m for m in missing if m["endpoint"] in {side, "pair"}]
        side_blocking = [m for m in side_missing if m["blocking"]]
        basis = (
            None
            if not (can_promote and sp)
            else ("external_model" if member.get("declaration_only") else "expected_contract")
        )
        side_supported: list[str] = []
        if can_promote and sp and role:
            side_supported.append(f"契约角色：{role}")
            carrier = sp["carrier"]
            if carrier["root"] == "return":
                side_supported.append("返回值载体")
            elif carrier.get("dereference"):
                side_supported.append(f"输出参数载体 arg[{carrier['index']}]")
            else:
                side_supported.append(f"参数载体 arg[{carrier['index']}]")
            if sp.get("resource_domain"):
                side_supported.append(f"归属域参数 arg[{sp['resource_domain']['index']}]")
        endpoints[side] = {
            "name": str(member.get("display_name") or member.get("name") or ""),
            "role": role,
            "basis": basis,
            "executable": bool(can_promote and sp and not side_blocking),
            "supported_capabilities": side_supported,
            "missing_capabilities": [
                {k: m[k] for k in ("code", "label", "blocking", "detail")} for m in side_missing
            ],
        }

    contract_basis: str | None = None
    if can_promote:
        contract_basis = (
            "external_model"
            if any(s["member"].get("declaration_only") for s in specs)
            else "expected_contract"
        )

    return {
        "level": level,
        "label": SUPPORT_LEVELS[level],
        "can_promote": can_promote,
        "promoted": promoted,
        "promoted_stale": promoted_stale,
        "promoted_interface_ids": promoted_ids,
        "executable_roles": roles_map,
        "contract_basis": contract_basis,
        "supported_capabilities": supported,
        "missing_capabilities": missing,
        "endpoints": endpoints,
    }


def compile_relation_interfaces(
    group: Mapping[str, Any],
    relation: Mapping[str, Any],
    members: list[Row],
    *,
    root: Path,
    relation_key: str,
    target_id: str,
    evidence_ref: str,
    now: int,
    condition: str = "",
    note: str = "",
) -> list[Row]:
    specs, _supported, missing = _relation_plan(group, relation, members, root=root)
    blocking = [m for m in missing if m["blocking"]]
    if not specs or blocking:
        reasons = "；".join(m["label"] for m in blocking) or "缺少静态执行映射"
        raise ValueError(f"{relation.get('title', relation_key)} 尚不能转为正式契约：{reasons}")

    digest = relation_spec_digest(group, relation, members, condition, note)
    ref_base = str(evidence_ref or "").strip()
    row_evidence_ref = f"{ref_base}#catalog:{relation_key}" if ref_base else f"catalog:{relation_key}"
    note_parts = [f"接口目录转正（{group.get('category_label') or group.get('category')} · {relation.get('title')}）"]
    if condition:
        note_parts.append(f"成立条件：{condition}")
    if note:
        note_parts.append(f"备注：{note}")
    review_note = "；".join(note_parts)

    ids = [_endpoint_contract_id(sp["member"], sp["role"], root) for sp in specs]
    if len(ids) == 2 and ids[0] == ids[1]:
        raise ValueError("配对两端指向同一契约标识，无法转正。")

    compiled_rows: list[Row] = []
    rel_builds = list(relation.get("builds") or [])
    for idx, sp in enumerate(specs):
        member = sp["member"]
        endpoint_id = ids[idx]
        peer_id = ids[1 - idx] if (sp["pair_with_other"] and len(ids) == 2) else ""
        rel_path = _rel_file(str(member.get("file") or ""), root)
        if not rel_path:
            raise ValueError(f"{member.get('name')} 缺少源文件路径。")
        csig = _canonical_signature(member)
        basis = "external_model" if member.get("declaration_only") else "expected_contract"
        variants: list[Row] = []
        if basis != "external_model":
            src_path = root / rel_path
            if not src_path.is_file():
                raise ValueError(f"找不到源文件 {rel_path}，无法生成源码校验摘要。")
            source_sha = file_sha256(src_path)
            member_builds = [str(b) for b in (member.get("builds") or []) if b]
            chosen_builds = [b for b in member_builds if not rel_builds or b in rel_builds] or member_builds
            if not chosen_builds:
                raise ValueError(f"{member.get('name')} 缺少精确构建实例。")
            for build in sorted(set(chosen_builds)):
                variant: Row = {
                    "build_context_id": build,
                    "usr": str(member["usr"]),
                    "identity_status": "exact",
                    "file": rel_path,
                    "source_sha256": source_sha,
                }
                if target_id:
                    variant["target_id"] = target_id
                variants.append(variant)

        effect: Row = {
            "domain": sp["domain"],
            "role": sp["role"],
            "carrier": deepcopy(sp["carrier"]),
            "resource_family": sp["family"],
            "strength": "must_under_guard",
            "protocol": deepcopy(sp["protocol"]),
        }
        if sp.get("resource_domain") is not None:
            effect["resource_domain"] = deepcopy(sp["resource_domain"])

        row: Row = {
            "id": endpoint_id,
            "primitive": True,
            "status": "confirmed",
            "basis": basis,
            "catalog_promoted": True,
            "catalog_pair_keys": [relation_key],
            "catalog_pair_peers": ({relation_key: peer_id} if peer_id else {}),
            "catalog_spec_digests": {relation_key: digest},
            "selector": {
                "kind": "function",
                "name": str(member["name"]),
                "file": rel_path,
                "usr": str(member["usr"]),
                "signature": csig,
            },
            "variants": variants,
            "effects": [effect],
            "cases": deepcopy(sp["cases"]),
            "otherwise": "unknown",
            "pairs": ([peer_id] if peer_id else []),
            "evidence_ref": row_evidence_ref,
            "review_note": review_note,
            "reviewed_at_epoch": now,
        }
        if basis != "external_model":
            stamp_reviewed_sources({"interfaces": [row]}, root)
        compiled_rows.append(row)
    return compiled_rows
