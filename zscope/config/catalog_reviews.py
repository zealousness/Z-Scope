"""Human annotations and formal contract promotion for the resource directory."""

from __future__ import annotations

from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import re
import time
from typing import Any, Mapping, TypeGuard

from .api_directory import CATEGORIES, KINDS, MACRO_FORMS, directory_builds
from .api_directory_contracts import (
    assess_relation_support,
    compile_relation_interfaces,
)

from .project_semantics import (
    canonical_digest,
    file_sha256,
    stamp_reviewed_sources,
    validate_project_semantics,
)
from .semantics_workflow import (
    REVIEW_POLICY,
    SemanticsConflict,
    decisions_digest,
    save_document,
)
from ..retrieval.indexing_identity import atomic_json
from ..semantics.contract_conditions import compare, negate

Row = dict[str, Any]
SCHEMA = "zscope.catalog-reviews.v1"
PROTOCOLS = {
    "allocation": "内存申请与释放",
    "callback": "回调分配器",
    "pool": "池内借出与归还",
    "handle": "整数句柄获取与关闭",
    "bulk_reset": "Arena 整池重置",
    "bulk_destroy": "Arena 整池销毁",
    "lifetime": "对象创建与销毁",
    "custom": "其他自研协议",
}
DECISIONS = {"registered": "登记", "ignored": "忽略", "unreviewed": "撤销决定"}
PROMOTE_ACTIONS = {"promote": "转为正式契约", "demote": "撤销正式契约"}

OWNERSHIP_KINDS = {
    "none": "无特定归属域（全局/独立分配）",
    "parameter": "调用参数指定的池/上下文/表",
    "global": "全局单例池/表",
    "member_receiver": "C++ 成员对象（this）",
    "unknown": "归属域未明确",
}
SUCCESS_CONDITIONS = {
    "return_non_null": "返回值非空（!= NULL）",
    "return_nonnegative": "返回值非负（>= 0）",
    "return_zero": "返回值等于 0（== 0）",
    "return_nonzero": "返回值非零（!= 0）",
    "return_not_equal": "返回值不等于无效哨兵值",
    "always": "调用即生效（无失败分支）",
    "custom": "自定义/复杂成立条件（未结构化）",
}
HANDLE_VALIDITY_KINDS = {
    "none": "不适用（非整数句柄）",
    "nonnegative": "非负整数有效（>= 0，负数无效）",
    "nonzero": "非零整数有效（!= 0，0 无效）",
    "not_equal": "不等于指定哨兵值有效",
    "custom": "其他自定义句柄有效性",
}
HANDLE_CLOSE_ON_ERROR = {
    "consumes": "关闭调用即消费句柄（即便返回错误）",
    "preserves_on_error": "关闭失败时句柄仍可能有效",
    "unknown": "关闭出错时的句柄状态未明确",
}
RECLAMATION_SCOPES = {
    "single_object": "仅回收本次传入的单个对象/句柄",
    "all_domain_allocations": "一次性回收同一归属域下的全部已分配对象",
    "additional_pages_only": "仅回收追加页/扩展块（保留首页或基块）",
    "unknown": "回收范围未明确",
}
RELEASE_SEMANTICS = {
    "free_single": "单个释放/归还（NULL/无效对象无操作）",
    "close_handle": "关闭单个句柄",
    "bulk_reset": "整池重置（保留容器，可继续分配）",
    "bulk_destroy": "整池销毁（容器与池内对象一并失效）",
    "custom": "其他自定义释放语义",
}
SUPPORT_LEVELS = {
    "executable": "支持正式契约（完整覆盖）",
    "partial_executable": "支持正式契约（部分能力受限）",
    "catalog_only": "仅目录（缺少静态执行能力）",
}
PROTOCOL_SPEC_LABELS = {
    "ownership_kinds": OWNERSHIP_KINDS,
    "success_conditions": SUCCESS_CONDITIONS,
    "handle_validity_kinds": HANDLE_VALIDITY_KINDS,
    "handle_close_on_error": HANDLE_CLOSE_ON_ERROR,
    "reclamation_scopes": RECLAMATION_SCOPES,
    "release_semantics": RELEASE_SEMANTICS,
}

_PROTOCOL_SPEC_KEYS = frozenset(
    {
        "ownership_domain",
        "acquire_carrier",
        "release_carrier",
        "success_condition",
        "handle_validity",
        "reclamation_scope",
        "release_semantics",
    }
)
_EXECUTABLE_PROTOCOLS = frozenset({"allocation", "callback", "pool", "handle", "lifetime"})
_DOMAIN_PROTOCOLS = frozenset({"pool", "callback", "bulk_reset", "bulk_destroy"})
_UNSIGNED_RE = re.compile(r"\b(?:unsigned|uint\d+_t|size_t|uintptr_t)\b")
_HANDLE_PARAM_RE = re.compile(r"(?:^|_)(?:fd|handle|hdl|id|slot|idx|index|key|h)(?:$|_)", re.I)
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


def _parse_signature(signature: str) -> tuple[str, list[str]]:
    text = _TRAILING_QUAL_RE.sub("", str(signature or "").strip()).strip()
    if not text.endswith(")"):
        return text, []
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
        return text, []
    ret = text[:open_idx].strip()
    raw_args = text[open_idx + 1 : -1].strip()
    if not raw_args or raw_args == "void":
        return ret, []
    return ret, _split_top_level(raw_args)


def _is_int_value(value: Any) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool)


def _api_param_count(api: Mapping[str, Any]) -> int | None:
    params = api.get("parameters")
    if isinstance(params, list) and params:
        return len(params)
    _, sig_params = _parse_signature(str(api.get("signature") or ""))
    if sig_params:
        return len(sig_params)
    if isinstance(params, list) and str(api.get("signature") or "").strip():
        return 0
    return None


def _domain_param_index(api: Mapping[str, Any]) -> int | None:
    explicit = api.get("domain_index")
    if _is_int_value(explicit) and explicit >= 0:
        return int(explicit)
    domain_name = str(api.get("domain_name") or "").strip()
    if not domain_name or domain_name == "this":
        return None
    root_name = re.split(r"(?:\.|->)", domain_name, maxsplit=1)[0].strip()
    params = api.get("parameters")
    if isinstance(params, list) and root_name in params:
        return params.index(root_name)
    return None


def _is_integer_type(type_text: str) -> bool:
    cleaned = re.sub(r"\b(?:const|volatile|restrict|register)\b", "", type_text).strip()
    if "*" in cleaned or "&" in cleaned or not cleaned:
        return False
    tokens = set(cleaned.split())
    if tokens <= {"unsigned", "signed", "short", "long", "int", "char"}:
        return True
    return bool(re.fullmatch(r"(?:u?int(?:8|16|32|64)_t|s?size_t|u?intptr_t|ptrdiff_t|id_t|pid_t)", cleaned))


def _infer_release_object_index(
    release_api: Mapping[str, Any],
    protocol: str,
    release_domain_index: int | None,
) -> int | None:
    params = list(release_api.get("parameters") or [])
    _, param_types = _parse_signature(str(release_api.get("signature") or ""))
    count = len(params) or len(param_types)
    if count <= 0:
        return None
    if count == 1:
        return 0 if release_domain_index != 0 else None
    candidates = [i for i in range(count) if i != release_domain_index]
    if not candidates:
        return None
    if len(candidates) == 1:
        return candidates[0]
    if protocol == "handle":
        for i in candidates:
            name = params[i] if i < len(params) else ""
            ptype = param_types[i] if i < len(param_types) else ""
            if _HANDLE_PARAM_RE.search(name) and (not ptype or _is_integer_type(ptype)):
                return i
        for i in candidates:
            ptype = param_types[i] if i < len(param_types) else ""
            if ptype and _is_integer_type(ptype):
                return i
        return candidates[0]
    for i in candidates:
        ptype = param_types[i] if i < len(param_types) else ""
        if "*" in ptype:
            return i
    return candidates[0]


def _default_protocol_spec(
    group: Mapping[str, Any],
    pair: Mapping[str, Any],
    acquire_api: Mapping[str, Any],
    release_api: Mapping[str, Any],
    protocol: str,
) -> Row:
    domain = str(group.get("resource_family") or "")
    acq_params = list(acquire_api.get("parameters") or [])
    acq_ret_type, _ = _parse_signature(str(acquire_api.get("signature") or ""))
    rel_ret_type, _ = _parse_signature(str(release_api.get("signature") or ""))
    acq_ret_kind = str(acquire_api.get("return_kind") or "")
    rel_ret_kind = str(release_api.get("return_kind") or "")
    condition_text = str(pair.get("condition") or "")
    returns = [str(v).strip() for v in (acquire_api.get("returns") or [])]

    acq_dom_idx = _domain_param_index(acquire_api)
    rel_dom_idx = _domain_param_index(release_api)
    is_member = bool(
        acquire_api.get("member_receiver")
        or release_api.get("member_receiver")
        or acquire_api.get("domain_name") == "this"
        or release_api.get("domain_name") == "this"
    )
    if is_member:
        ownership: Row = {
            "kind": "member_receiver",
            "domain_name": domain or "this",
            "acquire_param_index": None,
            "release_param_index": None,
            "global_name": "",
            "same_instance_required": True,
        }
    elif domain.startswith("global:"):
        raw_global = domain.split(":", 1)[1].strip()
        global_name = re.split(r"(?:\.|->)", raw_global, maxsplit=1)[0].strip()
        ownership = {
            "kind": "global",
            "domain_name": domain,
            "acquire_param_index": None,
            "release_param_index": None,
            "global_name": global_name,
            "same_instance_required": True,
        }
    elif acq_dom_idx is not None or rel_dom_idx is not None:
        both = acq_dom_idx is not None and rel_dom_idx is not None
        ownership = {
            "kind": "parameter",
            "domain_name": str(
                acquire_api.get("domain_name") or release_api.get("domain_name") or domain
            ),
            "acquire_param_index": acq_dom_idx,
            "release_param_index": rel_dom_idx,
            "global_name": "",
            "same_instance_required": both,
        }
    elif protocol in _DOMAIN_PROTOCOLS:
        ownership = {
            "kind": "unknown",
            "domain_name": domain,
            "acquire_param_index": None,
            "release_param_index": None,
            "global_name": "",
            "same_instance_required": True,
        }
    else:
        ownership = {
            "kind": "none",
            "domain_name": domain,
            "acquire_param_index": None,
            "release_param_index": None,
            "global_name": "",
            "same_instance_required": False,
        }

    out_param = pair.get("output_parameter") or acquire_api.get("output_parameter")
    if out_param:
        out_idx: int | None = None
        if isinstance(out_param, str) and out_param in acq_params:
            out_idx = acq_params.index(out_param)
        elif isinstance(out_param, str) and re.fullmatch(r"arg\d+", out_param):
            out_idx = int(out_param[3:])
        acquire_carrier: Row = {"kind": "output_argument", "argument_index": out_idx}
    else:
        acquire_carrier = {"kind": "return", "argument_index": None}

    if protocol in {"bulk_reset", "bulk_destroy"}:
        release_carrier: Row = {"kind": "domain_only", "argument_index": None}
    else:
        release_carrier = {
            "kind": "argument",
            "argument_index": _infer_release_object_index(release_api, protocol, rel_dom_idx),
        }

    if protocol == "handle":
        unsigned_ret = bool(_UNSIGNED_RE.search(acq_ret_type))
        mentions_nonzero = any(
            token in condition_text for token in ("!= 0", "!=0", "非零", "0 无效", "0无效")
        )
        mentions_nonneg = any(
            token in condition_text for token in (">= 0", ">=0", "< 0", "<0", "-1", "非负")
        )
        if mentions_nonzero or (unsigned_ret and not mentions_nonneg) or (
            "0" in returns and "-1" not in returns and not mentions_nonneg
        ):
            handle_kind, invalid_val = "nonzero", 0
        else:
            handle_kind, invalid_val = "nonnegative", -1
        if acquire_carrier["kind"] == "output_argument":
            cond_kind = (
                "return_nonzero"
                if any(t in condition_text.lower() for t in ("!= 0", "!=0", "true", "非零"))
                else "return_zero"
            )
            success_condition: Row = {
                "kind": cond_kind,
                "invalid_value": 0 if cond_kind == "return_nonzero" else None,
            }
        else:
            success_condition = {
                "kind": "return_nonzero" if handle_kind == "nonzero" else "return_nonnegative",
                "invalid_value": invalid_val,
            }
        close_is_void = rel_ret_kind == "void" or rel_ret_type == "void"
        handle_validity: Row = {
            "kind": handle_kind,
            "invalid_value": invalid_val,
            "close_on_error": "consumes" if close_is_void else "unknown",
        }
    else:
        handle_validity = {"kind": "none", "invalid_value": None, "close_on_error": "consumes"}
        if acquire_carrier["kind"] == "output_argument":
            cond_kind = (
                "return_nonzero"
                if any(t in condition_text.lower() for t in ("!= 0", "!=0", "true", "非零"))
                else "return_zero"
            )
            success_condition = {
                "kind": cond_kind,
                "invalid_value": 0 if cond_kind == "return_nonzero" else None,
            }
        elif acq_ret_kind == "integer":
            success_condition = {"kind": "return_nonnegative", "invalid_value": -1}
        elif protocol == "custom" and "*" not in acq_ret_type and acq_ret_kind != "pointer":
            success_condition = {"kind": "custom", "invalid_value": None}
        else:
            success_condition = {"kind": "return_non_null", "invalid_value": None}

    if protocol == "bulk_reset":
        hint = f"{condition_text} {group.get('reason', '')} {pair.get('reason', '')}".lower()
        additional_only = any(
            token in hint
            for token in ("additional", "extra page", "追加", "扩展页", "首页", "first page")
        )
        reclamation_scope: Row = {
            "kind": "additional_pages_only" if additional_only else "all_domain_allocations",
            "retains_container": True,
            "invalidates_borrowed_pointers": True,
        }
        release_semantics = "bulk_reset"
    elif protocol == "bulk_destroy":
        reclamation_scope = {
            "kind": "all_domain_allocations",
            "retains_container": False,
            "invalidates_borrowed_pointers": True,
        }
        release_semantics = "bulk_destroy"
    elif protocol == "handle":
        reclamation_scope = {
            "kind": "single_object",
            "retains_container": True,
            "invalidates_borrowed_pointers": False,
        }
        release_semantics = "close_handle"
    elif protocol == "custom":
        reclamation_scope = {
            "kind": "unknown",
            "retains_container": True,
            "invalidates_borrowed_pointers": False,
        }
        release_semantics = "custom"
    else:
        reclamation_scope = {
            "kind": "single_object",
            "retains_container": protocol in {"pool", "callback"},
            "invalidates_borrowed_pointers": True,
        }
        release_semantics = "free_single"

    return {
        "ownership_domain": ownership,
        "acquire_carrier": acquire_carrier,
        "release_carrier": release_carrier,
        "success_condition": success_condition,
        "handle_validity": handle_validity,
        "reclamation_scope": reclamation_scope,
        "release_semantics": release_semantics,
    }


def _check_param_index(value: Any, label: str, limit: int | None) -> int | None:
    if value is None:
        return None
    if not _is_int_value(value) or value < 0:
        raise ValueError(f"{label} 必须为非负整数或留空。")
    if limit is not None and value >= limit:
        raise ValueError(f"{label} 超出目标函数参数数量范围（0..{max(limit - 1, 0)}）。")
    return int(value)


def _normalize_protocol_spec(
    raw: Any,
    base: Mapping[str, Any],
    protocol: str,
    acquire_api: Mapping[str, Any],
    release_api: Mapping[str, Any],
) -> Row:
    if not isinstance(raw, Mapping):
        raise ValueError("结构化协议 protocol_spec 必须为对象。")
    unknown = set(raw) - _PROTOCOL_SPEC_KEYS
    if unknown:
        raise ValueError("结构化协议包含未知字段：" + ", ".join(sorted(unknown)))

    acq_limit = _api_param_count(acquire_api)
    rel_limit = _api_param_count(release_api)
    spec = deepcopy(dict(base))

    if "ownership_domain" in raw:
        own = raw["ownership_domain"]
        if not isinstance(own, Mapping):
            raise ValueError("ownership_domain 必须为对象。")
        bad = set(own) - {
            "kind",
            "domain_name",
            "acquire_param_index",
            "release_param_index",
            "global_name",
            "same_instance_required",
        }
        if bad:
            raise ValueError("ownership_domain 包含未知字段：" + ", ".join(sorted(bad)))
        merged = {**spec["ownership_domain"], **own}
        if merged["kind"] not in OWNERSHIP_KINDS:
            raise ValueError("未知的资源归属域类型。")
        if not isinstance(merged["domain_name"], str) or not isinstance(merged["global_name"], str):
            raise ValueError("归属域名称与全局变量名必须为文本。")
        if not isinstance(merged["same_instance_required"], bool):
            raise ValueError("same_instance_required 必须为布尔值。")
        merged["acquire_param_index"] = _check_param_index(
            merged["acquire_param_index"], "获取端归属域参数索引", acq_limit
        )
        merged["release_param_index"] = _check_param_index(
            merged["release_param_index"], "释放端归属域参数索引", rel_limit
        )
        if merged["kind"] in {"none", "global", "member_receiver", "unknown"}:
            merged["acquire_param_index"] = None
            merged["release_param_index"] = None
        if merged["kind"] != "global":
            merged["global_name"] = ""
        if merged["kind"] == "none":
            merged["same_instance_required"] = False
        spec["ownership_domain"] = merged

    if "acquire_carrier" in raw:
        ac = raw["acquire_carrier"]
        if not isinstance(ac, Mapping):
            raise ValueError("acquire_carrier 必须为对象。")
        bad = set(ac) - {"kind", "argument_index"}
        if bad:
            raise ValueError("acquire_carrier 包含未知字段：" + ", ".join(sorted(bad)))
        merged = {**spec["acquire_carrier"], **ac}
        if merged["kind"] not in {"return", "output_argument"}:
            raise ValueError("获取载体类型仅支持 return 或 output_argument。")
        merged["argument_index"] = (
            None
            if merged["kind"] == "return"
            else _check_param_index(merged["argument_index"], "获取输出参数索引", acq_limit)
        )
        spec["acquire_carrier"] = merged

    if "release_carrier" in raw:
        rc = raw["release_carrier"]
        if not isinstance(rc, Mapping):
            raise ValueError("release_carrier 必须为对象。")
        bad = set(rc) - {"kind", "argument_index"}
        if bad:
            raise ValueError("release_carrier 包含未知字段：" + ", ".join(sorted(bad)))
        merged = {**spec["release_carrier"], **rc}
        if merged["kind"] not in {"argument", "domain_only"}:
            raise ValueError("释放载体类型仅支持 argument 或 domain_only。")
        merged["argument_index"] = (
            None
            if merged["kind"] == "domain_only"
            else _check_param_index(merged["argument_index"], "释放对象参数索引", rel_limit)
        )
        spec["release_carrier"] = merged

    if "success_condition" in raw:
        sc = raw["success_condition"]
        if not isinstance(sc, Mapping):
            raise ValueError("success_condition 必须为对象。")
        bad = set(sc) - {"kind", "invalid_value"}
        if bad:
            raise ValueError("success_condition 包含未知字段：" + ", ".join(sorted(bad)))
        merged = {**spec["success_condition"], **sc}
        if merged["kind"] not in SUCCESS_CONDITIONS:
            raise ValueError("未知的结构化成立条件类型。")
        inv = merged.get("invalid_value")
        if inv is not None and not _is_int_value(inv):
            raise ValueError("成立条件的无效哨兵值必须为整数。")
        if merged["kind"] == "return_not_equal" and inv is None:
            raise ValueError("返回值不等于哨兵值时必须指定整数 invalid_value。")
        if merged["kind"] == "return_nonzero":
            merged["invalid_value"] = 0
        elif merged["kind"] == "return_nonnegative":
            merged["invalid_value"] = -1 if inv is None else inv
        elif merged["kind"] != "return_not_equal":
            merged["invalid_value"] = None
        spec["success_condition"] = merged

    if "handle_validity" in raw:
        hv = raw["handle_validity"]
        if not isinstance(hv, Mapping):
            raise ValueError("handle_validity 必须为对象。")
        bad = set(hv) - {"kind", "invalid_value", "close_on_error"}
        if bad:
            raise ValueError("handle_validity 包含未知字段：" + ", ".join(sorted(bad)))
        merged = {**spec["handle_validity"], **hv}
        if merged["kind"] not in HANDLE_VALIDITY_KINDS:
            raise ValueError("未知的句柄有效性类型。")
        if merged["close_on_error"] not in HANDLE_CLOSE_ON_ERROR:
            raise ValueError("未知的句柄关闭出错语义。")
        inv = merged.get("invalid_value")
        if inv is not None and not _is_int_value(inv):
            raise ValueError("句柄无效值必须为整数。")
        if merged["kind"] == "not_equal" and inv is None:
            raise ValueError("自定义哨兵句柄有效性必须指定整数 invalid_value。")
        if merged["kind"] == "nonzero":
            merged["invalid_value"] = 0
        elif merged["kind"] == "nonnegative":
            merged["invalid_value"] = -1 if inv is None else inv
        elif merged["kind"] in {"none", "custom"}:
            merged["invalid_value"] = None
        spec["handle_validity"] = merged
    elif protocol != "handle":
        spec["handle_validity"] = {"kind": "none", "invalid_value": None, "close_on_error": "consumes"}

    if "reclamation_scope" in raw:
        rs = raw["reclamation_scope"]
        if not isinstance(rs, Mapping):
            raise ValueError("reclamation_scope 必须为对象。")
        bad = set(rs) - {"kind", "retains_container", "invalidates_borrowed_pointers"}
        if bad:
            raise ValueError("reclamation_scope 包含未知字段：" + ", ".join(sorted(bad)))
        merged = {**spec["reclamation_scope"], **rs}
        if merged["kind"] not in RECLAMATION_SCOPES:
            raise ValueError("未知的回收范围类型。")
        if not isinstance(merged["retains_container"], bool) or not isinstance(
            merged["invalidates_borrowed_pointers"], bool
        ):
            raise ValueError("回收范围布尔标记格式无效。")
        spec["reclamation_scope"] = merged

    if "release_semantics" in raw:
        rel_sem = raw["release_semantics"]
        if rel_sem not in RELEASE_SEMANTICS:
            raise ValueError("未知的释放语义。")
        spec["release_semantics"] = rel_sem

    return spec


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


def _endpoint_roles(protocol: str) -> tuple[str | None, str | None, str | None]:
    if protocol == "handle":
        return "io_acquire", "io_release", "handle"
    if protocol in {"allocation", "callback", "pool", "lifetime"}:
        return "allocator", "deallocator", "resource"
    return None, None, None


def _endpoint_contract_id(api: Mapping[str, Any], role: str, root: Path) -> str:
    rel = _rel_file(str(api.get("file") or ""), root)
    return "project:catalog:" + canonical_digest(
        [rel, str(api.get("usr") or ""), str(api.get("signature") or ""), role]
    )[:24]


def _spec_digest(protocol: str, protocol_spec: Mapping[str, Any], condition: str, note: str) -> str:
    return canonical_digest([protocol, protocol_spec, condition, note])


def _promoted_index(document: Mapping[str, Any] | None) -> tuple[dict[str, list[Row]], dict[tuple[str, str], Row]]:
    """Index promoted catalog rows by pair key and non-catalog confirmed rows by (usr, role)."""
    by_pair: dict[str, list[Row]] = {}
    manual_by_usr_role: dict[tuple[str, str], Row] = {}
    if not isinstance(document, Mapping):
        return by_pair, manual_by_usr_role
    for row in document.get("interfaces", []) or []:
        if not isinstance(row, Mapping):
            continue
        if row.get("catalog_promoted") is True:
            for pair_key in row.get("catalog_pair_keys") or []:
                if isinstance(pair_key, str) and pair_key:
                    by_pair.setdefault(pair_key, []).append(dict(row))
            continue
        if row.get("status") == "rejected":
            continue
        selector = row.get("selector") or {}
        usrs = {str(selector.get("usr") or "")}
        for variant in row.get("variants") or []:
            if isinstance(variant, Mapping) and variant.get("usr"):
                usrs.add(str(variant["usr"]))
        usrs.discard("")
        roles = {
            str(eff.get("role") or "")
            for eff in (row.get("effects") or [])
            if isinstance(eff, Mapping) and eff.get("role")
        }
        for usr in usrs:
            for role in roles:
                manual_by_usr_role.setdefault((usr, role), dict(row))
    return by_pair, manual_by_usr_role


def _has_exact_identity(api: Mapping[str, Any]) -> bool:
    if not (api.get("name") and api.get("usr") and api.get("signature") and api.get("file")):
        return False
    instances = api.get("variants") or [api]
    return bool(instances) and all(v.get("build_context_id") and v.get("usr") for v in instances)


def assess_pair_support(
    row: Mapping[str, Any],
    acquire_api: Mapping[str, Any],
    release_api: Mapping[str, Any],
    *,
    root: Path,
    promoted_rows: list[Row] | None = None,
    manual_by_usr_role: Mapping[tuple[str, str], Row] | None = None,
) -> Row:
    protocol = str(row["protocol"])
    spec = row["protocol_spec"]
    ownership = spec["ownership_domain"]
    acq_carrier = spec["acquire_carrier"]
    rel_carrier = spec["release_carrier"]
    success_cond = spec["success_condition"]
    handle_val = spec["handle_validity"]
    reclaim = spec["reclamation_scope"]
    rel_sem = spec["release_semantics"]

    acq_role, rel_role, _ = _endpoint_roles(protocol)
    missing: list[Row] = []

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

    for side, api in (("acquire", acquire_api), ("release", release_api)):
        if not _has_exact_identity(api):
            add_missing(
                "missing_exact_native_identity",
                "缺少精确符号身份、签名或源文件路径",
                blocking=True,
                endpoint=side,
                detail=f"{api.get('name') or side} 缺少完整 USR、函数签名或源码路径，无法编译为精确实例契约。",
            )

    is_bulk = (
        protocol in {"bulk_reset", "bulk_destroy"}
        or reclaim["kind"] in {"all_domain_allocations", "additional_pages_only"}
        or rel_sem in {"bulk_reset", "bulk_destroy"}
    )
    if is_bulk:
        add_missing(
            "bulk_domain_reclamation_consumer",
            "缺少整池/Arena 批量回收静态消费器",
            blocking=True,
            endpoint="release",
            detail="当前资源状态机仅跟踪单个对象的获取与归还，无法把整池 reset/destroy 建模为域内全部借出对象的统一释放。",
        )
        if reclaim["kind"] == "additional_pages_only":
            add_missing(
                "partial_page_reclamation_scope",
                "缺少分层页级回收范围建模",
                blocking=True,
                endpoint="release",
                detail="当前静态引擎不能区分首页保留与追加页回收之间的对象存活边界。",
            )
    elif protocol == "custom" or rel_sem == "custom" or not acq_role or not rel_role:
        add_missing(
            "custom_protocol_role_mapping",
            "缺少自定义资源协议的静态角色映射",
            blocking=True,
            endpoint="pair",
            detail="其他自研协议尚未映射到可执行契约角色（allocator/deallocator 或 io_acquire/io_release），请改选具体协议类别或在语义文档中手工建模。",
        )

    if ownership["kind"] == "member_receiver":
        add_missing(
            "member_receiver_domain_binding",
            "缺少 C++ 成员对象（this）归属域绑定",
            blocking=True,
            endpoint="pair",
            detail="可执行契约的 ObjectPath 当前仅支持 return/argument/global，尚不支持绑定 C++ 隐式 this 接收者。",
        )
    elif ownership["kind"] == "unknown" and protocol in {"pool", "callback"}:
        add_missing(
            "ownership_domain_binding",
            "缺少池/回调归属域绑定",
            blocking=True,
            endpoint="pair",
            detail="请编辑结构化协议，明确归属池参数索引、全局单例名称，或将其设为无特定归属域。",
        )
    elif ownership["kind"] == "parameter" and ownership["same_instance_required"]:
        if ownership["acquire_param_index"] is None:
            add_missing(
                "ownership_domain_binding",
                "缺少获取端归属域参数索引",
                blocking=True,
                endpoint="acquire",
                detail="已要求同一归属池实例，但获取接口未绑定池/表参数索引。",
            )
        if ownership["release_param_index"] is None:
            add_missing(
                "ownership_domain_binding",
                "缺少释放端归属域参数索引",
                blocking=True,
                endpoint="release",
                detail="已要求同一归属池实例，但释放接口未绑定池/表参数索引；若释放接口不接收池参数，请关闭“要求同一实例”。",
            )
    elif ownership["kind"] == "global" and not ownership["global_name"].strip():
        add_missing(
            "ownership_domain_binding",
            "缺少全局归属域符号名",
            blocking=True,
            endpoint="pair",
            detail="全局单例归属域需要填写具体的全局变量名。",
        )

    if acq_carrier["kind"] == "output_argument" and acq_carrier["argument_index"] is None:
        add_missing(
            "acquire_carrier_binding",
            "缺少输出参数载体索引",
            blocking=True,
            endpoint="acquire",
            detail="输出参数获取接口必须指定接收新资源的参数索引。",
        )

    if not is_bulk and (rel_carrier["kind"] != "argument" or rel_carrier["argument_index"] is None):
        add_missing(
            "release_carrier_binding",
            "缺少释放对象参数索引",
            blocking=True,
            endpoint="release",
            detail="单对象释放/关闭接口必须指定被释放对象所在的参数索引。",
        )

    if success_cond["kind"] == "custom":
        add_missing(
            "structured_validity_predicate",
            "缺少结构化成功成立条件",
            blocking=True,
            endpoint="acquire",
            detail="成立条件仍为自定义文字说明，请选择结构化返回值判据后再转为正式契约。",
        )

    if protocol == "handle" and handle_val["kind"] in {"none", "custom"}:
        add_missing(
            "structured_validity_predicate",
            "缺少结构化句柄有效性判据",
            blocking=True,
            endpoint="pair",
            detail="整数句柄协议需明确有效值判据（>= 0、!= 0 或 != 哨兵值）才能生成静态检查契约。",
        )

    if manual_by_usr_role and acq_role and rel_role:
        for side, api, role in (
            ("acquire", acquire_api, acq_role),
            ("release", release_api, rel_role),
        ):
            usr = str(api.get("usr") or "")
            conflict = manual_by_usr_role.get((usr, role)) if usr else None
            if conflict is not None:
                add_missing(
                    "existing_manual_contract_conflict",
                    "语义文档中已存在同符号正式契约",
                    blocking=True,
                    endpoint=side,
                    detail=f"zscope.semantics.yaml 中已存在条目 {conflict.get('id')}，请直接在语义文档中维护，避免重复建模。",
                )

    # Non-blocking limitations reported honestly even when promotable.
    if protocol == "pool":
        add_missing(
            "pool_slot_generation_and_capacity",
            "不建模池容量、槽位代数复用与并发锁",
            blocking=False,
            endpoint="pair",
            detail="支持借出未归还、重复归还、UAF 及跨池误还检查；不建模池满耗尽、槽位代数（generation）或并发锁协议。",
        )
    elif protocol == "handle":
        add_missing(
            "handle_table_slot_state_and_dup",
            "不建模句柄表槽位状态与引用共享",
            blocking=False,
            endpoint="pair",
            detail="支持句柄泄漏、无效值返回过滤、重复关闭与跨表误关；不建模槽位复用代数或 dup 共享底层资源。",
        )
        if handle_val["close_on_error"] != "consumes":
            add_missing(
                "handle_close_error_semantics",
                "不建模关闭返回错误时的句柄残留重试",
                blocking=False,
                endpoint="release",
                detail="常规关闭调用按消费句柄处理，未对关闭失败分支上的条件保留做单独状态建模。",
            )
    elif protocol == "callback":
        add_missing(
            "dynamic_callback_implementation",
            "运行时回调实现无法静态复演",
            blocking=False,
            endpoint="pair",
            detail="回调分配器按人工确认的契约执行，不静态验证每个动态替换回调函数的内部实现。",
        )

    for side, api in (("acquire", acquire_api), ("release", release_api)):
        if api.get("declaration_only"):
            add_missing(
                "external_declaration_assumption",
                "仅有声明无源码实现（按外部模型生效）",
                blocking=False,
                endpoint=side,
                detail=f"{api.get('name') or side} 在当前仓库仅有声明，转为正式契约后以 external_model 人工假定生效。",
            )
        macros = list(api.get("macro_names") or [])
        if macros:
            add_missing(
                "macro_entry_wrapper_binding",
                "公共宏入口通过底层函数契约生效",
                blocking=False,
                endpoint=side,
                detail=f"契约绑定底层函数 {api.get('name')}；经公共宏（{', '.join(macros[:3])}）调用时依赖 Clang 展开事实匹配。",
            )

    if not row.get("paired_callers"):
        add_missing(
            "unobserved_paired_caller",
            "仓库内尚未观察到同函数成对调用样本",
            blocking=False,
            endpoint="pair",
            detail="该配对来自结构/签名与模型分析，建议转正式契约前人工核对成对调用约束。",
        )
    if row.get("has_counterexamples"):
        add_missing(
            "counterexample_domains_observed",
            "存在跨接收者或跨上下文调用样本",
            blocking=False,
            endpoint="pair",
            detail="部分调用点在不同上下文获取与释放，请核对是否应要求同一归属实例。",
        )

    blocking = [m for m in missing if m["blocking"]]
    can_promote = not blocking
    if not can_promote:
        level = "catalog_only"
    elif missing:
        level = "partial_executable"
    else:
        level = "executable"

    supported: list[Row] = []
    if can_promote:
        supported.extend(
            [
                {
                    "code": "leak_detection",
                    "label": "泄漏检测（未归还/未关闭）",
                    "detail": "跟踪局部获取并在返回/退出路径检查是否缺失配对释放。",
                },
                {
                    "code": "double_release_detection",
                    "label": "重复释放/重复关闭检测",
                    "detail": "同一对象/句柄被重复归还或重复关闭时产出告警。",
                },
                {
                    "code": "pair_mismatch_detection",
                    "label": "跨家族/错配释放检测",
                    "detail": "按已确认 pairs 与 resource_family 校验释放端点是否合法匹配。",
                },
            ]
        )
        if protocol != "handle":
            supported.append(
                {
                    "code": "uaf_detection",
                    "label": "释放后使用（UAF）检测",
                    "detail": "检测对象归还/销毁后的解引用或继续传入使用。",
                }
            )
        if ownership["same_instance_required"] and ownership["kind"] in {"parameter", "global"}:
            supported.append(
                {
                    "code": "same_domain_enforcement",
                    "label": "同一归属池/表实例约束",
                    "detail": "通过 resource_domain 校验释放调用传入的池/表实例与获取时一致。",
                }
            )
        if acq_carrier["kind"] == "output_argument":
            supported.append(
                {
                    "code": "output_argument_carrier",
                    "label": "输出参数载体与状态检查",
                    "detail": "跟踪输出参数接收的资源并检查使用前是否校验返回状态。",
                }
            )
        if protocol == "handle":
            supported.append(
                {
                    "code": "handle_validity_guard",
                    "label": "句柄有效性失败路径识别",
                    "detail": "按结构化句柄有效判据过滤失败返回分支并校验关闭参数有效性。",
                }
            )

    active_promoted = [r for r in (promoted_rows or []) if r.get("status") == "confirmed"]
    promoted_ids = sorted(str(r.get("id") or "") for r in active_promoted if r.get("id"))
    promoted = len(promoted_ids) >= 2
    current_digest = _spec_digest(protocol, spec, str(row.get("condition") or ""), str(row.get("note") or ""))
    expected_ids = (
        sorted(
            {
                _endpoint_contract_id(acquire_api, acq_role, root),
                _endpoint_contract_id(release_api, rel_role, root),
            }
        )
        if can_promote and acq_role and rel_role
        else []
    )
    promoted_stale = False
    if promoted:
        stored_digests = {
            (r.get("catalog_spec_digests") or {}).get(row["key"]) for r in active_promoted
        }
        promoted_stale = (
            not can_promote
            or stored_digests != {current_digest}
            or promoted_ids != expected_ids
        )

    def endpoint_summary(side: str, api: Mapping[str, Any], role: str | None) -> Row:
        side_missing = [m for m in missing if m["endpoint"] in {side, "pair"}]
        side_blocking = [m for m in side_missing if m["blocking"]]
        basis = (
            None
            if not can_promote
            else ("external_model" if api.get("declaration_only") else "expected_contract")
        )
        side_supported: list[str] = []
        if can_promote and role:
            side_supported.append(f"契约角色：{role}")
            if side == "acquire":
                side_supported.append(
                    f"输出参数载体 arg[{acq_carrier['argument_index']}]"
                    if acq_carrier["kind"] == "output_argument"
                    else "返回值载体"
                )
            else:
                side_supported.append(f"对象参数 arg[{rel_carrier['argument_index']}]")
            if ownership["same_instance_required"] and ownership["kind"] == "parameter":
                pidx = (
                    ownership["acquire_param_index"]
                    if side == "acquire"
                    else ownership["release_param_index"]
                )
                side_supported.append(f"归属域参数 arg[{pidx}]")
            elif ownership["same_instance_required"] and ownership["kind"] == "global":
                side_supported.append(f"全局归属域 {ownership['global_name']}")
        return {
            "name": str(api.get("name") or ""),
            "role": role if can_promote else None,
            "basis": basis,
            "executable": can_promote and not side_blocking,
            "supported_capabilities": side_supported,
            "missing_capabilities": [
                {k: m[k] for k in ("code", "label", "blocking", "detail")} for m in side_missing
            ],
        }

    contract_basis: str | None = None
    if can_promote:
        contract_basis = (
            "external_model"
            if (acquire_api.get("declaration_only") or release_api.get("declaration_only"))
            else "expected_contract"
        )

    return {
        "level": level,
        "label": SUPPORT_LEVELS[level],
        "can_promote": can_promote,
        "promoted": promoted,
        "promoted_stale": promoted_stale,
        "promoted_interface_ids": promoted_ids,
        "executable_roles": {
            "acquire": acq_role if can_promote else None,
            "release": rel_role if can_promote else None,
        },
        "contract_basis": contract_basis,
        "supported_capabilities": supported,
        "missing_capabilities": missing,
        "endpoints": {
            "acquire": endpoint_summary("acquire", acquire_api, acq_role),
            "release": endpoint_summary("release", release_api, rel_role),
        },
    }


def _compile_acquire_cases(spec: Mapping[str, Any]) -> list[Row]:
    sc = spec["success_condition"]
    kind = sc["kind"]
    ret = {"kind": "return"}
    if kind == "always":
        return [{"when": {"op": "true"}, "effect": "applies"}]
    if kind == "return_non_null":
        pred = compare(ret, "!=", None)
    elif kind == "return_nonnegative":
        pred = compare(ret, ">=", 0)
    elif kind == "return_zero":
        pred = compare(ret, "==", 0)
    elif kind == "return_nonzero":
        pred = compare(ret, "!=", 0)
    elif kind == "return_not_equal":
        pred = compare(ret, "!=", int(sc["invalid_value"]))
    else:
        raise ValueError("成立条件尚未结构化，无法编译为正式契约。")
    return [
        {"when": pred, "effect": "applies"},
        {"when": negate(pred), "effect": "no_effect"},
    ]


def _compile_release_cases(protocol: str, spec: Mapping[str, Any]) -> list[Row]:
    rel_idx = spec["release_carrier"]["argument_index"]
    if not _is_int_value(rel_idx):
        raise ValueError("释放对象参数索引缺失，无法编译为正式契约。")
    arg = {"kind": "argument", "index": int(rel_idx)}
    if protocol == "handle":
        hv = spec["handle_validity"]
        vkind = hv["kind"]
        if vkind == "nonnegative":
            pred = compare(arg, ">=", 0)
        elif vkind == "nonzero":
            pred = compare(arg, "!=", 0)
        elif vkind == "not_equal":
            pred = compare(arg, "!=", int(hv["invalid_value"]))
        else:
            raise ValueError("句柄有效性判据尚未结构化，无法编译为正式契约。")
    else:
        pred = compare(arg, "!=", None)
    return [
        {"when": pred, "effect": "applies"},
        {"when": negate(pred), "effect": "no_effect"},
    ]


def _compile_resource_domain(spec: Mapping[str, Any], side: str) -> Row | None:
    own = spec["ownership_domain"]
    if not own.get("same_instance_required"):
        return None
    if own["kind"] == "parameter":
        idx = own["acquire_param_index"] if side == "acquire" else own["release_param_index"]
        if not _is_int_value(idx):
            raise ValueError("归属域参数索引缺失，无法编译资源归属约束。")
        return {"root": "argument", "index": int(idx), "phase": "pre", "dereference": 0, "members": []}
    if own["kind"] == "global":
        name = str(own.get("global_name") or "").strip()
        if not name:
            raise ValueError("全局归属域名称为空，无法编译资源归属约束。")
        return {"root": "global", "name": name, "phase": "pre", "dereference": 0, "members": []}
    return None


def _compile_pair_interfaces(
    row: Mapping[str, Any],
    acquire_api: Mapping[str, Any],
    release_api: Mapping[str, Any],
    *,
    root: Path,
    target_id: str,
    evidence_ref: str,
    now: int,
) -> tuple[Row, Row]:
    protocol = str(row["protocol"])
    spec = row["protocol_spec"]
    acq_role, rel_role, effect_domain = _endpoint_roles(protocol)
    if not acq_role or not rel_role or not effect_domain:
        raise ValueError(f"协议类别 {PROTOCOLS.get(protocol, protocol)} 不支持转为正式契约。")

    acq_id = _endpoint_contract_id(acquire_api, acq_role, root)
    rel_id = _endpoint_contract_id(release_api, rel_role, root)
    if acq_id == rel_id:
        raise ValueError("获取接口与释放接口指向同一契约标识，无法配对。")

    family = str(row.get("resource_family") or "").strip() or f"catalog:{row['key'][:12]}"
    digest = _spec_digest(protocol, spec, str(row.get("condition") or ""), str(row.get("note") or ""))
    ref_base = str(evidence_ref or "").strip()
    row_evidence_ref = f"{ref_base}#catalog:{row['key']}" if ref_base else f"catalog:{row['key']}"
    note_parts = [f"资源目录转正（{PROTOCOLS.get(protocol, protocol)}）"]
    if row.get("condition"):
        note_parts.append(f"成立条件：{row['condition']}")
    if row.get("note"):
        note_parts.append(f"备注：{row['note']}")
    review_note = "；".join(note_parts)

    def build_endpoint(
        side: str,
        api: Mapping[str, Any],
        endpoint_id: str,
        peer_id: str,
        role: str,
        carrier: Row,
        cases: list[Row],
    ) -> Row:
        rel_path = _rel_file(str(api.get("file") or ""), root)
        if not rel_path:
            raise ValueError(f"{api.get('name') or side} 缺少源文件路径。")
        basis = "external_model" if api.get("declaration_only") else "expected_contract"
        variants: list[Row] = []
        if basis != "external_model":
            src_path = root / rel_path
            if not src_path.is_file():
                raise ValueError(f"找不到源文件 {rel_path}，无法生成源码校验摘要。")
            source_sha = file_sha256(src_path)
            seen_builds: dict[str, str] = {}
            for raw_var in api.get("variants") or [api]:
                build = str(raw_var.get("build_context_id") or "")
                usr = str(raw_var.get("usr") or "")
                if not build or not usr:
                    raise ValueError(f"{api.get('name') or side} 缺少精确构建实例信息。")
                if build in seen_builds and seen_builds[build] != usr:
                    raise ValueError(f"{api.get('name') or side} 在构建 {build} 下存在冲突符号。")
                if build in seen_builds:
                    continue
                seen_builds[build] = usr
                variant: Row = {
                    "build_context_id": build,
                    "usr": usr,
                    "identity_status": "exact",
                    "file": rel_path,
                    "source_sha256": source_sha,
                }
                if target_id:
                    variant["target_id"] = target_id
                variants.append(variant)
        effect_protocol: Row = {
            "catalog_protocol": protocol,
            "ownership_domain": deepcopy(spec["ownership_domain"]),
            "reclamation_scope": deepcopy(spec["reclamation_scope"]),
            "release_semantics": spec["release_semantics"],
        }
        if protocol == "handle":
            effect_protocol["handle_validity"] = deepcopy(spec["handle_validity"])
        effect: Row = {
            "domain": effect_domain,
            "role": role,
            "carrier": carrier,
            "resource_family": family,
            "strength": "must_under_guard",
            "protocol": effect_protocol,
        }
        res_domain = _compile_resource_domain(spec, side)
        if res_domain is not None:
            effect["resource_domain"] = res_domain
        compiled: Row = {
            "id": endpoint_id,
            "primitive": True,
            "status": "confirmed",
            "basis": basis,
            "catalog_promoted": True,
            "catalog_pair_keys": [row["key"]],
            "catalog_pair_peers": {row["key"]: peer_id},
            "catalog_spec_digests": {row["key"]: digest},
            "selector": {
                "kind": "function",
                "name": str(api["name"]),
                "file": rel_path,
                "usr": str(api["usr"]),
                "signature": str(api["signature"]),
            },
            "variants": variants,
            "effects": [effect],
            "cases": cases,
            "otherwise": "unknown",
            "pairs": [peer_id],
            "evidence_ref": row_evidence_ref,
            "review_note": review_note,
            "reviewed_at_epoch": now,
        }
        if basis != "external_model":
            stamp_reviewed_sources({"interfaces": [compiled]}, root)
        return compiled

    acq_carrier_spec = spec["acquire_carrier"]
    if acq_carrier_spec["kind"] == "output_argument":
        acq_carrier = {
            "root": "argument",
            "index": int(acq_carrier_spec["argument_index"]),
            "phase": "post",
            "dereference": 1,
            "members": [],
        }
    else:
        acq_carrier = {"root": "return", "phase": "post", "dereference": 0, "members": []}
    rel_carrier = {
        "root": "argument",
        "index": int(spec["release_carrier"]["argument_index"]),
        "phase": "pre",
        "dereference": 0,
        "members": [],
    }
    return (
        build_endpoint(
            "acquire",
            acquire_api,
            acq_id,
            rel_id,
            acq_role,
            acq_carrier,
            _compile_acquire_cases(spec),
        ),
        build_endpoint(
            "release",
            release_api,
            rel_id,
            acq_id,
            rel_role,
            rel_carrier,
            _compile_release_cases(protocol, spec),
        ),
    )


def _merge_catalog_interface(existing: Row, incoming: Row, *, pair_key: str) -> Row:
    """Merge a shared catalog-promoted endpoint (e.g. two allocators sharing one free)."""
    if existing.get("catalog_promoted") is not True:
        raise SemanticsConflict(
            f"接口 {incoming['selector']['name']} 已存在于正式语义契约中（{existing.get('id')}），请直接在语义文档中管理。"
        )
    other_keys = [k for k in (existing.get("catalog_pair_keys") or []) if k != pair_key]
    if not other_keys:
        return deepcopy(incoming)
    # Shared endpoint with another promoted pair: require compatible core semantics.
    existing_core = [
        {k: e.get(k) for k in ("domain", "role", "carrier", "resource_domain", "resource_family")}
        for e in (existing.get("effects") or [])
    ]
    incoming_core = [
        {k: e.get(k) for k in ("domain", "role", "carrier", "resource_domain", "resource_family")}
        for e in (incoming.get("effects") or [])
    ]
    if existing_core != incoming_core or existing.get("cases") != incoming.get("cases"):
        raise ValueError(
            f"共享端点 {incoming['selector']['name']} 与已转正的其他配对在载体、归属域或条件上冲突，请先统一协议后再转正。"
        )
    merged = deepcopy(existing)
    merged["status"] = "confirmed"
    merged["basis"] = incoming["basis"]
    merged["selector"] = deepcopy(incoming["selector"])
    merged["variants"] = deepcopy(incoming["variants"])
    merged["effects"] = deepcopy(incoming["effects"])
    merged["cases"] = deepcopy(incoming["cases"])
    merged["pairs"] = sorted(set(existing.get("pairs") or []) | set(incoming.get("pairs") or []))
    merged["catalog_pair_keys"] = sorted(set(other_keys) | {pair_key})
    peers_map = dict(existing.get("catalog_pair_peers") or {})
    peers_map.update(incoming.get("catalog_pair_peers") or {})
    merged["catalog_pair_peers"] = peers_map
    digests = dict(existing.get("catalog_spec_digests") or {})
    digests.update(incoming.get("catalog_spec_digests") or {})
    merged["catalog_spec_digests"] = digests
    merged["reviewed_at_epoch"] = incoming["reviewed_at_epoch"]
    merged["review_note"] = incoming["review_note"]
    return merged


def _describe(group: Row, pair: Row, endpoints: dict[str, Row]) -> tuple[Row, Row, Row]:
    """Use actual definitions and variants. Display order and model prose can change."""
    sides = []
    builds: set[str] = set()
    side_apis: dict[str, Row] = {}
    for side in ("acquire", "release"):
        api = endpoints.get(pair.get(side + "_id", ""))
        if not api or not api.get("usr") or not api.get("build_context_id"):
            raise SemanticsConflict("推荐配对缺少构建或符号身份，请重新发现。")
        side_apis[side] = api
        instances = api.get("variants") or [api]
        variants = sorted({(v["build_context_id"], v["usr"]) for v in instances})
        if any(not build or not usr for build, usr in variants):
            raise SemanticsConflict("推荐配对的构建实例不完整。")
        builds.update(build for build, _ in variants)
        sides.append(
            {
                "definition": api["definition_id"],
                "variants": variants,
                "signature": api.get("signature"),
                "macros": sorted(api.get("macro_definitions") or []),
            }
        )
    domain, kind = group["resource_family"], pair["kind"]
    key = canonical_digest([domain, kind, sides, pair.get("carrier"), pair.get("output_parameter")])
    protocol = "callback" if kind == "allocation" and domain.startswith("callback:") else kind
    resolved_protocol = protocol if protocol in PROTOCOLS else "custom"
    row = {
        "key": key,
        "group_id": group["id"],
        "pair_id": pair["id"],
        "acquire": pair["acquire"],
        "release": pair["release"],
        "resource_family": domain,
        "builds": sorted(builds),
        "protocol": resolved_protocol,
        "caller_count": pair.get("caller_count", 0),
        "paired_callers": pair.get("paired_callers", 0),
        "has_counterexamples": bool(pair.get("counterexamples")),
        "condition": pair.get("condition", ""),
        "note": "",
        "missing_evidence": group.get("missing_evidence", []),
        "scope": "catalog_only",
    }
    return row, side_apis["acquire"], side_apis["release"]


class CatalogReviews:
    """Read or update one project's directory and promote eligible pairs to formal contracts."""

    def __init__(
        self,
        config_path: Path,
        receipt: Row,
        *,
        document: Mapping[str, Any] | None = None,
    ):
        self.root = config_path.parent
        self.receipt = receipt
        from ..common.layout import resolve_existing_or_new

        name = "catalog-reviews-" + canonical_digest(config_path.name)[:20] + ".json"
        self.path = resolve_existing_or_new(
            self.root, f".zscope/semantics/{name}", f".zscope_snapshots/semantics/{name}"
        )
        if self.path.is_symlink() or not self.path.resolve().is_relative_to(self.root):
            raise SemanticsConflict("目录登记文件必须位于当前工程内。")
        self.events: list[Row] = []
        if self.path.exists():
            saved = json.loads(self.path.read_text(encoding="utf-8"))
            if (
                not isinstance(saved, dict)
                or saved.get("schema") != SCHEMA
                or not isinstance(saved.get("events"), list)
                or any(
                    not isinstance(e, dict)
                    or not isinstance(e.get("key"), str)
                    or e.get("decision") not in DECISIONS
                    for e in saved["events"]
                )
            ):
                raise SemanticsConflict("目录登记文件格式异常，已保留原文件。")
            self.events = saved["events"]
        latest = {event["key"]: event for event in self.events}
        promoted_by_pair, manual_by_usr_role = _promoted_index(document)
        self._promoted_by_pair = promoted_by_pair
        self._manual_by_usr_role = manual_by_usr_role
        self.current: dict[str, Row] = {}
        self.relations: dict[str, Row] = {}
        self.relation_groups: dict[str, list[Row]] = {}
        self._relation_meta: dict[str, tuple[Row, Row, list[Row]]] = {}
        self.custom_labels: dict[str, str] = {}
        prior_relations = {
            (e.get("category"), e.get("family"), e.get("title"))
            for e in latest.values()
            if e.get("relation_id") and e.get("decision") != "unreviewed"
        }
        for group in receipt.get("api_directory", {}).get("groups", []):
            by_id: dict[str, Row] = {
                m["definition_id"]: m
                for m in group.get("interfaces", [])
                if isinstance(m, dict) and m.get("definition_id")
            }
            for relation in group["relations"]:
                key = "api:" + relation["id"]
                previous = latest.get(key)
                members = [
                    by_id[mid]
                    for mid in (relation.get("member_ids") or [])
                    if mid in by_id
                ]
                entry: Row = {
                    "key": key,
                    "group_id": group["id"],
                    "relation_id": relation["id"],
                    "category": group["category"],
                    "title": relation["title"],
                    "family": group["name"],
                    "basis": relation["basis"],
                    "kind": str(relation.get("kind") or "single"),
                    "roles": list(relation.get("roles") or []),
                    "caller_count": relation["caller_count"],
                    "builds": relation["builds"],
                    "scope": "catalog_only",
                    "decision": "unreviewed",
                    "custom_label": "",
                    "note": "",
                    "condition": "",
                    "needs_recheck": previous is None and (
                        group["category"], group["name"], relation["title"]
                    ) in prior_relations,
                    "missing_evidence": group.get("missing_evidence", []),
                }
                if previous:
                    entry.update({k: previous[k] for k in (
                        "decision", "reviewed_at", "source", "custom_label", "note", "condition"
                    ) if k in previous})
                promoted_rows = promoted_by_pair.get(key, [])
                support = assess_relation_support(
                    group,
                    relation,
                    members,
                    root=self.root,
                    relation_key=key,
                    promoted_rows=promoted_rows,
                    manual_by_usr_role=manual_by_usr_role,
                    condition=entry["condition"],
                    note=entry["note"],
                )
                promoted_fingerprint = sorted(
                    (
                        str(r.get("id") or ""),
                        str(r.get("status") or ""),
                        (r.get("catalog_spec_digests") or {}).get(key),
                    )
                    for r in promoted_rows
                )
                entry["support"] = support
                entry["scope"] = "executable_contract" if support["promoted"] else "catalog_only"
                entry["row_version"] = canonical_digest([key, previous, promoted_fingerprint])
                self.relations[key] = entry
                self.relation_groups.setdefault(group["id"], []).append(entry)
                self._relation_meta[key] = (group, relation, members)
                if entry["decision"] == "registered" and entry["custom_label"]:
                    self.custom_labels[group["id"]] = entry["custom_label"]
        self.by_group: dict[str, dict[str, Row]] = {}
        self._meta: dict[str, tuple[Row, Row, Row, Row]] = {}
        for group in receipt.get("recommended_groups", []):
            endpoints = {api["definition_id"]: api for api in group["interfaces"]}
            for pair in (*group.get("primary_pairs", []), *group.get("other_pairs", [])):
                row, acquire_api, release_api = _describe(group, pair, endpoints)
                key = row["key"]
                peers = self.by_group.setdefault(group["id"], {})
                if key in self.current or row["pair_id"] in peers:
                    raise SemanticsConflict("目录配对身份重复，请重新发现。")
                previous = latest.get(key)
                row["decision"] = "unreviewed"
                if previous:
                    for field in ("decision", "reviewed_at", "source"):
                        if field in previous:
                            row[field] = previous[field]
                    if previous["decision"] != "unreviewed":
                        for field in ("protocol", "condition", "note"):
                            if field in previous:
                                row[field] = previous[field]
                default_spec = _default_protocol_spec(
                    group, pair, acquire_api, release_api, row["protocol"]
                )
                saved_spec = (
                    previous.get("protocol_spec")
                    if previous and previous["decision"] != "unreviewed"
                    else None
                )
                if isinstance(saved_spec, Mapping):
                    try:
                        row["protocol_spec"] = _normalize_protocol_spec(
                            saved_spec, default_spec, row["protocol"], acquire_api, release_api
                        )
                    except ValueError:
                        row["protocol_spec"] = default_spec
                else:
                    row["protocol_spec"] = default_spec
                promoted_rows = promoted_by_pair.get(key, [])
                support = assess_pair_support(
                    row,
                    acquire_api,
                    release_api,
                    root=self.root,
                    promoted_rows=promoted_rows,
                    manual_by_usr_role=manual_by_usr_role,
                )
                row["support"] = support
                row["scope"] = "executable_contract" if support["promoted"] else "catalog_only"
                promoted_fingerprint = sorted(
                    (
                        str(r.get("id") or ""),
                        str(r.get("status") or ""),
                        (r.get("catalog_spec_digests") or {}).get(key),
                    )
                    for r in promoted_rows
                )
                row["row_version"] = canonical_digest([key, previous, promoted_fingerprint])
                self.current[key] = row
                peers[row["pair_id"]] = row
                self._meta[key] = (group, pair, acquire_api, release_api)

    def group_label(self, group_id: str) -> str:
        rows = self.relation_groups.get(group_id) or list(self.by_group.get(group_id, {}).values())
        if not rows:
            return "推荐 · 待核实"
        promoted_count = sum(1 for row in rows if row.get("support", {}).get("promoted"))
        if promoted_count == len(rows):
            return "已转正式契约"
        if promoted_count > 0:
            return "部分已转契约"
        states = {row["decision"] for row in rows}
        if len(states) > 1:
            return "部分已处理" if "unreviewed" in states else "已处理"
        return {
            "registered": "已登记 · 仅目录",
            "ignored": "已忽略",
            "unreviewed": "推荐 · 待核实",
        }[next(iter(states), "unreviewed")]

    def counts(self) -> dict[str, int]:
        counts = Counter(row["decision"] for row in self.current.values())
        return {decision: counts[decision] for decision in DECISIONS}

    def contract_counts(self) -> dict[str, int]:
        levels = Counter(row["support"]["level"] for row in self.current.values())
        promoted = sum(1 for row in self.current.values() if row["support"]["promoted"])
        return {
            "executable": levels["executable"],
            "partial_executable": levels["partial_executable"],
            "catalog_only": levels["catalog_only"],
            "promoted": promoted,
        }

    def directory_contract_counts(self) -> dict[str, int]:
        levels = Counter(row["support"]["level"] for row in self.relations.values())
        promoted = sum(1 for row in self.relations.values() if row["support"]["promoted"])
        return {
            "executable": levels["executable"],
            "partial_executable": levels["partial_executable"],
            "catalog_only": levels["catalog_only"],
            "promoted": promoted,
        }

    def filter_groups(self, groups: list[Row], decision: str) -> list[Row]:
        if decision not in DECISIONS:
            raise ValueError("无效的目录登记状态。")
        matches = []
        for group in groups:
            if "relations" in group:
                kept = [r for r in group["relations"]
                        if self.relations["api:" + r["id"]]["decision"] == decision]
                if kept:
                    matches.append({**group, "relations": kept})
                continue
            ids = {
                k
                for k, row in self.by_group.get(group["id"], {}).items()
                if row["decision"] == decision
            }
            if not ids:
                continue
            # Keep the original machine receipt, including its ranking, immutable.
            matches.append(
                {
                    **group,
                    **{
                        key: [p for p in group.get(key, []) if p["id"] in ids]
                        for key in ("primary_pairs", "other_pairs")
                    },
                }
            )
        return matches

    def annotate_groups(self, groups: list[Row]) -> list[Row]:
        return [
            {**g, "custom_label": self.custom_labels[g["id"]],
             "status": "directory", "featured": True}
            if g["category"] == "custom" and g["id"] in self.custom_labels else g
            for g in groups
        ]

    def page(self, groups: list[Row]) -> Row:
        directory = self.receipt.get("api_directory") or {}
        details = directory.get("details") or {}
        return {
            "category_labels": CATEGORIES, "entry_kind_labels": KINDS, "macro_labels": MACRO_FORMS,
            "directory_summary": directory.get("summary", {}),
            "directory_builds": directory_builds(
                (self.receipt.get("workflow") or {}).get("contexts", []), groups, details
            ),
            "directory_details": {g["id"]: details[g["id"]] for g in groups if g.get("id") in details},
            "custom_categories": sorted(set(self.custom_labels.values())),
            "relation_reviews": [
                {**self.relations["api:" + r["id"]], "group_id": group["id"]}
                for group in groups for r in group.get("relations", [])
            ],
            "relation_counts": dict(Counter(r["decision"] for r in self.relations.values())),
            "directory_contract_counts": self.directory_contract_counts(),
            "pair_reviews": [
                self.by_group[group["id"]][pair["id"]]
                for group in groups
                if group.get("status") == "recommended"
                for pair in (*group.get("primary_pairs", []), *group.get("other_pairs", []))
            ],
            "review_counts": self.counts(),
            "contract_counts": self.contract_counts(),
            "protocol_labels": PROTOCOLS,
            "protocol_spec_labels": PROTOCOL_SPEC_LABELS,
            "support_labels": SUPPORT_LEVELS,
        }

    def _apply_edits(
        self,
        current: Row,
        item: Mapping[str, Any],
        *,
        promoted_rows: list[Row] | None = None,
        manual_by_usr_role: Mapping[tuple[str, str], Row] | None = None,
    ) -> Row:
        group, pair, acquire_api, release_api = self._meta[current["key"]]
        update = deepcopy(current)
        for field in ("decision", "protocol", "condition", "note"):
            if field in item:
                update[field] = item[field]
        if update["protocol"] not in PROTOCOLS:
            raise ValueError("未知的资源协议。")
        if any(not isinstance(update[k], str) for k in ("note", "condition")):
            raise ValueError("成立条件和备注必须为文本。")
        base_spec = (
            _default_protocol_spec(group, pair, acquire_api, release_api, update["protocol"])
            if update["protocol"] != current["protocol"]
            else current["protocol_spec"]
        )
        if "protocol_spec" in item:
            update["protocol_spec"] = _normalize_protocol_spec(
                item["protocol_spec"], base_spec, update["protocol"], acquire_api, release_api
            )
        else:
            update["protocol_spec"] = base_spec
        update["support"] = assess_pair_support(
            update,
            acquire_api,
            release_api,
            root=self.root,
            promoted_rows=promoted_rows,
            manual_by_usr_role=manual_by_usr_role,
        )
        return update

    def _relation_update(self, item: Row, preview: bool) -> Row | None:
        current = self.relations.get(item["key"])
        if current is None or current["row_version"] != item.get("row_version"):
            raise SemanticsConflict("接口或登记已变化，请刷新目录。")
        edits = {"note", "condition", "custom_label"}
        if set(item) - {"key", "row_version", "decision"} - edits:
            raise ValueError("接口关系仅支持目录登记。")
        decision = item.get("decision")
        if not isinstance(decision, str) or decision not in DECISIONS:
            raise ValueError("未知的登记操作。")
        if current["support"]["promoted"] and decision in {"ignored", "unreviewed"}:
            raise ValueError("该接口关系已转为正式契约，请先撤销正式契约再忽略或撤销目录决定。")
        if decision == "unreviewed" and edits.intersection(item):
            raise ValueError("撤销时不能同时编辑说明。")
        if any(not isinstance(item[k], str) for k in edits.intersection(item)):
            raise ValueError("目录说明必须为文本。")
        update = {**deepcopy(current), **item}
        if decision == "unreviewed":
            update.update(note="", condition="", custom_label="")
        label = update["custom_label"].strip()
        if label and (len(label) > 64 or current["category"] != "custom" or not label.isprintable()):
            raise ValueError("仅自定义协议可填写 1–64 字的类别名称。")
        if current["category"] == "custom" and decision == "registered" and not label:
            raise ValueError("请确认或填写项目类别名称。")
        update["custom_label"] = label
        group, relation, members = self._relation_meta[item["key"]]
        update["support"] = assess_relation_support(
            group,
            relation,
            members,
            root=self.root,
            relation_key=item["key"],
            promoted_rows=self._promoted_by_pair.get(item["key"], []),
            manual_by_usr_role=self._manual_by_usr_role,
            condition=update["condition"],
            note=update["note"],
        )
        comparable = ("decision", "note", "condition", "custom_label")
        if all(update[k] == current[k] for k in comparable):
            return None
        if preview:
            update["previous"] = {k: current[k] for k in (*edits, "decision")}
        return update

    def review(self, payload: Row, *, source: str) -> Row:
        items = payload.get("items")
        if not isinstance(items, list) or not 1 <= len(items) <= 100:
            raise ValueError("请明确选择 1–100 条目录关系。")
        changes: list[Row] = []
        unchanged = []
        seen: set[str] = set()
        for item in items:
            if isinstance(item, dict) and str(item.get("key", "")).startswith("api:"):
                key = item["key"]
                if key in seen:
                    raise ValueError("目录关系重复。")
                seen.add(key)
                relation = self._relation_update(item, bool(payload.get("preview")))
                if relation is None:
                    unchanged.append(key)
                else:
                    changes.append(relation)
                continue
            if not isinstance(item, dict) or set(item) - {
                "key",
                "row_version",
                "decision",
                "condition",
                "protocol",
                "note",
                "protocol_spec",
            }:
                raise ValueError("只能编辑目录中的协议类别、结构化协议、成立条件和备注。")
            key = item.get("key")
            if not isinstance(key, str) or key in seen:
                raise ValueError("配对标识无效或重复。")
            seen.add(key)
            current = self.current.get(key)
            if current is None or current["row_version"] != item.get("row_version"):
                raise SemanticsConflict("配对或人工决定已变化，请刷新目录。")
            decision = item.get("decision")
            if decision not in DECISIONS:
                raise ValueError("未知的目录登记操作。")
            if current["support"]["promoted"] and decision in {"ignored", "unreviewed"}:
                raise ValueError("该配对已转为正式契约，请先撤销正式契约再忽略或撤销目录决定。")
            if decision == "unreviewed" and set(item) & {
                "condition",
                "protocol",
                "note",
                "protocol_spec",
            }:
                raise ValueError("撤销决定时不能同时编辑说明。")
            if decision == "unreviewed":
                group, pair, acquire_api, release_api = self._meta[key]
                default_row, _, _ = _describe(
                    group, pair, {api["definition_id"]: api for api in group["interfaces"]}
                )
                default_spec = _default_protocol_spec(
                    group, pair, acquire_api, release_api, default_row["protocol"]
                )
                update = {
                    **deepcopy(current),
                    "decision": "unreviewed",
                    "protocol": default_row["protocol"],
                    "condition": default_row["condition"],
                    "note": "",
                    "protocol_spec": default_spec,
                }
                update["support"] = assess_pair_support(
                    update, acquire_api, release_api, root=self.root
                )
            else:
                update = self._apply_edits(
                    current,
                    item,
                    promoted_rows=self._promoted_by_pair.get(key, []),
                    manual_by_usr_role=self._manual_by_usr_role,
                )
            comparable = ("decision", "protocol", "condition", "note", "protocol_spec")
            if all(update[k] == current[k] for k in comparable):
                unchanged.append(key)
                continue
            if payload.get("preview"):
                update["previous"] = {k: deepcopy(current[k]) for k in comparable}
            changes.append(update)
        preview = bool(payload.get("preview"))
        if not preview and changes:
            now = int(time.time())
            persisted = []
            for change in changes:
                event = {
                    k: deepcopy(v)
                    for k, v in change.items()
                    if k not in {"support", "previous"}
                }
                event.update(
                    source=source, reviewed_at=now, evidence_version=payload["evidence_version"]
                )
                change.update(
                    source=source, reviewed_at=now, evidence_version=payload["evidence_version"]
                )
                persisted.append(event)
            atomic_json(self.path, {"schema": SCHEMA, "events": [*self.events, *persisted]})
        return {
            "valid": True,
            "scope": "catalog_only",
            "saved": not preview,
            "count": len(changes),
            "unchanged": unchanged,
            "changes": changes,
        }

    def promote(
        self,
        payload: Row,
        document: Mapping[str, Any],
        *,
        path: Path,
        expected_revision: str,
        target_id: str,
        source: str,
    ) -> Row:
        items = payload.get("items")
        if not isinstance(items, list) or not 1 <= len(items) <= 100:
            raise ValueError("请明确选择 1–100 对推荐接口。")
        preview = bool(payload.get("preview"))
        candidate = deepcopy(dict(document))
        prior_decisions = decisions_digest(candidate)
        evidence_ref = str((candidate.get("discovery_receipt") or {}).get("evidence_ref") or "")
        promoted_by_pair, manual_by_usr_role = _promoted_index(candidate)
        now = int(time.time())

        changes: list[Row] = []
        unchanged: list[str] = []
        touched_ids: set[str] = set()
        seen: set[str] = set()
        new_events: list[Row] = []

        for item in items:
            if isinstance(item, dict) and isinstance(item.get("key"), str) and item["key"].startswith("api:"):
                if set(item) - {"key", "row_version", "action", "condition", "note"}:
                    raise ValueError("接口目录正式契约操作仅支持 key、row_version、action、condition 和 note。")
                key = item["key"]
                if key in seen:
                    raise ValueError("接口关系标识重复。")
                seen.add(key)
                current = self.relations.get(key)
                if current is None or current["row_version"] != item.get("row_version"):
                    raise SemanticsConflict("接口关系、目录登记或正式契约已变化，请刷新目录。")
                action = item.get("action")
                if action not in PROMOTE_ACTIONS:
                    raise ValueError("未知的正式契约操作，仅支持 promote 或 demote。")
                if action == "demote" and set(item) & {"condition", "note"}:
                    raise ValueError("撤销正式契约时不能同时编辑说明。")
                group, relation, members = self._relation_meta[key]
                if action == "promote":
                    if current["decision"] == "ignored":
                        raise ValueError("已忽略的接口关系请先撤销忽略后再转为正式契约。")
                    edited = deepcopy(current)
                    edited["decision"] = "registered"
                    for field in ("condition", "note"):
                        if field in item:
                            if not isinstance(item[field], str):
                                raise ValueError("成立条件和备注必须为文本。")
                            edited[field] = item[field]
                    support = assess_relation_support(
                        group,
                        relation,
                        members,
                        root=self.root,
                        relation_key=key,
                        promoted_rows=promoted_by_pair.get(key, []),
                        manual_by_usr_role=manual_by_usr_role,
                        condition=edited["condition"],
                        note=edited["note"],
                    )
                    edited["support"] = support
                    if not support["can_promote"]:
                        reasons = "；".join(
                            m["label"] for m in support["missing_capabilities"] if m["blocking"]
                        ) or "缺少静态执行映射"
                        raise ValueError(f"{edited['title']} 尚不能转为正式契约：{reasons}")
                    if (
                        support["promoted"]
                        and not support["promoted_stale"]
                        and all(edited[k] == current[k] for k in ("decision", "condition", "note"))
                    ):
                        unchanged.append(key)
                        continue
                    compiled_rows = compile_relation_interfaces(
                        group,
                        relation,
                        members,
                        root=self.root,
                        relation_key=key,
                        target_id=target_id,
                        evidence_ref=evidence_ref,
                        now=now,
                        condition=edited["condition"],
                        note=edited["note"],
                    )
                    interfaces = list(candidate["interfaces"])
                    by_id = {str(r.get("id") or ""): idx for idx, r in enumerate(interfaces)}
                    for compiled in compiled_rows:
                        cid = compiled["id"]
                        c_usr = compiled["selector"]["usr"]
                        c_role = compiled["effects"][0]["role"]
                        conflict = manual_by_usr_role.get((c_usr, c_role))
                        if conflict is not None and conflict.get("id") != cid:
                            raise SemanticsConflict(
                                f"接口 {compiled['selector']['name']} 已存在于正式语义契约中（{conflict.get('id')}），请直接在语义文档中管理。"
                            )
                        if cid in by_id:
                            idx = by_id[cid]
                            interfaces[idx] = _merge_catalog_interface(
                                interfaces[idx], compiled, pair_key=key
                            )
                        else:
                            by_id[cid] = len(interfaces)
                            interfaces.append(compiled)
                        touched_ids.add(cid)
                    new_ids = {r["id"] for r in compiled_rows}
                    interfaces = _detach_pair_from_interfaces(interfaces, key, keep_ids=new_ids)
                    candidate["interfaces"] = interfaces
                    promoted_by_pair, manual_by_usr_role = _promoted_index(candidate)
                    edited["support"] = assess_relation_support(
                        group,
                        relation,
                        members,
                        root=self.root,
                        relation_key=key,
                        promoted_rows=promoted_by_pair.get(key, []),
                        manual_by_usr_role=manual_by_usr_role,
                        condition=edited["condition"],
                        note=edited["note"],
                    )
                    edited["scope"] = "executable_contract"
                    change = {
                        **edited,
                        "action": "promote",
                        "interface_ids": [r["id"] for r in compiled_rows],
                        "compiled_interfaces": [
                            {
                                "id": r["id"],
                                "name": r["selector"]["name"],
                                "role": r["effects"][0]["role"],
                                "basis": r["basis"],
                                "resource_family": r["effects"][0].get("resource_family", ""),
                                "resource_domain": r["effects"][0].get("resource_domain"),
                                "pairs": r["pairs"],
                            }
                            for r in compiled_rows
                        ],
                    }
                    if preview:
                        change["previous"] = {
                            "promoted": current["support"]["promoted"],
                            "promoted_stale": current["support"]["promoted_stale"],
                            "decision": current["decision"],
                            "condition": current["condition"],
                            "note": current["note"],
                        }
                    changes.append(change)
                    event = {
                        k: deepcopy(v)
                        for k, v in edited.items()
                        if k not in {"support", "previous"}
                    }
                    event.update(
                        source=source,
                        reviewed_at=now,
                        evidence_version=payload["evidence_version"],
                    )
                    new_events.append(event)
                else:
                    if not current["support"]["promoted"]:
                        unchanged.append(key)
                        continue
                    old_ids = list(current["support"]["promoted_interface_ids"])
                    candidate["interfaces"] = _detach_pair_from_interfaces(
                        list(candidate["interfaces"]), key
                    )
                    touched_ids.update(old_ids)
                    promoted_by_pair, manual_by_usr_role = _promoted_index(candidate)
                    updated = deepcopy(current)
                    updated["support"] = assess_relation_support(
                        group,
                        relation,
                        members,
                        root=self.root,
                        relation_key=key,
                        promoted_rows=promoted_by_pair.get(key, []),
                        manual_by_usr_role=manual_by_usr_role,
                        condition=updated["condition"],
                        note=updated["note"],
                    )
                    updated["scope"] = "catalog_only"
                    change = {
                        **updated,
                        "action": "demote",
                        "interface_ids": old_ids,
                        "compiled_interfaces": [],
                    }
                    if preview:
                        change["previous"] = {
                            "promoted": True,
                            "promoted_stale": current["support"]["promoted_stale"],
                            "decision": current["decision"],
                            "condition": current["condition"],
                            "note": current["note"],
                        }
                    changes.append(change)
                continue

            if not isinstance(item, dict) or set(item) - {
                "key",
                "row_version",
                "action",
                "condition",
                "protocol",
                "note",
                "protocol_spec",
            }:
                raise ValueError("正式契约操作仅支持 key、row_version、action 及协议编辑字段。")
            key = item.get("key")
            if not isinstance(key, str) or key in seen:
                raise ValueError("配对标识无效或重复。")
            seen.add(key)
            current = self.current.get(key)
            if current is None or current["row_version"] != item.get("row_version"):
                raise SemanticsConflict("配对、目录登记或正式契约已变化，请刷新目录。")
            action = item.get("action")
            if action not in PROMOTE_ACTIONS:
                raise ValueError("未知的正式契约操作，仅支持 promote 或 demote。")
            if action == "demote" and set(item) & {
                "condition",
                "protocol",
                "note",
                "protocol_spec",
            }:
                raise ValueError("撤销正式契约时不能同时编辑协议。")

            group, pair, acquire_api, release_api = self._meta[key]
            if action == "promote":
                if current["decision"] == "ignored":
                    raise ValueError("已忽略的配对请先撤销忽略后再转为正式契约。")
                edited = self._apply_edits(
                    current,
                    {**item, "decision": "registered"},
                    promoted_rows=promoted_by_pair.get(key, []),
                    manual_by_usr_role=manual_by_usr_role,
                )
                support = edited["support"]
                if not support["can_promote"]:
                    reasons = "；".join(
                        m["label"] for m in support["missing_capabilities"] if m["blocking"]
                    )
                    raise ValueError(f"{edited['acquire']} / {edited['release']} 尚不能转为正式契约：{reasons}")
                if support["promoted"] and not support["promoted_stale"] and all(
                    edited[k] == current[k]
                    for k in ("decision", "protocol", "condition", "note", "protocol_spec")
                ):
                    unchanged.append(key)
                    continue

                acq_row, rel_row = _compile_pair_interfaces(
                    edited,
                    acquire_api,
                    release_api,
                    root=self.root,
                    target_id=target_id,
                    evidence_ref=evidence_ref,
                    now=now,
                )
                interfaces = list(candidate["interfaces"])
                by_id = {str(r.get("id") or ""): idx for idx, r in enumerate(interfaces)}
                # Check manual conflict against current candidate interfaces as well.
                for compiled in (acq_row, rel_row):
                    cid = compiled["id"]
                    c_usr = compiled["selector"]["usr"]
                    c_role = compiled["effects"][0]["role"]
                    conflict = manual_by_usr_role.get((c_usr, c_role))
                    if conflict is not None and conflict.get("id") != cid:
                        raise SemanticsConflict(
                            f"接口 {compiled['selector']['name']} 已存在于正式语义契约中（{conflict.get('id')}），请直接在语义文档中管理。"
                        )
                    if cid in by_id:
                        idx = by_id[cid]
                        interfaces[idx] = _merge_catalog_interface(
                            interfaces[idx], compiled, pair_key=key
                        )
                    else:
                        by_id[cid] = len(interfaces)
                        interfaces.append(compiled)
                    touched_ids.add(cid)
                # If an earlier promotion of the same pair used different IDs (e.g. protocol switched handle <-> pool), detach old IDs.
                new_ids = {acq_row["id"], rel_row["id"]}
                interfaces = _detach_pair_from_interfaces(interfaces, key, keep_ids=new_ids)
                candidate["interfaces"] = interfaces
                promoted_by_pair, manual_by_usr_role = _promoted_index(candidate)
                edited["support"] = assess_pair_support(
                    edited,
                    acquire_api,
                    release_api,
                    root=self.root,
                    promoted_rows=promoted_by_pair.get(key, []),
                    manual_by_usr_role=manual_by_usr_role,
                )
                edited["scope"] = "executable_contract"
                change = {
                    **edited,
                    "action": "promote",
                    "interface_ids": [acq_row["id"], rel_row["id"]],
                    "compiled_interfaces": [
                        {
                            "id": r["id"],
                            "name": r["selector"]["name"],
                            "role": r["effects"][0]["role"],
                            "basis": r["basis"],
                            "resource_family": r["effects"][0].get("resource_family", ""),
                            "resource_domain": r["effects"][0].get("resource_domain"),
                            "pairs": r["pairs"],
                        }
                        for r in (acq_row, rel_row)
                    ],
                }
                if preview:
                    change["previous"] = {
                        "promoted": current["support"]["promoted"],
                        "promoted_stale": current["support"]["promoted_stale"],
                        "decision": current["decision"],
                        "protocol": current["protocol"],
                        "condition": current["condition"],
                        "note": current["note"],
                        "protocol_spec": deepcopy(current["protocol_spec"]),
                    }
                changes.append(change)
                event = {
                    k: deepcopy(v)
                    for k, v in edited.items()
                    if k not in {"support", "previous"}
                }
                event.update(
                    source=source,
                    reviewed_at=now,
                    evidence_version=payload["evidence_version"],
                )
                new_events.append(event)
            else:
                if not current["support"]["promoted"]:
                    unchanged.append(key)
                    continue
                old_ids = list(current["support"]["promoted_interface_ids"])
                candidate["interfaces"] = _detach_pair_from_interfaces(
                    list(candidate["interfaces"]), key
                )
                touched_ids.update(old_ids)
                promoted_by_pair, manual_by_usr_role = _promoted_index(candidate)
                updated = deepcopy(current)
                updated["support"] = assess_pair_support(
                    updated,
                    acquire_api,
                    release_api,
                    root=self.root,
                    promoted_rows=promoted_by_pair.get(key, []),
                    manual_by_usr_role=manual_by_usr_role,
                )
                updated["scope"] = "catalog_only"
                change = {
                    **updated,
                    "action": "demote",
                    "interface_ids": old_ids,
                    "compiled_interfaces": [],
                }
                if preview:
                    change["previous"] = {
                        "promoted": True,
                        "promoted_stale": current["support"]["promoted_stale"],
                        "decision": current["decision"],
                        "protocol": current["protocol"],
                        "condition": current["condition"],
                        "note": current["note"],
                        "protocol_spec": deepcopy(current["protocol_spec"]),
                    }
                changes.append(change)

        if changes:
            # Validate full candidate document before touching disk (even on preview!).
            validate_project_semantics(candidate, allow_unbound_primitive_proposals=False)
            if not preview:
                receipt_doc = candidate.get("discovery_receipt") or {}
                new_decisions = decisions_digest(candidate)
                if (
                    receipt_doc.get("review_policy") == REVIEW_POLICY
                    and receipt_doc.get("discovery_decisions_digest") == prior_decisions
                ):
                    receipt_doc["discovery_decisions_digest"] = new_decisions
                human_review = receipt_doc.get("human_review")
                if (
                    isinstance(human_review, dict)
                    and human_review.get("decisions_digest") == prior_decisions
                    and human_review.get("evidence_ref") == evidence_ref
                ):
                    human_review["decisions_digest"] = new_decisions
                    human_review["completed_at_epoch"] = now
                save_document(
                    path,
                    candidate,
                    expected_revision=expected_revision,
                    root=self.root,
                    allow_proposals=False,
                )
                if new_events:
                    atomic_json(
                        self.path, {"schema": SCHEMA, "events": [*self.events, *new_events]}
                    )

        return {
            "valid": True,
            "scope": "executable_contract",
            "saved": not preview,
            "count": len(changes),
            "unchanged": unchanged,
            "changes": changes,
            "promoted_interface_ids": sorted(touched_ids),
        }


def _detach_pair_from_interfaces(
    interfaces: list[Row],
    pair_key: str,
    *,
    keep_ids: set[str] | None = None,
) -> list[Row]:
    keep = keep_ids or set()
    kept: list[Row] = []
    removed_ids: set[str] = set()
    for row in interfaces:
        row_id = str(row.get("id") or "")
        if row.get("catalog_promoted") is True and row_id not in keep:
            keys = [k for k in (row.get("catalog_pair_keys") or []) if k != pair_key]
            if len(keys) != len(row.get("catalog_pair_keys") or []):
                if not keys:
                    removed_ids.add(row_id)
                    continue
                updated = deepcopy(row)
                updated["catalog_pair_keys"] = keys
                peers_map = dict(updated.get("catalog_pair_peers") or {})
                removed_peer = peers_map.pop(pair_key, None)
                updated["catalog_pair_peers"] = peers_map
                if removed_peer and removed_peer not in peers_map.values():
                    updated["pairs"] = [p for p in (updated.get("pairs") or []) if p != removed_peer]
                digests = dict(updated.get("catalog_spec_digests") or {})
                digests.pop(pair_key, None)
                updated["catalog_spec_digests"] = digests
                kept.append(updated)
                continue
        kept.append(row)
    if not removed_ids:
        return kept
    cleaned: list[Row] = []
    for row in kept:
        pairs = list(row.get("pairs") or [])
        overlap = [pid for pid in pairs if pid in removed_ids]
        if overlap:
            if row.get("catalog_promoted") is True:
                updated = deepcopy(row)
                updated["pairs"] = [pid for pid in pairs if pid not in removed_ids]
                cleaned.append(updated)
                continue
            raise SemanticsConflict(
                f"正式契约条目 {row.get('id')} 仍引用待撤销的目录接口（{', '.join(overlap)}），请先在语义文档中解除引用。"
            )
        cleaned.append(row)
    return cleaned
