"""Build deterministic document-query obligations from candidate metadata."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import PurePosixPath
import re
from typing import Any, Iterable, List, Mapping, Optional, Sequence, Tuple

_FACT_KIND_TERMS = {
    "input_range": ("range", "min", "max", "limit", "bounds", "上限", "下限", "范围"),
    "input_format": ("format", "syntax", "encoding", "格式", "编码"),
    "caller_precondition": ("precondition", "before", "require", "前置", "调用前"),
    "return_contract": ("return", "result", "返回", "结果"),
    "error_contract": ("error", "failure", "status", "错误", "失败"),
    "nullability": ("null", "nullable", "nonnull", "空", "非空"),
    "size_contract": ("size", "length", "capacity", "大小", "长度", "容量"),
    "requires_lock": ("lock", "mutex", "synchronize", "锁", "互斥"),
    "protects_state": ("protect", "guard", "state", "保护", "状态"),
    "lock_order": ("lock order", "ordering", "deadlock", "锁顺序", "死锁"),
    "ownership_acquire": ("acquire", "ownership", "取得", "所有权"),
    "ownership_release": ("release", "free", "destroy", "释放", "销毁"),
    "ownership_transfer": ("transfer", "borrow", "转移", "借用"),
}

# Validator evidence uses ``value_range`` while the Wiki contract calls the
# same obligation ``input_range``.  Keep the source-index query vocabulary
# canonical without requiring callers to know the Wiki-specific spelling.
_OBLIGATION_KIND_ALIASES = {
    "value_range": "input_range",
}


def canonical_obligation_kind(value: str) -> str:
    return _OBLIGATION_KIND_ALIASES.get(str(value or "").strip(), str(value or "").strip())


def _clean_items(values: Any) -> Tuple[str, ...]:
    if values is None:
        return ()
    if isinstance(values, str):
        values = [values]
    if not isinstance(values, (list, tuple, set)):
        return ()
    result: List[str] = []
    for value in values:
        text = str(value).strip()
        if text and text not in result:
            result.append(text)
    return tuple(result)


def _candidate_file(value: Mapping[str, Any], target: Mapping[str, Any]) -> str:
    direct = (
        target.get("candidate_file")
        or target.get("relative_file")
        or target.get("file_path")
        or target.get("file")
        or value.get("candidate_file")
        or value.get("relative_file")
        or value.get("file_path")
        or value.get("file")
    )
    if direct:
        normalized = str(direct).replace("\\", "/").lstrip("/")
        if normalized != "unknown.md":
            return normalized
    location = str(target.get("location") or value.get("location") or "").strip()
    match = re.match(r"^(.*?):\d+(?::\d+)?$", location.replace("\\", "/"))
    return match.group(1).lstrip("/") if match else ""


@dataclass(frozen=True)
class ConstraintObligation:
    """Stable, bounded query projection of a Validator candidate."""

    project_id: str = ""
    module_ids: Tuple[str, ...] = ()
    subject_ids: Tuple[str, ...] = ()
    obligation_kind: str = "unknown"
    candidate_file: str = ""
    function_id: Optional[str] = None
    entry_function: Optional[str] = None
    resource_ids: Tuple[str, ...] = ()
    lock_ids: Tuple[str, ...] = ()
    extra_terms: Tuple[str, ...] = ()
    defect_families: Tuple[str, ...] = ()
    type_names: Tuple[str, ...] = ()

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "ConstraintObligation":
        raw_target = value.get("target")
        target: Mapping[str, Any] = raw_target if isinstance(raw_target, Mapping) else value
        project_id = str(value.get("project_id") or target.get("project_id") or "").strip()
        candidate_file = _candidate_file(value, target)
        raw_kind = str(
            (target.get("obligation_kinds") or [None])[0]
            or target.get("obligation_kind")
            or target.get("fact_kind")
            or target.get("missing_fact_kind")
            or value.get("obligation_kind")
            or value.get("fact_kind")
            or "unknown"
        ).strip()
        obligation_kind = _OBLIGATION_KIND_ALIASES.get(raw_kind, raw_kind)
        subject_values = target.get("subject_ids")
        if subject_values is None:
            subject_values = (
                target.get("subject_id")
                or target.get("subject_uid")
                or target.get("symbol")
                or target.get("api")
            )
        module_values = target.get("module_ids")
        if module_values is None:
            module_values = target.get("module_id") or target.get("module")
        types = [
            name
            for key in ("type_name", "struct_name", "struct_type", "type_names", "struct_types")
            for name in _clean_items(target.get(key) or value.get(key))
        ]
        for key in ("code_snippet", "signature"):
            snippet = target.get(key) or value.get(key)
            if isinstance(snippet, str):
                types.extend(
                    re.findall(
                        r"\b(?:struct|class|union)\s+([A-Za-z_]\w*(?:::[A-Za-z_]\w*)*)",
                        snippet[:4096],
                    )
                )
        return cls(
            project_id=project_id,
            module_ids=_clean_items(module_values),
            subject_ids=_clean_items(subject_values),
            obligation_kind=obligation_kind,
            candidate_file=candidate_file,
            function_id=(
                str(
                    target.get("function_id")
                    or target.get("function")
                    or value.get("function")
                    or ""
                ).strip()
                or None
            ),
            entry_function=(
                str(target.get("entry_function") or target.get("entry") or "").strip() or None
            ),
            resource_ids=_clean_items(target.get("resource_ids")),
            lock_ids=_clean_items(target.get("lock_ids")),
            extra_terms=_clean_items(target.get("terms") or value.get("terms")),
            defect_families=tuple(
                str(target.get(key) or value.get(key))
                for key in ("category_family", "category", "defect_family", "defect_class")
                if target.get(key) or value.get(key)
            ),
            type_names=_clean_items(types),
        )

    def query_terms(self) -> Tuple[str, ...]:
        values = []
        for item in self.subject_ids + (self.function_id or "", self.entry_function or ""):
            if item:
                values.append(item)
                values.append(item.rsplit(":", 1)[-1])
        values.extend(self.resource_ids)
        values.extend(self.lock_ids)
        values.extend(self.extra_terms)
        values.extend(_FACT_KIND_TERMS.get(canonical_obligation_kind(self.obligation_kind), ()))
        result: List[str] = []
        for value in values:
            text = str(value).strip()
            if text and text.lower() not in {item.lower() for item in result}:
                result.append(text)
        return tuple(result)

    def path_matches(self, relative_path: str) -> bool:
        if not self.candidate_file:
            return False
        candidate = PurePosixPath(self.candidate_file)
        actual = PurePosixPath(relative_path)
        return actual == candidate or candidate in actual.parents
