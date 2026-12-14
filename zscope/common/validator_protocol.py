"""规定一份复核答案怎样填写、怎样检查。

模型给出判断和理由，程序补上告警编号和停止原因。这里也定义了预留的 V4 表单。
"""

from __future__ import annotations

from dataclasses import dataclass, fields
import json
import math
import re
from types import MappingProxyType
from typing import Any, Dict, Iterable, Mapping, Optional, Tuple


VALIDATOR_RESULT_VERSION = "zscope.validator-result.v3"
VALIDATOR_PROTOCOL_VERSION = "zscope.validator-protocol.v3"
# 程序更改判断规则时，可以单独更新这个版本号。
VALIDATION_POLICY_VERSION = "zscope.validation-policy.v5"
# 若一条告警被排除却缺少程序核实的证明，v2b_adjudication 表示再做一次独立复核。
VALIDATOR_PASSES = frozenset(
    {"initial", "evidence_recheck", "investigation_synthesis", "v2b_adjudication"}
)
VALIDATOR_VERDICTS = frozenset({"verified", "rejected", "uncertain"})
VALIDATOR_MISSING_FACT_KINDS = frozenset(
    {
        "guard_dominance",
        "caller_contract",
        "source_controllability",
        "ownership_transfer",
        "cleanup_coverage",
        "lockset",
        "happens_before",
        "object_identity",
        "value_range",
        "source_sink_reachability",
        "signal_context",
        "container_reachability",
        "type_layout",
    }
)


def inconclusive_provider_result(fact: Mapping[str, Any], build_context_id: str) -> bool:
    """Keep query diagnostics and legacy local misses out of the fact set."""
    outcome = fact.get("provider_outcome")
    if outcome in ("not_found", "failed", "unsupported"):
        return True
    if outcome == "proven_absent" or fact.get("fact_kind") == "provider_absence":
        # Earlier versions marked every empty local result as exhaustive.
        return (
            outcome != "proven_absent"
            or fact.get("exhaustive") is not True
            or str(fact.get("requested_fact_kind") or "") not in VALIDATOR_MISSING_FACT_KINDS
            or not fact.get("producer_engine")
            or fact.get("producer_engine") == "local_deterministic_fact_provider"
            or (fact.get("build_context_id") or "") != build_context_id
        )
    return False


def current_input_fact_records(
    catalog: Mapping[str, Any],
    decision: Mapping[str, Any],
    build_context_id: str,
) -> Dict[str, Dict[str, Any]]:
    """Select input facts whose ID, source digest and build match the frozen slice."""
    records = {}
    current = set(decision.get("fact_uids") or ())
    hashes = set(decision.get("dependency_code_hashes") or ())
    for fact in decision.get("facts") or ():
        if not isinstance(fact, Mapping):
            continue
        uid = str(fact.get("fact_uid") or "")
        entry = catalog.get(uid)
        if (
            uid not in current
            or not isinstance(entry, Mapping)
            or entry.get("kind") != "decision_fact"
        ):
            continue
        dependency = fact.get("code_hash") or fact.get("dependency_code_hash")
        if not dependency or dependency not in hashes:
            continue
        if (
            (fact.get("build_context_id") or "") != build_context_id
            or fact.get("completeness") == "failed"
            or inconclusive_provider_result(fact, build_context_id)
            or fact.get("provider_outcome") == "proven_absent"
            or fact.get("polarity") == "negative"
            or fact.get("condition_outcome") == "refuted"
        ):
            continue
        location = {"function": fact.get("function_uid") or ""}
        for anchor in (fact.get("location"), *(fact.get("locations") or ()), fact):
            if not isinstance(anchor, Mapping):
                continue
            file = anchor.get("file") or anchor.get("file_path")
            line = anchor.get("start_line") or anchor.get("line")
            if isinstance(file, str) and file and isinstance(line, int) and line > 0:
                location = {**location, "file": file, "start_line": line,
                            "end_line": anchor.get("end_line") or line}
                break
        if not location.get("function") and not location.get("file"):
            continue
        records[uid] = {
            "dependency_code_hash": dependency,
            "location": location,
            "fact_kind": fact.get("fact_kind"),
            "subject_uid": fact.get("subject_uid"),
            "build_context_ids": [build_context_id] if build_context_id else [],
        }
    return records


VALIDATOR_UNCERTAIN_TERMINAL_REASONS = frozenset(
    {
        "unsupported_fact",
        "fact_timeout",
        "no_evidence_gain",
        "duplicate_fact_request",
        "output_truncated",
        "malformed_output",
        "investigation_exhausted",
        "investigation_error",
    }
)
# 告诉模型怎样填，以及收到答案后怎样查，都用这张表。用尽轮数而没有结论时，只能填“待查”。
_DECISION_STATES = (
    ({"verified", "rejected"}, False, {"decision_complete", "investigation_complete"}),
    ({"uncertain"}, True, {"missing_fact"}),
    ({"uncertain"}, False, VALIDATOR_UNCERTAIN_TERMINAL_REASONS),
)
VALIDATOR_STOP_REASONS = frozenset().union(*(reasons for _, _, reasons in _DECISION_STATES))
DYNAMIC_REPRODUCTION_REQUEST_VERSION = "zscope.dynamic-reproduction-request.v1"
DYNAMIC_REPRODUCTION_RESULT_VERSION = "zscope.dynamic-reproduction-result.v1"
_EVIDENCE_LIMITS = {
    "positive_evidence": (12, 1000),
    "negative_evidence": (12, 1000),
    "evidence_refs": (32, 512),
}


def _unique_object(pairs: list[tuple[str, Any]]) -> Dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON keys")
    return result


def _finite_number(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError(f"Non-finite JSON number: {value}")
    return number


def decode_validator_json(value: str) -> Any:
    """按同一套规则读取回答。同一个名称写了两个值，程序会拒收，避免猜错。"""
    return json.loads(
        value,
        object_pairs_hook=_unique_object,
        parse_float=_finite_number,
        parse_constant=_finite_number,
    )


def _string_schema(*, max_length: Optional[int] = None) -> Dict[str, Any]:
    schema: Dict[str, Any] = {"type": "string", "minLength": 1, "pattern": r"\S"}
    if max_length is not None:
        schema["maxLength"] = max_length
    return schema


_OPTIONAL_RESULT_FIELDS = {"corrected_category", "review_memory_check"}


def _review_memory_check_schema() -> Dict[str, Any]:
    properties = {
        "matched_pattern_id": _string_schema(max_length=240),
        "checks_verified": {"type": "boolean"},
        "counter_conditions_triggered": {"type": "boolean"},
        "verification_summary": _string_schema(max_length=1000),
        "supporting_refs": {"type": "array", "maxItems": 12, "items": _string_schema(max_length=512)},
    }
    return {"type": ["object", "null"], "properties": properties,
            "required": list(properties), "additionalProperties": False}


def validator_result_schema_v3() -> Dict[str, Any]:
    """列出完整答案的填写要求，包括哪些项目能同时出现。"""

    properties = {
        "schema_version": {
            "type": "string",
            "enum": [VALIDATOR_RESULT_VERSION],
        },
        "candidate_uid": _string_schema(),
        "validation_cluster_uid": _string_schema(),
        "pass": {"type": "string", "enum": sorted(VALIDATOR_PASSES)},
        "verdict": {"type": "string", "enum": sorted(VALIDATOR_VERDICTS)},
        "reasoning": {
            **_string_schema(max_length=4000),
            "description": (
                "Explain how the cited facts support the verdict, without restating the "
                "evidence lists. Use Simplified Chinese; preserve paths, symbols and ref UIDs."
            ),
        },
        **{
            name: {
                "type": "array",
                "items": _string_schema(max_length=max_length),
                "maxItems": limit,
            }
            for name, (limit, max_length) in _EVIDENCE_LIMITS.items()
        },
        "blocking_negative_evidence": {
            "type": "boolean",
            "description": (
                "True only for a concrete fact blocking this candidate's defect confirmation. "
                "Use false for verified; refuting a prior rejection is not blocking evidence."
            ),
        },
        "missing_fact_request": {
            "type": ["object", "null"],
            "properties": {
                "fact_kind": {
                    "type": "string",
                    "enum": sorted(VALIDATOR_MISSING_FACT_KINDS),
                },
                "subject_uid": {"type": "string", "maxLength": 512},
                "function_uid": {"type": "string", "maxLength": 512},
                "reason": {
                    **_string_schema(max_length=1000),
                    "description": "The unresolved premise and why this fact would decide it, in Simplified Chinese.",
                },
            },
            "required": ["fact_kind", "reason"],
            "additionalProperties": False,
        },
        "stop_reason": {
            "type": "string",
            "enum": sorted(VALIDATOR_STOP_REASONS),
        },
    }
    properties["positive_evidence"][
        "description"
    ] = "Concrete supporting facts in Simplified Chinese."
    properties["negative_evidence"][
        "description"
    ] = "Concrete counter-facts in Simplified Chinese; missing context is not counter-evidence."
    return {
        "type": "object",
        "properties": {
            **properties,
            "corrected_category": _string_schema(max_length=96),
            "review_memory_check": _review_memory_check_schema(),
        },
        "required": list(properties),
        # 分开看每一栏都可能合格，合起来却可能矛盾。例如一边填“确认”，一边又说还缺关键证据。
        "oneOf": [
            {
                "type": "object",
                "properties": {
                    "verdict": {"enum": sorted(verdicts)},
                    "missing_fact_request": {"type": "object"} if needs_fact else {"const": None},
                    "stop_reason": {"enum": sorted(reasons)},
                },
                "required": ["verdict", "missing_fact_request", "stop_reason"],
            }
            for verdicts, needs_fact, reasons in _DECISION_STATES
        ],
        "additionalProperties": False,
    }


def validator_result_provider_schema_v3(
    *,
    allowed_missing_fact_kinds: Optional[Iterable[str]] = None,
    allowed_evidence_refs: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    """把必填项直接列给模型。有些模型服务读到分支规则时会漏掉必填项。

    各项合起来是否说得通，由本程序在收到答案后检查。
    """

    schema = validator_result_schema_v3()
    schema.pop("oneOf", None)
    # Strict gateways require every advertised property. Optional correction
    # metadata is accepted by the reader when a gateway returns it.
    schema["properties"].pop("corrected_category", None)
    schema["properties"].pop("review_memory_check", None)
    if allowed_evidence_refs is not None:
        refs = sorted(
            {
                value
                for value in allowed_evidence_refs
                if _strict_string(value, required=True, max_length=512) is not None
            }
        )
        evidence_refs = schema["properties"]["evidence_refs"]
        if refs:
            evidence_refs["items"] = {"type": "string", "enum": refs}
        else:
            evidence_refs["maxItems"] = 0
    request = schema["properties"]["missing_fact_request"]
    if allowed_missing_fact_kinds is not None:
        allowed = sorted(
            {
                value
                for value in allowed_missing_fact_kinds
                if isinstance(value, str) and value in VALIDATOR_MISSING_FACT_KINDS
            }
        )
        if not allowed:
            schema["properties"]["missing_fact_request"] = {
                "type": "null",
                "description": (
                    "No executable evidence provider remains for this candidate; "
                    "this field must be null for every verdict."
                ),
            }
            schema["properties"]["stop_reason"]["enum"].remove("missing_fact")
            return schema
        request["properties"]["fact_kind"]["enum"] = allowed
    # 允许“还要查什么”留空，避免模型为填满表单编造请求。
    schema["properties"]["missing_fact_request"] = {
        "description": (
            "Use JSON null for verified/rejected or when no fact is requested. "
            "An object is only for verdict=uncertain with stop_reason=missing_fact "
            "and a real unresolved fact; never fill a placeholder request."
        ),
        "anyOf": [{"type": "null"}, {**request, "type": "object"}],
    }
    return schema


_REQUIRED_FIELDS = frozenset(validator_result_schema_v3()["required"])
_DECISION_FIELDS = _REQUIRED_FIELDS - {
    "schema_version",
    "candidate_uid",
    "validation_cluster_uid",
    "pass",
    "stop_reason",
}


def validator_decision_schema_v3(
    *,
    allowed_missing_fact_kinds: Optional[Iterable[str]] = None,
    allowed_evidence_refs: Optional[Iterable[str]] = None,
    review_memory_pattern_ids: Iterable[str] = (),
) -> Dict[str, Any]:
    """给模型的表单只留需要它判断的部分。告警编号和检查阶段由程序填写。"""
    schema = validator_result_provider_schema_v3(
        allowed_missing_fact_kinds=allowed_missing_fact_kinds,
        allowed_evidence_refs=allowed_evidence_refs,
    )
    properties = schema["properties"]
    schema["properties"] = {
        key: value for key, value in properties.items() if key in _DECISION_FIELDS
    }
    schema["required"] = list(schema["properties"])
    ids = sorted(set(review_memory_pattern_ids))
    if ids:
        check = _review_memory_check_schema()
        check["properties"]["matched_pattern_id"]["enum"] = ids
        schema["properties"]["review_memory_check"] = check
        schema["required"].append("review_memory_check")
    request = properties["missing_fact_request"]
    if "anyOf" in request:
        request["description"] = (
            "Request one decisive fact only for verdict=uncertain; otherwise use JSON null."
        )
        for branch in request["anyOf"]:
            if branch.get("type") == "object":
                del branch["properties"]["subject_uid"], branch["properties"]["function_uid"]
    return schema


_DSML_PARAMETER = re.compile(
    r'\s*<｜DSML｜\s*parameter\s+name="(?P<name>[^"]+)"\s+'
    r'string="(?P<string>true|false)">(?P<value>.*?)</(?:｜DSML｜\s*)?parameter>',
    re.DOTALL,
)
_DSML_TERMINAL = re.compile(r"</?｜DSML｜\s*invoke>\s*$", re.DOTALL)


def normalize_validator_provider_payload_v3(value: Any) -> Optional[Dict[str, Any]]:
    """处理一种已知的服务错误。有时整份答案被塞进了版本号一栏。

    只有版本号、结尾标记和所有必填项都对得上，才还原这份答案。
    """

    if not isinstance(value, Mapping) or len(value) != 1:
        return None
    first, encoded = next(iter(value.items()))
    if first not in _REQUIRED_FIELDS or not isinstance(encoded, str):
        return None
    start = re.match(r"(.*?)</(?:｜DSML｜\s*)?parameter>\s*", encoded, re.DOTALL)
    if not start:
        return None
    prefix = start.group(1)
    if first == "schema_version" and prefix != VALIDATOR_RESULT_VERSION:
        return None
    payload: Dict[str, Any] = {first: prefix}
    body = encoded[start.end() :]
    cursor = 0
    # 从上次读到的位置接着看，遇到坏格式就停，避免在同一段残缺文字里反复查找。
    while match := _DSML_PARAMETER.match(body, cursor):
        cursor = match.end()
        name = str(match.group("name") or "")
        if name in payload or name not in (_REQUIRED_FIELDS | _OPTIONAL_RESULT_FIELDS):
            return None
        raw = match.group("value")
        if match.group("string") == "true":
            payload[name] = raw
        else:
            try:
                payload[name] = decode_validator_json(raw)
            except (ValueError, RecursionError):
                return None
    tail = body[cursor:]
    if _DSML_TERMINAL.fullmatch(tail.strip()) is None:
        return None
    if set(payload) - _OPTIONAL_RESULT_FIELDS not in (_REQUIRED_FIELDS, _DECISION_FIELDS):
        return None
    return payload


@dataclass(frozen=True)
class ValidatorResultV3:
    candidate_uid: str
    validation_cluster_uid: str
    validation_pass: str
    verdict: str
    reasoning: str
    positive_evidence: Tuple[str, ...]
    negative_evidence: Tuple[str, ...]
    evidence_refs: Tuple[str, ...]
    blocking_negative_evidence: bool
    missing_fact_request: Optional[Mapping[str, str]]
    stop_reason: str
    corrected_category: str | None = None
    review_memory_check: Optional[Mapping[str, Any]] = None

    def __post_init__(self) -> None:
        for name in (
            "candidate_uid",
            "validation_cluster_uid",
            "validation_pass",
            "verdict",
            "reasoning",
            "stop_reason",
        ):
            value = _strict_string(
                getattr(self, name), required=True, max_length=4000 if name == "reasoning" else None
            )
            if value is None:
                raise ValueError(f"{name} violates the Validator v3 string contract")
        if self.validation_pass not in VALIDATOR_PASSES:
            raise ValueError("unsupported Validator v3 pass")
        if self.corrected_category is not None and (
            self.verdict != "rejected"
            or _strict_string(self.corrected_category, required=True, max_length=96) is None
        ):
            raise ValueError("invalid Validator category correction")
        if self.verdict not in VALIDATOR_VERDICTS:
            raise ValueError("unsupported Validator v3 verdict")
        if self.review_memory_check is not None:
            from ..framework.base import validate_function_arguments

            if not isinstance(self.review_memory_check, Mapping) or validate_function_arguments(
                _review_memory_check_schema(), dict(self.review_memory_check)
            ):
                raise ValueError("invalid review_memory_check")
            properties = _review_memory_check_schema()["properties"]
            check = dict(self.review_memory_check)
            if set(check) != set(properties) or any(
                type(check[key]) is not bool for key in ("checks_verified", "counter_conditions_triggered")
            ) or any(
                _strict_string(check[key], required=True, max_length=properties[key]["maxLength"]) is None
                for key in ("matched_pattern_id", "verification_summary")
            ) or not isinstance(check["supporting_refs"], list) or not _valid_string_tuple(
                tuple(check["supporting_refs"]), limit=12, max_length=512
            ):
                raise ValueError("invalid review_memory_check")
            object.__setattr__(self, "review_memory_check", MappingProxyType(check))
        for name, (limit, max_length) in _EVIDENCE_LIMITS.items():
            values = getattr(self, name)
            if not _valid_string_tuple(values, limit=limit, max_length=max_length):
                raise ValueError(f"{name} violates the Validator v3 schema")
        if not isinstance(self.blocking_negative_evidence, bool):
            raise ValueError("blocking_negative_evidence must be boolean")
        if self.missing_fact_request is not None:
            request = _normalize_missing_fact_request(self.missing_fact_request)
            if request is None:
                raise ValueError("missing_fact_request violates the Validator v3 schema")
            object.__setattr__(self, "missing_fact_request", MappingProxyType(request))
        if not any(
            self.verdict in verdicts
            and (self.missing_fact_request is not None) == needs_fact
            and self.stop_reason in reasons
            for verdicts, needs_fact, reasons in _DECISION_STATES
        ):
            raise ValueError("inconsistent verdict, missing_fact_request and stop_reason")

    def to_dict(self) -> Dict[str, Any]:
        result = {"schema_version": VALIDATOR_RESULT_VERSION, **_wire_fields(self, ValidatorResultV3)}
        if self.corrected_category is None:
            result.pop("corrected_category")
        if self.review_memory_check is None:
            result.pop("review_memory_check")
        return result


@dataclass(frozen=True)
class DynamicReproductionRequest:
    """预留的 V4 请求表，只描述要检查什么。是否执行由其他模块决定。"""

    request_id: str
    candidate_uid: str
    validation_cluster_uid: str
    reproduction_kind: str
    target: str
    evidence_refs: Tuple[str, ...] = ()
    timeout_seconds: int = 0
    memory_limit_mb: int = 0

    def __post_init__(self) -> None:
        _validate_dynamic_fields(
            self,
            ("request_id", "candidate_uid", "validation_cluster_uid", "target"),
            ("timeout_seconds", "memory_limit_mb"),
            ("evidence_refs",),
        )
        if _strict_string(self.reproduction_kind) not in {"asan", "ubsan", "tsan", "poc", "test"}:
            raise ValueError("unsupported dynamic reproduction kind")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": DYNAMIC_REPRODUCTION_REQUEST_VERSION,
            **_wire_fields(self, DynamicReproductionRequest),
            "decision_level": "V4",
            "dispatch_status": "reserved_not_implemented",
        }


@dataclass(frozen=True)
class DynamicReproductionResult:
    """预留的 V4 结果表，与本次代码复核的结论分别记录。"""

    request_id: str
    outcome: str
    reasoning: str
    evidence_refs: Tuple[str, ...] = ()
    artifact_refs: Tuple[str, ...] = ()
    duration_ms: int = 0

    def __post_init__(self) -> None:
        _validate_dynamic_fields(
            self, ("request_id", "reasoning"), ("duration_ms",), ("evidence_refs", "artifact_refs")
        )
        if _strict_string(self.outcome) not in {
            "reproduced",
            "not_reproduced",
            "inconclusive",
            "failed",
        }:
            raise ValueError("unsupported dynamic reproduction outcome")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": DYNAMIC_REPRODUCTION_RESULT_VERSION,
            **_wire_fields(self, DynamicReproductionResult),
            "decision_level": "V4",
        }


def _wire_fields(value: Any, contract: type) -> Dict[str, Any]:
    """只导出表单列出的项目，已有证据不必整份再复制一遍。"""
    result = {}
    for field in fields(contract):
        item = getattr(value, field.name)
        result["pass" if field.name == "validation_pass" else field.name] = (
            list(item)
            if isinstance(item, tuple)
            else dict(item) if isinstance(item, Mapping) else item
        )
    return result


def _validate_dynamic_fields(
    value: Any, strings: Tuple[str, ...], limits: Tuple[str, ...], references: Tuple[str, ...]
) -> None:
    for name in strings:
        if _strict_string(getattr(value, name), required=True) is None:
            raise ValueError(f"{name} must be a non-empty string")
    for name in limits:
        number = getattr(value, name)
        if type(number) is not int or number < 0:
            raise ValueError(f"{name} must be a non-negative integer")
    for name in references:
        refs = getattr(value, name)
        if not isinstance(refs, tuple) or any(
            _strict_string(ref, required=True) is None for ref in refs
        ):
            raise ValueError(f"{name} must be a tuple of non-empty strings")


def parse_validator_result_v3(
    value: Any,
    *,
    candidate_uid: str = "",
    validation_cluster_uid: str = "",
    expected_pass: str = "",
    allowed_evidence_refs: Optional[Iterable[str]] = None,
) -> Optional[ValidatorResultV3]:
    """按当前格式核对整份结果，包括判定用词、告警编号和可引用的证据。"""

    if not isinstance(value, Mapping):
        return None
    if set(value) - _OPTIONAL_RESULT_FIELDS != _REQUIRED_FIELDS:
        return None
    if value.get("schema_version") != VALIDATOR_RESULT_VERSION:
        return None

    # 先检查证据是否按列表提交。创建结果时统一检查长度和各项之间的关系，
    # 这样程序自己填的“待查”也会经过相同的检查。
    fields = {key: value[key] for key in _REQUIRED_FIELDS - {"schema_version", "pass"}}
    fields["validation_pass"] = value["pass"]
    fields["corrected_category"] = value.get("corrected_category")
    fields["review_memory_check"] = value.get("review_memory_check")
    for name in _EVIDENCE_LIMITS:
        if not isinstance(fields[name], list):
            return None
        fields[name] = tuple(fields[name])
    try:
        result = ValidatorResultV3(**fields)
    except ValueError:
        return None
    for expected, actual in (
        (candidate_uid, result.candidate_uid),
        (validation_cluster_uid, result.validation_cluster_uid),
        (expected_pass, result.validation_pass),
    ):
        if expected and expected != actual:
            return None
    if allowed_evidence_refs is not None:
        allowed = {item for item in allowed_evidence_refs if isinstance(item, str)}
        if not set(result.evidence_refs).issubset(allowed):
            return None
    return result


def bind_validator_decision(
    value: Any,
    *,
    candidate_uid: str,
    validation_cluster_uid: str,
    expected_pass: str,
    allowed_evidence_refs: Optional[Iterable[str]] = None,
    allowed_missing_fact_kinds: Optional[Iterable[str]] = None,
    subject_uid: str = "",
    function_uid: str = "",
) -> Optional[ValidatorResultV3]:
    """给简短答案补上本次告警的信息。保存过的完整 V3 答案自带编号，核对时要用原编号。"""
    if not isinstance(value, Mapping) or any(
        _strict_string(item, required=True) is None
        for item in (candidate_uid, validation_cluster_uid, expected_pass)
    ):
        return None
    value = dict(value)
    value.pop("confidence_score", None)
    value.setdefault("missing_fact_request", None)
    value.setdefault("negative_evidence", [])

    def bounded(text: str, limit: int) -> str:
        marker = "…[truncated]"
        return text if len(text) <= limit else text[: limit - len(marker)] + marker

    if isinstance(value.get("reasoning"), str):
        value["reasoning"] = bounded(value["reasoning"], 4000)
    for key in ("positive_evidence", "negative_evidence"):
        if isinstance(value.get(key), list):
            value[key] = [
                bounded(item, 1000) if isinstance(item, str) else item
                for item in value[key]
                if not isinstance(item, str) or item.strip()
            ]
    if set(value) - _OPTIONAL_RESULT_FIELDS == _DECISION_FIELDS:
        request = value["missing_fact_request"]
        if request is not None:
            if not isinstance(request, Mapping) or set(request) != {"fact_kind", "reason"}:
                return None
            request = {**request, "subject_uid": subject_uid, "function_uid": function_uid}
        stop_reason = (
            "decision_complete"
            if value["verdict"] in ("verified", "rejected")
            else "missing_fact" if request is not None else "no_evidence_gain"
        )
        value = {
            **value,
            "schema_version": VALIDATOR_RESULT_VERSION,
            "candidate_uid": candidate_uid,
            "validation_cluster_uid": validation_cluster_uid,
            "pass": expected_pass,
            "stop_reason": stop_reason,
            "missing_fact_request": request,
        }
    # 保留旧答案上的原编号，后续才能查出它是否属于另一条告警。
    result = parse_validator_result_v3(
        value,
        candidate_uid=candidate_uid,
        validation_cluster_uid=validation_cluster_uid,
        expected_pass=expected_pass,
        allowed_evidence_refs=allowed_evidence_refs,
    )
    if result is not None and result.missing_fact_request is not None:
        if (
            allowed_missing_fact_kinds is not None
            and result.missing_fact_request["fact_kind"] not in allowed_missing_fact_kinds
        ):
            return None
    return result


def validator_decision_error(value: Any, scope: Mapping[str, Any]) -> str:
    if not isinstance(value, Mapping):
        return "Expected one complete JSON decision object in the final assistant message."
    for key in (
        "verdict",
        "reasoning",
        "positive_evidence",
        "evidence_refs",
        "blocking_negative_evidence",
    ):
        if key not in value:
            return f"{key}: required field is missing"
    refs = value["evidence_refs"]
    if isinstance(refs, list) and scope.get("allowed_evidence_refs") is not None:
        for ref in refs:
            if not isinstance(ref, str) or ref not in scope["allowed_evidence_refs"]:
                return f"evidence_refs: unknown reference {str(ref)[:128]}"
    for key, expected in (
        ("candidate_uid", "candidate_uid"),
        ("validation_cluster_uid", "validation_cluster_uid"),
        ("pass", "expected_pass"),
    ):
        if key in value and value[key] != scope.get(expected):
            return f"{key}: identity does not match this request"
    from ..framework.base import validate_function_arguments

    schema = (
        validator_decision_schema_v3()
        if "schema_version" not in value
        else validator_result_schema_v3()
    )
    return str(
        validate_function_arguments(schema, dict(value))
        or "Check verdict, blocking_negative_evidence, stop_reason and missing_fact_request for consistency."
    )


def _strict_string(
    value: Any,
    *,
    required: bool = False,
    max_length: Optional[int] = None,
) -> Optional[str]:
    if not isinstance(value, str):
        return None
    if required and not value.strip():
        return None
    if max_length is not None and len(value) > max_length:
        return None
    return value


def _valid_string_tuple(value: Any, *, limit: int, max_length: int) -> bool:
    if not isinstance(value, tuple) or len(value) > limit:
        return False
    return all(
        isinstance(item, str) and bool(item.strip()) and len(item) <= max_length for item in value
    )


def _normalize_missing_fact_request(value: Any) -> Optional[Dict[str, str]]:
    if not isinstance(value, Mapping) or not {"fact_kind", "reason"}.issubset(value):
        return None
    if set(value) - {"fact_kind", "subject_uid", "function_uid", "reason"}:
        return None
    result = {}
    for name in ("fact_kind", "reason", "subject_uid", "function_uid"):
        item = _strict_string(
            value.get(name, ""),
            required=name in {"fact_kind", "reason"},
            max_length=1000 if name == "reason" else 512,
        )
        if item is None or (name == "fact_kind" and item not in VALIDATOR_MISSING_FACT_KINDS):
            return None
        result[name] = item
    return result
