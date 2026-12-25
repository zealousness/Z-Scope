"""保存一条告警在本次调查里查到的材料、来源和进展。

提问由外层程序负责。这里记下模型的解释和它引用的材料，供程序独立核查。
"""

import hashlib
import os
import json
import re
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping

from ...common.cancellation import CancellationError, current_cancellation_token
from ...common.validator_protocol import (
    VALIDATOR_MISSING_FACT_KINDS,
    bind_validator_decision,
    current_input_fact_records,
    validator_decision_error,
)
from ...framework.base import validate_function_arguments
from ...framework.llm_client import LLMClient
from ...retrieval.instance_index import ScopedCodeIndex
from ...tools.read_code import ReadCodeTool
from ...tools.source_access import ProjectSourceAccess
from ...tools.symbols import SymbolCatalog
from .output import DecisionOutput

_COMPACTION_TRIGGER_TOKENS = 48_000
_MAX_RECORDED_FACTS = 8
_PREFETCH_MAX_DEFINITIONS = 6
_PREFETCH_MAX_LINES = 120
_PREFETCH_MAX_DEFINITION_LINES = 25
_PREFETCH_HEADER_SUFFIXES = frozenset({".h", ".hh", ".hpp", ".hxx", ".ph", ".inc"})
_C_CPP_KEYWORDS = frozenset(
    """
    alignas alignof asm auto bool break case char char8_t char16_t char32_t class const
    consteval constexpr constinit const_cast continue decltype default delete do double
    else enum explicit export extern false float for friend goto if inline int long
    mutable namespace new noexcept nullptr operator private protected public register
    requires restrict return short signed sizeof static static_assert static_cast struct
    switch template this thread_local throw true try typedef typeid typename union
    unsigned using virtual void volatile wchar_t while
    _Alignas _Alignof _Atomic _Bool _Complex _Generic _Imaginary _Noreturn
    _Static_assert _Thread_local
    """.split()
)

# 复核工具中，只有下面三种会返回与代码有关的材料。其他工具的回执只说明操作已执行。
_REVIEW_EVIDENCE_TOOLS = {
    "query_guard_coverage",
    "query_validation_facts",
    "check_validation_claim",
}

# 每种查询只取表中列出的内容。比如搜索取匹配项，空页没有新证据。
# 自定义读取工具可以把查到的内容放在 data.records。
_RECORD_COLLECTIONS = {
    "search_code": ("symbols", "matches"),
    "query_code_graph": ("edges",),
    "trace_data_flow": ("paths",),
    "query_static_findings": ("findings",),
    "query_guard_coverage": ("rows",),
    "query_validation_facts": ("items",),
    "get_callers": ("callers",),
    "get_function_info": ("matches",),
    "list_known_functions": ("functions",),
    "find_function_pointers": ("references",),
    "query_pointer_alias": ("indirect_callees",),
}


def _digest(value: Any) -> str:
    """先按名称排好各项，再算编号。同一条记录即使颠倒了字段顺序，也能认出来。"""
    payload = json.dumps(
        value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _evidence_records(name: str, data: Mapping[str, Any]) -> Iterable[tuple[str, Any]]:
    """只取工具实际读到的内容。例如读代码取原文和位置，查询耗时留在记录里。"""
    if name in {"read_code", "get_file_snippet"}:
        source = data.get("source", data)
        body = {key: data[key] for key in ("symbol", "macro", "members") if key in data}
        body["contract"] = (data.get("definition") or {}).get("contract")
        if isinstance(source, Mapping) and isinstance(source.get("code"), str) and source["code"]:
            body["source"] = {
                key: source[key]
                for key in ("code", "file", "file_path", "start_line", "end_line", "revision")
                if key in source
            }
        yield "data", body
    elif name == "check_validation_claim":
        if (
            data.get("status") == "supported"
            and data.get("claim_kind")
            and data.get("evidence_refs")
        ):
            yield "claim", {
                key: data.get(key)
                for key in (
                    "claim_kind",
                    "reason",
                    "coverage",
                    "checked_functions",
                    "evidence_refs",
                )
            }
    elif name == "get_semantic_context" and "snapshot" in data:
        snapshot = data.get("snapshot") or {}
        if snapshot.get("status") == "current":
            yield "snapshot", snapshot.get("data")
            yield "contract", data.get("contract")
    else:
        for key in _RECORD_COLLECTIONS.get(name, ("records",)):
            collection = data.get(key)
            if isinstance(collection, list):
                for record in collection:
                    yield key, record


def _tool_result_evidence_atoms(name: str, result: Mapping[str, Any]) -> set[str]:
    """按整条记录识别重复项，保留字段之间的关系。查到 0 或“否”也算查到了值。"""
    data = result.get("data")
    if (
        result.get("success") is not True
        or result.get("status", "ok") not in {"ok", "partial"}
        or result.get("error")
        or not isinstance(data, Mapping)
    ):
        return set()

    def present(record: Any) -> bool:
        if isinstance(record, Mapping):
            return any(present(nested) for nested in record.values())
        if isinstance(record, (list, tuple)):
            return any(present(nested) for nested in record)
        return record is not None and record != ""

    return {
        _digest([key, data.get("subject"), data.get("build_context_id"), record])
        for key, record in _evidence_records(name, data)
        if present(record)
    }


def _build_context_ids(value: Any) -> Iterable[str]:
    if isinstance(value, dict):
        if value.get("build_context_id"):
            yield value["build_context_id"]
        value = value.values()
    elif not isinstance(value, list):
        return
    for nested in value:
        yield from _build_context_ids(nested)


class InvestigationSession:
    """一次调查用一份记录本，防止把另一条告警查到的材料混进来。"""

    def __init__(
        self,
        input_data: Dict[str, Any],
        *,
        execute_tool: Callable[[str, Any], Dict[str, Any]],
        tools_schema: List[Dict[str, Any]],
        pass_kind: str,
    ) -> None:
        # 查询模块启动时也会用到这里的代码。等调查开始再加载它，两边就都能准备好。
        from ...core.validation import condition_tasks, investigation_reuse

        self.query_plans = investigation_reuse
        self.input_data = input_data
        self.prior_queries = self.query_plans.load_steps(
            input_data.get("_investigation_query_plan")
        )
        self.prior_observations = {
            _digest([step["name"], step["arguments"]]): step["observation"]
            for step in self.prior_queries
        }
        self.evidence_slice = input_data["evidence_slice"]
        self.pass_kind = pass_kind
        self.execute_tool = execute_tool
        self.tools_schema = tools_schema
        self.fact_tool_name = "record_validator_investigation_fact"
        self.fact_ids: set[str] = set()
        obligation = self.evidence_slice.get("obligation")
        obligation = obligation if isinstance(obligation, dict) else {}
        from ...rules.validation_obligations import PROTOCOL_EFFECT_CONDITIONS, RULE_EFFECT_CONDITIONS

        self.rule_id = str(obligation.get("rule_id") or "")
        self.rule_conditions = RULE_EFFECT_CONDITIONS.get(self.rule_id, ())
        self.is_protocol_effect_rule = self.rule_id in PROTOCOL_EFFECT_CONDITIONS
        self.positive_conditions = obligation.get("positive_conditions") or ()
        self.counter_conditions = obligation.get("counterfact_kinds") or ()
        self.candidate_uid = str(
            self.input_data.get("finding_uid") or obligation.get("candidate_uid") or ""
        )
        self.cluster_uid = str(
            self.input_data.get("validation_cluster_uid")
            or obligation.get("validation_cluster_uid")
            or ""
        )
        self.build_context_id = str(input_data.get("candidate_build_context_id") or "")
        self.subject_uid = str(
            input_data.get("candidate_subject_uid") or obligation.get("subject_uid") or ""
        )
        self.function_uid = str(obligation.get("function_uid") or obligation.get("function") or "")
        catalog = self.evidence_slice.get("evidence_ref_catalog")
        self.allowed_refs = set(catalog) if isinstance(catalog, dict) else set()
        decision_facts = self.evidence_slice.get("decision_facts")
        decision_facts = decision_facts if isinstance(decision_facts, dict) else {}
        self.required_fact_kinds = set(input_data.get(
            "required_investigation_fact_kinds", decision_facts.get("missing_fact_kinds")
        ) or ())
        self.input_fact_records = current_input_fact_records(
            catalog or {}, decision_facts, self.build_context_id
        )
        raw_missing = self.evidence_slice.get("allowed_missing_fact_kinds")
        candidate_policy_present = isinstance(raw_missing, list)
        if not candidate_policy_present:
            raw_missing = decision_facts.get("missing_fact_kinds")
        self.allowed_fact_kinds = {
            str(value).strip().lower()
            for value in (raw_missing if isinstance(raw_missing, list) else [])
            if str(value).strip()
        }
        if not self.allowed_fact_kinds and not candidate_policy_present:
            self.allowed_fact_kinds = set(VALIDATOR_MISSING_FACT_KINDS)
        if self.input_data.get("autonomous_validation") is True:
            # 自动检查能回答一部分问题，其余允许的问题也可以从本次读到的源码中找答案。
            from ...core.validation.evidence_completion import SUPPORTED_FACT_KINDS

            self.allowed_fact_kinds |= set(SUPPORTED_FACT_KINDS) | {
                "access",
                "shared_state_access",
                "counterexample",
            }
        self.review_enabled = self.input_data.get("review_protocol_enabled") is True
        self.review_session = self.input_data.get("_review_session")
        self.review_schemas = (
            self.review_session.schemas() if self.review_session is not None else []
        )
        self.review_tools = {schema["function"]["name"]: schema for schema in self.review_schemas}
        self.accepted_review: Dict[str, Any] = {}
        self.terminal_output: DecisionOutput | None = None
        self.accepted_result: Dict[str, Any] | None = None
        self.tool_call_signatures: set[str] = set()
        self.repeat_query_receipts: Dict[str, Dict[str, Any]] = {}
        self.evidence_atoms: set[str] = set()
        self.tool_fact_catalog: Dict[str, Dict[str, Any]] = {}
        hypothesis = (self.evidence_slice.get("hierarchical_contract") or {}).get("hypothesis") or {}
        self.assumptions = [a for a in hypothesis.get("assumptions", []) if isinstance(a, str) and a]
        self.review_tool_results: List[Dict[str, Any]] = []
        self.investigation_facts: List[Dict[str, Any]] = []
        self.fact_progress: set[tuple[str, ...]] = set()
        self.observed_queries: List[Dict[str, Any]] = []
        self._locally_prefetched_queries: List[Dict[str, Any]] = []
        self._candidate_file: str = ""
        self._candidate_line: int = 0
        self._candidate_usr: str = ""
        self._candidate_span: tuple[int, int] | None = None
        self._direct_callee_spans: list[tuple[str, int, int, str]] = []
        self._same_file_all_function_spans: list[tuple[str, int, int]] = []
        self._same_file_other_function_spans: list[tuple[int, int]] = []
        self._same_file_function_spans_known: bool = False
        self.query_reuse = self.query_plans.metrics()
        self.local_prefetch_queries = 0
        self._local_context_prefetched = False
        self.consecutive_no_evidence_fact_iterations = 0
        self.last_started_iteration = 0
        self.evidence_facts_at_iteration_start = 0
        self.no_new_evidence_fact_stop = False
        self.completed_lookup = False
        self._compacted_up_to_index: int = 0
        self.conditions = None
        if (
            condition_tasks.ENABLED
            and investigation_reuse.ENABLED
            and pass_kind == "investigation_synthesis"
            and not self.review_enabled
            and self.review_session is None
        ):
            table = condition_tasks.ConditionTable(input_data)
            if table.rows:
                self.conditions = table
        self.fact_tool_schema = self._make_fact_schema()

    @property
    def inline_facts_enabled(self) -> bool:
        return self.pass_kind == "investigation_synthesis" and not self.review_enabled

    def recorded_facts_schema(self) -> Dict[str, Any]:
        return {
            "type": "array",
            "maxItems": _MAX_RECORDED_FACTS,
            "items": deepcopy(self.fact_tool_schema["function"]["parameters"]),
            "description": (
                "Record facts backed by current TOOLFACT or input facts in this final call. "
                "The runtime adds their FACT_V3 references to evidence_refs."
            ),
        }

    def _make_fact_schema(self) -> Dict[str, Any]:
        properties: Dict[str, Any] = {
            "fact_kind": {"type": "string", "enum": sorted(self.allowed_fact_kinds)},
            "evidence_refs": {
                "type": "array",
                "minItems": 1,
                "maxItems": 8,
                "items": {"type": "string"},
                "description": (
                    "Cite current TOOLFACT refs or source-bound decision facts from this input."
                ),
            },
            "summary": {
                "type": "string",
                "minLength": 1,
                "maxLength": 1000,
                "description": "Evidence-backed fact summary written in Simplified Chinese.",
            },
            "claim_scope": {
                "type": "string",
                "enum": ["candidate_premise", "all_paths", "all_accessors"],
                "description": (
                    "Only for fact_kind=counterexample; omit for all other kinds. "
                    "Distinguish a concrete refuted premise from a universal claim."
                ),
            },
            "subject_uid": {
                "type": "string",
                "description": (
                    "Only for fact_kind=counterexample; omit for all other kinds. "
                    "Copy the exact candidate subject UID for the refuted object."
                ),
            },
        }
        if "counterexample" not in self.allowed_fact_kinds:
            del properties["claim_scope"]
            del properties["subject_uid"]
        if self.assumptions:
            properties["discharge_assumption"] = {
                "type": "string", "enum": self.assumptions,
                "description": "Identify the exact assumption established by this source-backed fact.",
            }
        if self.rule_conditions:
            properties["rule_condition"] = {
                "type": "string", "enum": list(self.rule_conditions),
                "description": (
                    "Name the protocol condition supported or refuted, and quote its complete source_line."
                    if self.is_protocol_effect_rule
                    else "For a positive rule witness, also quote its complete source_line."
                ),
            }
        if self.assumptions or self.rule_conditions:
            properties["source_line"] = {
                "type": "string",
                "minLength": 1,
                "description": (
                    "Quote a complete line from a current read_code receipt for any supporting or "
                    "refuting protocol rule_condition, or an excerpt to discharge an assumption."
                    if self.is_protocol_effect_rule
                    else "Quote a current read_code excerpt to discharge an assumption, or a complete "
                    "line for a positive rule witness. Optional for ordinary or refuting facts."
                ),
            }
        condition_enum = (
            list(self.conditions.rows)
            if self.conditions is not None
            else list(dict.fromkeys([*self.positive_conditions, *self.counter_conditions]))
        )
        if condition_enum:
            properties["condition_ids"] = {
                "type": "array",
                "minItems": 1,
                "maxItems": len(condition_enum),
                "items": {"type": "string", "enum": condition_enum},
                "description": "Conditions this current evidence supports or refutes.",
            }
            properties["condition_outcome"] = {
                "type": "string",
                "enum": ["supported", "refuted"],
                "description": "Whether the cited evidence supports or refutes the named condition.",
            }
        return {
            "type": "function",
            "function": {
                "name": self.fact_tool_name,
                "description": (
                    "Record one evidence-backed fact resolved by prior read-only tool results. "
                    "This only updates the current Validator session."
                ),
                "parameters": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": properties,
                    "required": ["fact_kind", "evidence_refs", "summary"],
                },
            },
        }

    def prompt(self, iteration_limit: int, *, evidence_slice: Dict[str, Any] | None = None) -> str:
        if self.pass_kind == "v2b_adjudication":
            session_directive = (
                "Adversarially audit this prior rejection, which lacks deterministic proof. "
                "Look for missed release paths, ineffective guards, ownership transfers, "
                "reachability or lock-coverage facts that challenge its reasoning.\n"
            )
        else:
            session_directive = "Investigate the candidate's unresolved conditions.\n"
        if self.input_data.get("autonomous_validation") is True:
            session_directive += (
                f"Candidate subject UID: {self.subject_uid}. "
                "Follow relevant callers, callees, object transfers and lifecycle endpoints "
                "without waiting for a named provider. To refute this obligation, record a "
                "counterexample with the exact subject_uid and claim_scope. For a local refutation "
                "name the refuted positive condition and cite the site read and any directly "
                "used definitions. Cite supplementary context in the decision. Universal cleanup "
                "or protection claims also need cleanup_coverage or lockset/happens_before "
                "facts for that scope. Keep unrelated root causes as investigation leads.\n"
            )
            if self.required_fact_kinds:
                session_directive += (
                    "For verified, record and cite evidence for each open fact kind: "
                    + ", ".join(sorted(self.required_fact_kinds)) + ".\n"
                )
        if self.input_data.get("balanced_followup_kind") == "caller_contract":
            session_directive += (
                "Resolve the caller contract for the same object. Use the compiler's observed "
                "callers as leads and read the applicable caller or lifecycle paths. Identify "
                "the feasible order or concrete overlap and any ordering, locks or restrictions. "
                "An exported symbol alone gives no call-order or concurrency guarantee. Record "
                "and cite a caller_contract fact when current evidence settles the condition.\n"
            )
        if self.input_data.get("balanced_followup_kind") == "value_range":
            session_directive += (
                "Resolve the descriptor's reachable range using its current acquisition, value "
                "flow and cleanup branches. A cleanup comparison is a guard, not a bound on "
                "the acquired value. Record and cite a value_range fact when current evidence "
                "settles whether a live descriptor can take the bypass branch.\n"
            )
        if self.review_enabled:
            session_directive += (
                "Review the prior_rejection and construct a separate defect_case. A supported "
                "case identifies the actual subject, source, sink, feasible path, trigger and "
                "guard analysis, cites recorded tool evidence and has no missing conditions. "
                "defect_case and refuted prior_rejection cite only current TOOLFACT or FACT_V3 "
                "refs, not input-catalog refs. Every defect_case ref must also appear in "
                "decision.evidence_refs. "
                "A related-candidate proposal returns an audit receipt and supplies no evidence. "
                "The final tool carries decision, prior_rejection and defect_case.\n"
            )
        decision_facts = (self.evidence_slice.get("decision_facts") or {}).get("facts") or []
        if any(f.get("fact_kind") == "indexed_local_premise" for f in decision_facts if isinstance(f, dict)):
            session_directive += (
                "Check the indexed local premise against the source. If it disproves the reported "
                "event or order, cite its UID and the source read when recording the candidate_premise "
                "counterexample. This refutes only that local premise.\n"
            )
        if any(
            isinstance(fact, dict) and fact.get("fact_kind") in {"indexed_lockset", "indexed_access_locksets"}
            for fact in decision_facts
        ):
            session_directive += (
                "The indexed object sites identify readers, writers, locksets and callback registrations. "
                "Cite the fact UIDs and check whether the conflicting accesses can overlap. A missing "
                "lockset is unknown. For a universal refutation, check protection at every site within "
                "complete access coverage for the same object.\n"
            )
        if self.input_data.get("review_positive_case") is True:
            session_directive += (
                "Positive-case experiment: build one concrete witness and test each missing "
                "condition against tools, without lowering confirmation requirements.\n"
            )
        if self.conditions is not None:
            session_directive += (
                "The condition table gives the candidate's current verification tasks. "
                "When recording a fact, name the condition_ids it supports or refutes and its "
                "condition_outcome. Confirmation requires the witness conditions together; "
                "coverage counterclaims are alternative rejection branches, not a mandatory checklist. "
                "Confirmed conditions remain claims, not program proof.\n"
                + json.dumps(
                    {
                        "condition_requirements": [
                            {key: row[key] for key in ("condition_id", "goal", "mode", "purpose")}
                            for row in self.conditions.rows.values()
                        ]
                    },
                    ensure_ascii=False,
                    separators=(",", ":"),
                )
                + "\n"
            )
        if self.rule_conditions:
            session_directive += (
                "For confirmation record each required rule_condition with its source_line from "
                "a current read_code receipt and cite the resulting facts in the final tool. "
                + (
                    "For refutation of this protocol rule, also set rule_condition, matching "
                    "condition_ids, condition_outcome='refuted' and the exact complete source_line "
                    "from a current read_code receipt. "
                    if self.is_protocol_effect_rule
                    else ""
                )
                + "Show the concrete failing path and its observable effect, or the untrusted "
                "size origin and the feasible uncapped allocation path. Cite distinct complete lines for both conditions: "
                + ", ".join(self.rule_conditions) + ".\n"
            )
        if self.assumptions:
            session_directive += (
                "To discharge an assumption, set discharge_assumption to its exact text and "
                "source_line to a supporting excerpt from the current read_code result. "
                f"Pending assumptions: {json.dumps(self.assumptions, ensure_ascii=False)}\n"
            )
        registration = (
            "Final decisions may cite current TOOLFACT, registered FACT_V3 and input-catalog refs. "
        )
        if self.conditions is not None:
            registration += (
                "For an unchanged condition, check the current observations and cite its CONDITION_R* "
                "confirmation_ref in the final tool to register a fresh FACT_V3 in the same turn. "
            )
        if not self.inline_facts_enabled:
            registration += f"Record newly resolved conditions through {self.fact_tool_name}. "
        session_directive += (
            f"Use the supplied read-only tools within {iteration_limit} model iterations; "
            "there is no independent tool-query quota. Read for a specific candidate condition. "
            + registration
            + "Only new code or fact records from successful reads and checks earn a TOOLFACT. "
            "Partial results support only the records returned. Errors, empty reads and diagnostics "
            "supply no evidence. Fact kinds are a vocabulary, not a checklist. Rephrasing or "
            "rebundling existing support is not progress. After two completed rounds without "
            "new evidence or condition support, finish with what is established. Query further "
            "only for a remaining condition or contradiction; stop when the decision is supported "
            "or the missing condition cannot be resolved. "
        )
        if self.inline_facts_enabled:
            session_directive += (
                "When ready to conclude, call emit_validator_result_v3 alone with supported or "
                "refuted facts in recorded_facts. Their FACT_V3 references are added automatically. "
                f"Use {self.fact_tool_name} during investigation when an intermediate record is needed. "
                "If more facts than the final tool can carry are needed, record the rest before concluding."
            )
        else:
            session_directive += (
                "Independent fact records may be submitted together; submit the final tool alone "
                "on the following turn."
            )
        return session_directive + "\n\n" + json.dumps(
            self.evidence_slice if evidence_slice is None else evidence_slice,
            ensure_ascii=False,
            separators=(",", ":"),
        )

    @staticmethod
    def evidence_location(args: Any, result: Dict[str, Any]) -> Dict[str, Any]:
        arguments = args if isinstance(args, dict) else {}
        data = result.get("data") if isinstance(result, dict) else None
        data = data if isinstance(data, dict) else {}
        symbol = data.get("symbol") or data.get("subject") or {}
        symbol = symbol if isinstance(symbol, dict) else {}

        def locate(value: Any) -> Dict[str, Any]:
            children: Iterable[Any]
            if isinstance(value, dict):
                if (value.get("file") or value.get("file_path")) and (
                    value.get("line") or value.get("start_line")
                ):
                    return value
                preferred = (
                    "site",
                    "location",
                    "records",
                    "edges",
                    "paths",
                    "findings",
                    "matches",
                    "items",
                    "source",
                    "symbol",
                    "subject",
                )
                children = (value.get(key) for key in dict.fromkeys((*preferred, *value)))
            elif isinstance(value, list):
                children = iter(value)
            else:
                return {}
            for nested in children:
                found = locate(nested)
                if found:
                    return found
            return {}

        location = locate(data) or arguments
        source = data.get("source", data)
        start = location.get("start_line") or location.get("line")
        if not start and isinstance(source, dict) and source.get("code") and arguments.get("file_path"):
            # A direct file read without a range starts at the beginning of the file.
            start = arguments.get("start_line", 1)
        end = location.get("end_line")
        if not end and isinstance(start, int) and isinstance(source, dict) and isinstance(source.get("code"), str):
            end = start + max(0, len(source["code"].splitlines()) - 1)
        return {
            "file": str(location.get("file") or location.get("file_path") or ""),
            "function": str(
                symbol.get("qualified_name")
                or symbol.get("name")
                or data.get("function")
                or location.get("function")
                or arguments.get("func_name")
                or ""
            ),
            "start_line": start,
            "end_line": end or location.get("line"),
        }

    def record_fact(self, args: Any) -> Dict[str, Any]:
        prepared = self._prepare_fact(args)
        if not prepared["success"]:
            return prepared
        self._register_fact(prepared["fact"], args)
        prepared["instruction"] = (
            "Cite this FACT_V3 ref in the final result. Record other resolved "
            "conditions if needed; query only for a specific unresolved condition "
            "or contradiction. If none remain, submit the final tool alone. "
            "Recording a fact does not by itself prove the candidate."
        )
        if self.conditions is not None:
            prepared["remaining_validation_tasks"] = self.conditions.remaining()
        return prepared

    def _source_witness(
        self, refs: list[str], source_line: str, *, exact_line: bool
    ) -> dict[str, str] | None:
        from ...tools.read_code import current_read_line

        quote = re.sub(r"(?m)^[ \t]*\d+[ \t]*\| ?", "", source_line).strip()
        if not quote:
            return None
        line_hash = hashlib.sha256(quote.encode("utf-8")).hexdigest()
        for ref in refs:
            read = self.tool_fact_catalog.get(ref)
            if read and read.get("tool_name") == "read_code" and current_read_line(
                read.get("read_receipt") or "",
                self.build_context_id,
                read.get("source_revision") or "",
                line_hash,
                "" if exact_line else quote,
            ):
                return {"source_line_hash": line_hash, "source_quote": quote, "source_ref": ref}
        return None

    def _prepare_fact(self, args: Any) -> Dict[str, Any]:
        """先核对这条说法及其来源。核对通过后，调用方才会把它记入调查记录。"""
        from ...core.validation.condition_tasks import supports_verified_fact

        error = validate_function_arguments(self.fact_tool_schema["function"]["parameters"], args)
        if error:
            return {"success": False, "error": error}
        fact_kind, refs = args["fact_kind"], sorted(set(args["evidence_refs"]))
        catalog = {**self.input_fact_records, **self.tool_fact_catalog}
        if any(ref not in catalog for ref in refs):
            return {
                "success": False,
                "error": "investigation facts must cite prior TOOLFACT refs or current input facts",
            }
        summary = args["summary"].strip()
        if not summary:
            return {"success": False, "error": "fact summary is invalid"}
        subject_uid = str(args.get("subject_uid") or "")
        if fact_kind != "counterexample" and (subject_uid or args.get("claim_scope")):
            return {
                "success": False,
                "error": "subject_uid and claim_scope require a counterexample fact",
            }
        if fact_kind == "counterexample" and (
            not subject_uid
            or subject_uid != self.subject_uid
            or args.get("claim_scope") not in {"candidate_premise", "all_paths", "all_accessors"}
        ):
            return {
                "success": False,
                "error": "counterclaim requires the current exact object, build and claim scope",
            }
        backing = [catalog[ref] for ref in refs]
        from ...tools.read_code import current_tool_build

        if self.build_context_id and any(
            not current_tool_build(value, self.build_context_id) for value in backing
        ):
            return {"success": False, "error": "fact evidence belongs to a different build"}
        if not any(ref in self.tool_fact_catalog for ref in refs) and not any(
            row.get("fact_kind") == fact_kind for row in backing
        ):
            return {"success": False, "error": "a new fact kind needs a current tool read"}
        fact = {
            "fact_kind": fact_kind,
            "evidence_refs": refs,
            "summary": summary,
            "claim_scope": str(args.get("claim_scope") or ""),
            "subject_uid": subject_uid,
            "build_context_id": self.build_context_id,
        }
        condition_ids = sorted(set(args.get("condition_ids") or []))
        outcome = args.get("condition_outcome")
        assumption = args.get("discharge_assumption")
        rule_condition = args.get("rule_condition")
        if assumption:
            if outcome == "refuted":
                return {"success": False, "error": "discharge_assumption requires supporting evidence"}
            witness = self._source_witness(refs, args.get("source_line", ""), exact_line=False)
            if not witness:
                return {
                    "success": False,
                    "error": "discharge_assumption requires a current build-bound read_code "
                    "source_line matching an excerpt in the cited evidence_refs",
                }
            fact["assumption_witness"] = {**witness, "assumption": assumption}
        if rule_condition and (
            outcome != "refuted"
            or (self.is_protocol_effect_rule and rule_condition in condition_ids)
        ):
            witness = self._source_witness(refs, args.get("source_line", ""), exact_line=True)
            if not witness:
                return {
                    "success": False,
                    "error": "rule_condition requires a current build-bound read_code source_line "
                    "matching one complete line in the cited evidence_refs",
                }
            fact["rule_witness"] = {**witness, "condition": rule_condition}
        if condition_ids:
            fact["condition_ids"] = condition_ids
        # Support is implicit for an unlabelled fact. Preserve its existing identity.
        if condition_ids or outcome == "refuted":
            fact["condition_outcome"] = outcome or "supported"
        dependencies = sorted({value["dependency_code_hash"] for value in backing})
        locations = [
            value["location"]
            for value in backing
            if value["location"].get("function")
            or (value["location"].get("file") and value["location"].get("start_line"))
        ]
        if not locations or not all(dependencies):
            return {"success": False, "error": "source dependency or location missing"}
        fact["satisfies_fact_kinds"] = (
            [fact_kind] if supports_verified_fact(
                fact, self.positive_conditions, self.counter_conditions
            ) else []
        )
        identity = {
            **fact,
            "candidate": self.candidate_uid,
            "cluster": self.cluster_uid,
            "dependency_hashes": dependencies,
        }
        fact.update(
            fact_uid="FACT_V3_" + _digest(identity)[:32],
            producer_engine="validator_readonly_tool_session",
            dependency_code_hash=hashlib.sha256(
                "\n".join(dependencies).encode("utf-8")
            ).hexdigest(),
            locations=locations,
            origin="validator_tool_evidence",
        )
        return {"success": True, "fact": fact}

    def _register_fact(self, fact: Dict[str, Any], args: Any) -> None:
        fact_uid = fact["fact_uid"]
        if fact_uid not in self.fact_ids:
            self.fact_ids.add(fact_uid)
            self.investigation_facts.append(fact)
            if self.conditions is not None:
                self.conditions.record(fact, self.tool_fact_catalog)
        # 同一份材料换个说法只算一次。它若回答了新问题，或改变了之前的判断，就算新进展。
        self.fact_progress.update(
            (
                fact["fact_kind"],
                ref,
                fact["subject_uid"],
                fact["claim_scope"],
                condition,
                fact.get("condition_outcome", ""),
            )
            for ref in fact["evidence_refs"]
            for condition in fact.get("condition_ids") or [""]
        )
        self.allowed_refs.add(fact_uid)
        if self.review_session is not None:
            self.review_session.record_result(
                self.fact_tool_name, args, {"success": True, "fact": fact}
            )

    def _prepare_confirmations(self, recipes: list[Dict[str, Any]]) -> Dict[str, Any]:
        """先把整组材料都核对一遍，避免最后一项出错时，前几项已经被当作事实。"""
        prepared = []
        for recipe in recipes:
            fact_args = {
                key: recipe[key]
                for key in (
                    "fact_kind",
                    "summary",
                    "evidence_refs",
                    "condition_ids",
                    "condition_outcome",
                )
            }
            if recipe["fact_kind"] == "counterexample":
                fact_args.update(claim_scope=recipe["claim_scope"], subject_uid=self.subject_uid)
            result = self._prepare_fact(fact_args)
            if not result["success"]:
                return result
            prepared.append((result["fact"], fact_args))
        return {"success": True, "facts": prepared}

    def __call__(self, name: str, args: Any, *, local_prefetch: bool = False) -> Dict[str, Any]:
        token = current_cancellation_token()
        if token is not None:
            token.raise_if_cancelled()
        if name == self.fact_tool_name:
            return self.record_fact(args)
        if self.no_new_evidence_fact_stop:
            return {
                "success": False,
                "error": "validator_v3_no_new_evidence_fact_stop; emit the final result",
            }
        from ...tools.policy import KNOWLEDGE_READ_TOOLS

        request = args
        if (
            name == "read_code"
            and self.build_context_id
            and isinstance(args, dict)
            and args.get("build_context_id") is None
        ):
            request = {**args, "build_context_id": self.build_context_id}
        signature = _digest([name, args])
        repeat_key = ""
        if name in {
            "read_code",
            "search_code",
            "query_code_graph",
        }:
            repeat_key = _digest([self.build_context_id, name, request])
            if repeat_key in self.repeat_query_receipts:
                return self.repeat_query_receipts[repeat_key]
        if signature in self.tool_call_signatures:
            return {"success": False, "error": "validator_v3_duplicate_tool_query"}
        if self.review_session is not None and name in self.review_tools:
            error = validate_function_arguments(self.review_tools[name], args)
            if error:
                return {"success": False, "error": error}
            if name == "propose_related_candidate" and any(
                ref not in self.tool_fact_catalog and ref not in self.fact_ids
                for ref in args["evidence_refs"]
            ):
                return {
                    "success": False,
                    "error": "related proposal requires recorded tool evidence",
                }
            tool_result = self.review_session.execute(name, args)
        else:
            tool_result = self.execute_tool(name, request)
        if token is not None:
            token.raise_if_cancelled()
        if name in KNOWLEDGE_READ_TOOLS:
            return {**tool_result, "validator_new_evidence": False,
                    "instruction": "Project documentation is background. Check current source code."}
        succeeded = self.query_plans.query_succeeded(tool_result)
        if succeeded:
            self.tool_call_signatures.add(signature)
        observations = self._locally_prefetched_queries if local_prefetch else self.observed_queries
        self.query_plans.remember_query(observations, name, args, tool_result)
        qid = ""
        if self.conditions is not None:
            qid = self.conditions.observe(
                name, args, tool_result, self.prior_observations.get(signature)
            )
        if self.review_enabled or self.review_session is not None:
            self.review_tool_results.append(
                {"name": name, "arguments": args, "result": tool_result}
            )
        result = dict(tool_result)
        if name in self.review_tools and name not in _REVIEW_EVIDENCE_TOOLS:
            result.update(
                validator_new_evidence=False,
                instruction="This action receipt is not code evidence.",
            )
        else:
            result.update(self._admit_observation(name, args, tool_result, qid, succeeded))
        if repeat_key and succeeded and result.get("evidence_ref") in self.tool_fact_catalog:
            self.repeat_query_receipts[repeat_key] = {
                **{
                    key: result[key]
                    for key in ("success", "status", "coverage", "page")
                    if key in result
                },
                "evidence_ref": result["evidence_ref"],
                "reused_from_tool_fact": result["evidence_ref"],
                "validator_new_evidence": False,
                "instruction": "Identical observation. Cite the original evidence reference above.",
            }
        if self.review_session is not None:
            self.review_session.record_result(name, args, result)
        return result

    @staticmethod
    def _ranges_overlap(start_a: int, end_a: int, start_b: int, end_b: int) -> bool:
        return start_a <= end_b and start_b <= end_a

    def _tag_read_code_dependency(self, record: Dict[str, Any]) -> None:
        """Stamp verified build-scoped dependency tags onto an admitted ``read_code`` record."""
        if (
            record.get("tool_name") != "read_code"
            or not record.get("read_receipt")
            or not self.candidate_uid
        ):
            return
        loc = record.get("location")
        if not isinstance(loc, Mapping):
            return
        r_file = str(loc.get("file") or "").replace("\\", "/")
        r_start = loc.get("start_line")
        r_end = loc.get("end_line")
        if (
            not r_file
            or type(r_start) is not int
            or type(r_end) is not int
            or r_start <= 0
            or r_end < r_start
        ):
            return
        r_builds = set(record.get("build_context_ids") or ())
        same_candidate_file = bool(self._candidate_file and r_file == self._candidate_file)
        overlaps_candidate = same_candidate_file and (
            (
                self._candidate_span is not None
                and self._ranges_overlap(
                    r_start, r_end, self._candidate_span[0], self._candidate_span[1]
                )
            )
            or (self._candidate_line > 0 and r_start <= self._candidate_line <= r_end)
        )
        same_tu = record.get("same_tu_dependency") is True

        # 1. Verified direct callee or expanded macro span (any length, same-TU or linked TU).
        if not overlaps_candidate and not record.get("local_dependency_of"):
            for c_file, c_start, c_end, c_build in self._direct_callee_spans:
                if r_file != c_file:
                    continue
                if c_build and c_build not in r_builds:
                    continue
                if c_start <= r_start <= r_end <= c_end:
                    record["local_dependency_of"] = self.candidate_uid
                    break
                if (
                    same_candidate_file
                    and same_tu
                    and self._same_file_function_spans_known
                    and self._ranges_overlap(r_start, r_end, c_start, c_end)
                    and not any(
                        self._ranges_overlap(r_start, r_end, os_line, oe_line)
                        for os_line, oe_line in self._same_file_other_function_spans
                    )
                ):
                    record["local_dependency_of"] = self.candidate_uid
                    break

        if not (same_candidate_file and same_tu and self._same_file_function_spans_known):
            return

        # 2. Same-file non-callable declaration range (struct/typedef/enum/macro/static table
        #    lines that do not overlap any function body in this TU's file).
        if not overlaps_candidate and not any(
            self._ranges_overlap(r_start, r_end, fs_line, fe_line)
            for _usr, fs_line, fe_line in self._same_file_all_function_spans
        ):
            record["same_tu_non_callable_decl_of"] = self.candidate_uid

        # 3. Same-file bounded site read covering the reported line without leaking into any
        #    non-callee function body (handles signature/header lines and macro-generated sites).
        if (
            self._candidate_line > 0
            and r_start <= self._candidate_line <= r_end
            and not any(
                self._ranges_overlap(r_start, r_end, os_line, oe_line)
                for os_line, oe_line in self._same_file_other_function_spans
            )
        ):
            record["site_local_read_of"] = self.candidate_uid

    def _admit_observation(
        self, name: str, args: Any, tool_result: Dict[str, Any], qid: str, succeeded: bool
    ) -> Dict[str, Any]:
        """工具确实带回新材料时才给它编号，后续可以凭编号找回来源。"""
        new_atoms = _tool_result_evidence_atoms(name, tool_result) - self.evidence_atoms
        if not new_atoms:
            data = tool_result.get("data")
            empty_lookup = isinstance(data, Mapping) and any(
                isinstance(data.get(key), list) and not data[key]
                for key in _RECORD_COLLECTIONS.get(name, ())
            )
            if (succeeded and empty_lookup) or tool_result.get("status") == "unsupported":
                self.completed_lookup = True
            instruction = (
                "This result adds no source evidence. Use existing TOOLFACT refs for "
                "supported facts; do not infer safety from an empty observation."
                if succeeded
                else "The query failed and supplied no evidence. Correct the indicated "
                "arguments if this read is still needed. Do not record a fact from "
                "this error; if the condition cannot be resolved, finish uncertain."
            )
            return {"validator_new_evidence": False, "instruction": instruction}

        fingerprint = _digest(tool_result)
        identity = [
            self.candidate_uid,
            self.cluster_uid,
            self.build_context_id,
            name,
            args,
            fingerprint,
        ]
        ref = "TOOLFACT_" + _digest(identity)[:32]
        source = tool_result["data"].get("source", tool_result["data"])
        code = source.get("code") if isinstance(source, Mapping) else None
        if isinstance(code, str) and code:
            if name == "read_code":
                code = re.sub(r"(?m)^\s*\d+\s*\| ?", "", code)
            dependency = source.get("revision") or hashlib.sha256(code.encode("utf-8")).hexdigest()
            dependency_basis = "source_text"
        else:
            data = tool_result["data"]
            indexed = [data, data.get("source"), data.get("symbol"), data.get("subject"),
                       *(row for _, row in _evidence_records(name, data))]
            hashes = sorted({digest for row in indexed if isinstance(row, Mapping)
                             for digest in [row.get("dependency_code_hash") or row.get("code_hash")]
                             if isinstance(digest, str) and digest})
            if hashes:
                dependency = hashes[0] if len(hashes) == 1 else _digest(hashes)
                dependency_basis = "indexed_source_hash"
            else:
                dependency = _digest(sorted(_tool_result_evidence_atoms(name, tool_result)))
                dependency_basis = "indexed_observation"
        record: dict[str, Any] = {
            "evidence_ref": ref,
            "tool_name": name,
            "arguments_hash": _digest(args),
            "result_hash": fingerprint,
            "dependency_code_hash": dependency,
            "dependency_basis": dependency_basis,
            "build_context_ids": sorted(
                set(
                    _build_context_ids(
                        tool_result.get("data")
                        if name == "read_code"
                        else [args, tool_result.get("data")]
                    )
                )
            ),
            "location": self.evidence_location(args, tool_result),
        }
        self.evidence_atoms.update(new_atoms)
        if name == "read_code" and isinstance(source, Mapping):
            record["source_revision"] = source.get("revision")
            record["read_receipt"] = source.get("read_receipt")
            if source.get("same_tu_dependency") is True:
                record["same_tu_dependency"] = True
            if source.get("absolute_path_hash"):
                record["location"]["absolute_path_hash"] = source["absolute_path_hash"]
            if isinstance(args, dict) and args.get("build_context_id") not in {
                None,
                self.build_context_id,
            }:
                record["build_context_ids"] = sorted(
                    set(record["build_context_ids"]) | {args["build_context_id"]}
                )
            self._tag_read_code_dependency(record)
        self.tool_fact_catalog[ref] = record
        if self.conditions is not None:
            record["query_id"] = qid
            self.conditions.bind_evidence(qid, ref)
            instruction = (
                "Use this CURRENT evidence to check the condition tasks. Evidence-ready recipes "
                "can be reconfirmed by citing their confirmation_ref directly in the final tool. "
            )
        if self.inline_facts_enabled:
            instruction = (
                (instruction if self.conditions is not None else "")
                + "Cite this observation for newly resolved or changed conditions. When ready "
                "to conclude, include those facts in recorded_facts in the final tool."
            )
        elif self.conditions is not None:
            instruction += f"Record only newly resolved or changed conditions through {self.fact_tool_name}."
        else:
            instruction = (
                f"If this resolves a required condition, call {self.fact_tool_name} now, citing {ref}. "
                "You may also cite this observation directly in the final decision. "
                "Do not defer supported fact registration until the iteration budget is exhausted."
            )
        self.allowed_refs.add(ref)
        return {"evidence_ref": ref, "validator_new_evidence": True, "instruction": instruction}

    @property
    def final_fact_tool(self) -> str:
        """Only register observations backed by already collected evidence."""
        return self.fact_tool_name if self.tool_fact_catalog else ""

    def project_investigation_messages(
        self, messages: List[Dict[str, Any]], *, spent_tokens: int, final_iteration: bool = False
    ) -> None:
        """Shorten the wire copy only. Keep the transcript and the replay catalog intact."""
        if (
            self.pass_kind != "investigation_synthesis"
            or self.input_data.get("scan_depth") not in {"balanced", "deep"}
        ):
            return
        def fold(start: int, end: int) -> None:
            for message in messages[start:end]:
                content = message.get("content")
                if (
                    message.get("role") != "tool"
                    or not isinstance(content, str)
                    or len(content) <= 2500
                ):
                    continue
                try:
                    result = json.loads(content)
                except ValueError:
                    continue
                ref = result.get("evidence_ref") if isinstance(result, dict) else None
                record = self.tool_fact_catalog.get(ref) if isinstance(ref, str) else None
                if (
                    record is None
                    or not record["location"].get("file")
                    or not record["location"].get("start_line")
                ):
                    continue
                data = result.get("data") or {}
                source = data.get("source") or data if isinstance(data, dict) else {}
                summary = source.get("code") if isinstance(source, dict) else None
                summary = str(summary or json.dumps(data, ensure_ascii=False))[:480]
                message["content"] = json.dumps(
                    {
                        "evidence_ref": ref,
                        "tool": record["tool_name"],
                        "location": record["location"],
                        "result_hash": record["result_hash"],
                        "summary_excerpt": summary,
                    },
                    ensure_ascii=False,
                )

        # Measure the already folded view. Raw transcript length never falls, so
        # measuring it would keep moving the anchor on every subsequent turn.
        anchor = self._compacted_up_to_index
        fold(0, anchor)
        if LLMClient.estimate_tokens(messages) > _COMPACTION_TRIGGER_TOKENS:
            assistant_turns = [
                i for i, message in enumerate(messages) if message.get("role") == "assistant"
            ]
            if len(assistant_turns) > 3 and assistant_turns[-3] > anchor:
                self._compacted_up_to_index = assistant_turns[-3]
                fold(anchor, self._compacted_up_to_index)
        soft_limit = self.input_data.get("v3_soft_token_budget", 0)
        if soft_limit and spent_tokens >= soft_limit and not final_iteration:
            notice = (
                "The advisory token budget has been reached. Prefer submitting the final tool "
                "with the registered FACT_V3 and TOOLFACT references. If a decisive fact is "
                "still missing, you may check it or submit an uncertain decision."
            )
            messages.append({"role": "user", "content": notice})
        # Budget, final-turn and truncation instructions can follow a pending user prompt.
        # Keep them in one text turn on the wire, without editing the recorded messages.
        while len(messages) >= 2 and messages[-1].get("role") == messages[-2].get("role") == "user":
            previous, current = messages[-2:]
            if not isinstance(previous.get("content"), str) or not isinstance(current.get("content"), str):
                break
            messages[-2:] = [{**previous, "content": previous["content"] + "\n\n" + current["content"]}]

    def _zscope_start_iteration(self, iteration: int) -> bool:
        """连续三轮无调查进展后，用已获得的证据收尾。"""
        normalized = max(1, int(iteration or 1))
        if normalized <= self.last_started_iteration:
            return self.no_new_evidence_fact_stop
        current_evidence_fact_count = len(self.tool_fact_catalog) + len(self.fact_progress)
        if self.last_started_iteration:
            if (
                current_evidence_fact_count > self.evidence_facts_at_iteration_start
                or self.completed_lookup
            ):
                self.consecutive_no_evidence_fact_iterations = 0
            else:
                self.consecutive_no_evidence_fact_iterations += 1
        self.completed_lookup = False
        self.evidence_facts_at_iteration_start = current_evidence_fact_count
        self.last_started_iteration = normalized
        self.no_new_evidence_fact_stop = self.consecutive_no_evidence_fact_iterations >= 3
        return self.no_new_evidence_fact_stop

    def replay_queries(self, messages: List[Dict[str, Any]], *, read_tool: Any = None) -> List[Dict[str, Any]]:
        # 提问前用上次的查法重读当前代码。旧答案和旧证明可能已经过时。
        prefetched = []
        available_tools = {schema["function"]["name"] for schema in self.tools_schema}
        for step in self.prior_queries:
            cancellation = current_cancellation_token()
            if cancellation is not None:
                cancellation.raise_if_cancelled()
            if step["name"] not in available_tools:
                continue
            current = self(step["name"], step["arguments"])
            if (
                step["name"] == "read_code" and self.inline_facts_enabled
                and isinstance(read_tool, ReadCodeTool) and isinstance(read_tool.code_index, ScopedCodeIndex)
            ):
                data = current.get("data") or {}
                source = data.get("source") or {}
                if "read_receipt" in source:
                    current = {**current, "data": {**data, "source": {
                        k: v for k, v in source.items() if k != "read_receipt"
                    }}}
            self.query_reuse["replayed_queries"] += 1
            observation = next(
                (
                    value["observation"]
                    for value in self.observed_queries
                    if value["name"] == step["name"] and value["arguments"] == step["arguments"]
                ),
                None,
            )
            if not self.query_plans.query_succeeded(current):
                self.query_reuse["failed_queries"] += 1
                change = "query_failed"
            else:
                from ...core.validation.condition_tasks import observation_view

                changed = observation is None or observation_view(observation) != observation_view(
                    step["observation"]
                )
                self.query_reuse["changed_results" if changed else "unchanged_results"] += 1
                change = "changed" if changed else "unchanged"
            prefetched.append(
                {
                    "tool": step["name"],
                    "arguments": step["arguments"],
                    "change": change,
                    "current_result": current,
                }
            )
        if prefetched:
            messages.append(
                {
                    "role": "user",
                    "content": (
                        "These read-only queries were executed again in the CURRENT build, before this turn. "
                        "Use their current results instead of repeating identical queries. They are observations, "
                        "not prior verdicts or proofs. Reassess the current candidate, new counterevidence and "
                        "remaining obligations; query further whenever needed. Empty, paged or truncated results "
                        "do not establish universal absence. Use the condition continuation instructions below "
                        "when provided. Record supported facts using the session instructions.\n"
                        + json.dumps(prefetched, ensure_ascii=False, separators=(",", ":"))
                    ),
                }
            )
        if self.conditions is not None and prefetched:
            plan = self.input_data.get("_investigation_query_plan") or {}
            self.conditions.prepare(plan.get("condition_plan"), self.prior_queries)
            messages.append(
                {
                    "role": "user",
                    "content": "Current condition progress and remaining tasks. Check proposed claims against CURRENT query results. Cite matching confirmation_ref values in the final decision to register fresh facts and conclude in one turn; investigate changed or contradicted conditions.\n"
                    + json.dumps(
                        {
                            "conditions": list(self.conditions.rows.values()),
                            "remaining_tasks": self.conditions.remaining(),
                            "ready_recipes": {
                                rid: {
                                    key: recipe[key]
                                    for key in (
                                        "condition_ids",
                                        "condition_outcome",
                                        "summary",
                                        "evidence_refs",
                                        "confirmation_ref",
                                    )
                                }
                                for rid, recipe in self.conditions.ready.items()
                            },
                            "query_scope_changes": [
                                {
                                    key: value[key]
                                    for key in (
                                        "query_id",
                                        "kind",
                                        "coverage",
                                        "change",
                                        "added",
                                        "removed",
                                        "page",
                                        "missing",
                                    )
                                }
                                for value in self.conditions.subscriptions.values()
                            ],
                        },
                        ensure_ascii=False,
                        separators=(",", ":"),
                    ),
                }
            )

        return prefetched

    def prefetch_local_context(
        self,
        messages: List[Dict[str, Any]],
        *,
        read_tool: Any,
        replayed: Iterable[Dict[str, Any]] = (),
    ) -> Dict[str, Any] | None:
        """Add current source reads and published symbol IDs to the first turn."""
        from ...retrieval.build_context import input_validation_pass

        with input_validation_pass():
            return self._prefetch_local_context_body(
                messages, read_tool=read_tool, replayed=replayed
            )

    def _prefetch_local_context_body(
        self,
        messages: List[Dict[str, Any]],
        *,
        read_tool: Any,
        replayed: Iterable[Dict[str, Any]] = (),
    ) -> Dict[str, Any] | None:
        if (
            not self.inline_facts_enabled
            or self._local_context_prefetched
            or not isinstance(read_tool, ReadCodeTool)
            or not isinstance(read_tool.catalog, SymbolCatalog)
            or read_tool.source_access is None
            or not any(s["function"]["name"] == "read_code" for s in self.tools_schema)
        ):
            return None
        self._local_context_prefetched = True
        catalog, access = read_tool.catalog, read_tool.source_access
        index = read_tool.code_index
        scoped = index if isinstance(index, ScopedCodeIndex) else None
        if scoped and self.build_context_id and self.build_context_id != scoped.scope.build_context_id:
            return None
        records: Iterable[Dict[str, Any]]
        try:
            records = () if scoped else catalog.snapshot().by_id.values()
        except CancellationError:
            raise
        except (RuntimeError, OSError, ValueError):
            # Catalog construction can fail independently of file-range reads.
            records = ()

        obligation = self.evidence_slice.get("obligation")
        obligation = obligation if isinstance(obligation, dict) else {}
        code = self.evidence_slice.get("code")
        code = code if isinstance(code, dict) else {}
        location = obligation.get("location")
        if isinstance(location, str):
            match = re.fullmatch(r"(.+?):([1-9]\d*)(?::[1-9]\d*)?", location.strip())
            if match:
                location = {"file": match[1], "line": int(match[2])}
            else:
                location = {"line": int(location)} if location.isascii() and location.isdecimal() else {}
        location = location if isinstance(location, dict) else {}
        snippet = code.get("location_snippet")
        snippet_file = snippet.get("file") if isinstance(snippet, dict) else ""
        file = access.relative_source(
            location.get("file") or location.get("file_path") or obligation.get("file") or snippet_file
        )
        line = location.get("line") or location.get("start_line") or 0
        line = line if type(line) is int and line > 0 else 0

        def hint(row: Any) -> tuple[str, Any, Any]:
            row = {"name": row} if isinstance(row, str) else row
            if not isinstance(row, dict):
                return "", "", ""
            name = (
                row.get("name") or row.get("function") or row.get("caller_name") or row.get("callee_name")
            )
            path = row.get("file") or row.get("filename") or row.get("file_path")
            return name if isinstance(name, str) else "", path, row.get("usr")

        related = {}
        for key, limit in (("callers", 8), ("callees", 12)):
            rows = code.get(key)
            related[key] = rows[:limit] if isinstance(rows, list) else []
        candidate_hint = hint(obligation.get("function"))
        names = {candidate_hint[0], *(hint(row)[0] for rows in related.values() for row in rows)}
        named: dict[str, list[Dict[str, Any]]] = {}
        for record in records:
            if record["kind"] in {"function", "method"}:
                for name in names.intersection((record["name"], record["qualified_name"], record["index_name"])):
                    named.setdefault(name, []).append(record)

        cached_links: list[Any] = []

        def load_links() -> Any:
            if not cached_links:
                factory = getattr(scoped.base_index(), "linked_targets", None) if scoped else None
                cached_links.append(factory() if callable(factory) else None)
            return cached_links[0]

        def symbol(
            locator: tuple[str, Any, Any],
            file_hint: str = "",
            containing_line: int = 0,
            *,
            neighbor: bool = False,
            linked: bool = False,
        ) -> Dict[str, Any] | None:
            name, path, usr = locator
            if path:
                hint_path = access.relative_source(path)
                if not hint_path or (scoped and file_hint and file_hint != hint_path):
                    return None
                file_hint = hint_path
            if scoped:
                span = scoped.prefetch_function_span(
                    name, access, usr=usr or "", file_hint=file_hint,
                    linked_neighbor=linked, links_loader=load_links,
                )
                if span and (not containing_line or span["start_line"] <= containing_line <= span["end_line"]):
                    return span
                return None
            definitions = [
                record for record in named.get(name, ())
                if (not containing_line or record["start_line"] <= containing_line <= record["end_line"])
                and access.allowed(record["file"])
                and catalog.resolve(record["symbol_id"]) is not None
            ]
            matches = [record for record in definitions if not file_hint or record["file"] == file_hint]
            if not matches and neighbor:
                # Cross-TU edges may name the declaration rather than the definition.
                matches = definitions
            if usr:
                matching_usr = [record for record in matches if record["raw"].get("usr") == usr]
                if matching_usr:
                    matches = matching_usr
            return matches[0] if len(matches) == 1 else None

        candidate = symbol(candidate_hint, file, line) if file else None
        self._candidate_file = str(file or "").replace("\\", "/")
        self._candidate_line = line
        self._candidate_usr = str(candidate.get("usr") or "") if candidate else ""
        self._candidate_span = (
            (candidate["start_line"], candidate["end_line"])
            if candidate and candidate.get("file") == self._candidate_file
            else None
        )

        def definition_key(record: Dict[str, Any]) -> Any:
            return record.get("symbol_id") or (
                record["file"], record["start_line"], record["end_line"], record["name"]
            )

        neighbors: Dict[str, list[Dict[str, Any]]] = {}
        short_defs: dict[Any, Dict[str, Any]] = {}
        for key, rows in related.items():
            unique = {}
            for row in rows:
                call_type = row.get("call_type") if isinstance(row, dict) else None
                direct = call_type in (None, "", "direct")
                neighbor = symbol(hint(row), neighbor=True, linked=(key == "callers" or direct))
                if neighbor is not None:
                    identity = definition_key(neighbor)
                    unique[identity] = neighbor
                    if key == "callees" and direct:
                        short_defs[identity] = neighbor
            neighbors[key] = list(unique.values())

        direct_targets: set[str] = set()
        direct_callee_rows: list[Dict[str, Any]] = []
        if scoped and candidate:
            direct_callee_rows = [
                row for row in scoped.get_callees(candidate["usr"])
                if row.get("usr") and row.get("call_type") == "direct"
                and row.get("build_context_id") == self.build_context_id
                and row.get("usr") != self._candidate_usr
            ]
            direct_targets = {row["usr"] for row in direct_callee_rows}

        seen_direct_spans: set[tuple[str, int, int, str]] = set()
        resolved_callee_usrs: set[str] = set()

        def register_direct_span(item: Dict[str, Any]) -> None:
            item_usr = str(item.get("usr") or "")
            if self._candidate_usr and item_usr and item_usr == self._candidate_usr:
                return
            span_key = (
                str(item.get("file") or "").replace("\\", "/"),
                int(item.get("start_line") or 0),
                int(item.get("end_line") or 0),
                str(item.get("build_context_id") or ""),
            )
            if span_key[0] and 0 < span_key[1] <= span_key[2] and span_key not in seen_direct_spans:
                seen_direct_spans.add(span_key)
                self._direct_callee_spans.append(span_key)
                if item_usr:
                    resolved_callee_usrs.add(item_usr)

        if scoped and candidate:
            for item in short_defs.values():
                if item.get("kind") != "macro" and item.get("usr") in direct_targets:
                    register_direct_span(item)
            for row in direct_callee_rows:
                if len(seen_direct_spans) >= 32:
                    break
                callee_usr = str(row.get("usr") or "")
                if not callee_usr or callee_usr in resolved_callee_usrs:
                    continue
                resolved = scoped.prefetch_function_span(
                    str(row.get("name") or ""),
                    access,
                    usr=callee_usr,
                    file_hint=access.relative_source(row.get("filename")) if row.get("filename") else "",
                    linked_neighbor=True,
                    links_loader=load_links,
                )
                if resolved is not None:
                    register_direct_span(resolved)

        if scoped and self._candidate_file:
            file_spans = scoped.file_function_spans(self._candidate_file, access)
            if file_spans is not None:
                self._same_file_function_spans_known = True
                self._same_file_all_function_spans = list(file_spans)
                other_spans: list[tuple[int, int]] = []
                for fn_usr, fn_start, fn_end in file_spans:
                    if self._candidate_usr and fn_usr == self._candidate_usr:
                        continue
                    if self._candidate_span and (fn_start, fn_end) == self._candidate_span:
                        continue
                    if fn_usr and fn_usr in direct_targets:
                        continue
                    if (
                        self._candidate_span is None
                        and self._candidate_line > 0
                        and fn_start <= self._candidate_line <= fn_end
                    ):
                        continue
                    other_spans.append((fn_start, fn_end))
                self._same_file_other_function_spans = other_spans

        for existing_record in self.tool_fact_catalog.values():
            self._tag_read_code_dependency(existing_record)

        replayed_reads: list[Dict[str, Any]] = [
            entry["current_result"] for entry in replayed if entry["tool"] == "read_code"
        ]
        reads = []

        def read(args: Dict[str, Any], path: str, start: int, end: int, build: str = "") -> Dict[str, Any]:
            for result in replayed_reads:
                source = (result.get("data") or {}).get("source") or {}
                fact = self.tool_fact_catalog.get(result.get("evidence_ref") or "")
                if (
                    fact
                    and (not build or (source.get("build_context_id") == build and fact.get("read_receipt")))
                    and source.get("file") == path
                    and source.get("start_line", 0) <= start <= end <= source.get("end_line", 0)
                ):
                    return result  # Its source is already in the replay block.
            if scoped and not self.build_context_id:
                args = {**args, "build_context_id": scoped.scope.build_context_id}
            if scoped and build and build != scoped.scope.build_context_id:
                with read_tool.linked_prefetch_range(scoped.scope.build_context_id, build, path, start, end):
                    result = self("read_code", args, local_prefetch=True)
            else:
                result = self("read_code", args, local_prefetch=True)
            if "reused_from_tool_fact" not in result:
                self.local_prefetch_queries += 1
            source = (result.get("data") or {}).get("source") or {}
            if build and (source.get("build_context_id") != build or not source.get("read_receipt")):
                return {}
            ref = result.get("evidence_ref")
            if ref in self.tool_fact_catalog and source.get("code"):
                reads.append(
                    {
                        "evidence_ref": ref,
                        **({"symbol_id": args["symbol_id"]} if "symbol_id" in args else {}),
                        "file_path": source["file"],
                        "start_line": source["start_line"],
                        "end_line": source["end_line"],
                        "code": source["code"],
                        "truncated": source.get("truncated", False),
                        "next_start_line": source.get("next_start_line"),
                        "dependency_code_hash": self.tool_fact_catalog[ref]["dependency_code_hash"],
                    }
                )
            return result

        def read_definition(record: Dict[str, Any]) -> Dict[str, Any]:
            path, start, end = record["file"], record["start_line"], record["end_line"]
            if scoped:
                args = {"file_path": path, "start_line": start, "end_line": end}
                if end - start + 1 > 200:
                    args["max_lines"] = min(end - start + 1, 500)
                return read(args, path, start, end, record["build_context_id"])
            return read({"symbol_id": record["symbol_id"]}, path, start, end)

        projected = None
        candidate_ref: str = ""
        fallback_location: Dict[str, Any] = {"file": file, "line": line}
        if candidate is not None:
            start, end = candidate["start_line"], candidate["end_line"]
            short_defs.pop(definition_key(candidate), None)
            result = read_definition(candidate)
            candidate_ref = result.get("evidence_ref") or ""
            source = (result.get("data") or {}).get("source") or {}
            record = self.tool_fact_catalog.get(candidate_ref) or {}
            if (
                record
                and source.get("file") == candidate["file"]
                and source.get("start_line", 0) <= start <= end <= source.get("end_line", 0)
                and source.get("code")
            ):
                source_lines = source["code"].splitlines()
                offset = start - source["start_line"]
                candidate_code = "\n".join(source_lines[offset : offset + end - start + 1])
                if scoped and record.get("read_receipt") and line and start <= line <= end:
                    record["candidate_function_span"] = {
                        "candidate_uid": self.candidate_uid, "file": candidate["file"],
                        "start_line": start, "end_line": end,
                    }
                prefetched_macros = self._prefetch_macros(
                    read_tool, access, records, candidate, candidate_code
                )
                short_defs.update((definition_key(macro), macro) for macro in prefetched_macros)
                if scoped:
                    for macro in prefetched_macros:
                        register_direct_span(macro)
                    for existing_record in self.tool_fact_catalog.values():
                        self._tag_read_code_dependency(existing_record)
                if not self.build_context_id or record.get("read_receipt"):
                    projected = self._prefetch_evidence_slice(code, source, candidate_ref, access)
        elif file and line:
            start, end = max(1, line - 12), line + 12
            result = read(
                {"file_path": file, "start_line": start, "end_line": end},
                file, start, end, scoped.scope.build_context_id if scoped else "",
            )
            candidate_ref = result.get("evidence_ref") or ""

            if scoped and candidate_ref:
                window = result["data"]["source"]
                fallback_location = {
                    "name": candidate_hint[0], "kind": "source_range", "file": file,
                    "start_line": window["start_line"], "end_line": window["end_line"],
                }

        definitions = lines = 0

        def read_order(record: Dict[str, Any]) -> tuple[int, str, int, str]:
            rank = 0
            if record["kind"] == "macro":
                rank = 1 if record["macro"]["form"] == "function_like" else 2
            return rank, record["file"], record["start_line"], record.get("symbol_id") or record["name"]

        for record in sorted(short_defs.values(), key=read_order):
            start, end = record["start_line"], record["end_line"]
            size = end - start + 1
            if not (0 < start <= end and size <= _PREFETCH_MAX_DEFINITION_LINES):
                continue
            if definitions >= _PREFETCH_MAX_DEFINITIONS or lines + size > _PREFETCH_MAX_LINES:
                continue
            before = self.local_prefetch_queries
            result = read_definition(record)
            observation = self.tool_fact_catalog.get(result.get("evidence_ref") or "")
            source = (result.get("data") or {}).get("source") or {}
            if (scoped and candidate and self.candidate_uid and observation and observation.get("read_receipt")
                    and (record["kind"] == "macro" or record.get("usr") in direct_targets)
                    and source.get("start_line") == start and source.get("end_line") == end
                    and source.get("file") == record["file"] and not source.get("truncated")):
                # Navigation hints alone cannot make an unrelated definition a local dependency.
                observation["local_dependency_of"] = self.candidate_uid
            if self.local_prefetch_queries > before:
                definitions += 1
                lines += size

        def entry(record: Dict[str, Any]) -> Dict[str, Any]:
            return {
                key: record[key]
                for key in ("name", "symbol_id", "kind", "file", "start_line", "end_line")
                if key in record
            }

        if candidate or file or reads or any(neighbors.values()):
            has_symbol_ids = any(
                str(row.get("symbol_id") or "").startswith("zs1:")
                for row in [candidate or {}, *neighbors["callers"], *neighbors["callees"]]
            )
            guidance = (
                "Use these zs1: symbol IDs unchanged with query_code_graph or read_code. "
                "For a read_code file range, use a project-relative file_path. "
                if has_symbol_ids else
                'Use build-scoped line ranges. Call read_code with project-relative file_path, start_line '
                'and end_line, and search_code with scope="text". Do not guess a symbol_id for query_code_graph. '
            )
            messages.append({
                "role": "user",
                "content": (
                    "Current local source prefetch. " + guidance +
                    "FUNC_* IDs, Clang USRs and absolute paths are invalid tool locators. "
                    "Cite the supplied TOOLFACT references for source already read.\n"
                    + json.dumps({
                        "candidate": {
                            **(entry(candidate) if candidate else fallback_location),
                            "evidence_ref": candidate_ref,
                        },
                        **{key: [entry(record) for record in values] for key, values in neighbors.items()},
                        "reads": reads,
                    }, ensure_ascii=False, separators=(",", ":"))
                ),
            })
        return projected

    def _prefetch_macros(
        self,
        read_tool: ReadCodeTool,
        access: ProjectSourceAccess,
        records: Iterable[Dict[str, Any]],
        candidate: Dict[str, Any],
        candidate_code: str,
    ) -> Iterable[Dict[str, Any]]:
        from ...retrieval.code_index import CodeIndex

        if isinstance(read_tool.code_index, ScopedCodeIndex):
            candidate_code = re.sub(r"(?m)^[ \t]*\d+[ \t]*\| ?", "", candidate_code)
        masked = CodeIndex._mask_c_comments_and_literals(candidate_code)
        identifiers = set(re.findall(r"\b[A-Za-z_]\w*\b", masked)) - _C_CPP_KEYWORDS
        invoked = set(re.findall(r"\b([A-Za-z_]\w*)\s*\(", masked))
        candidate_file = candidate["file"]
        if isinstance(read_tool.code_index, ScopedCodeIndex):
            return read_tool.code_index.prefetch_macro_spans(
                candidate["usr"], candidate_file, identifiers, invoked, access,
            )

        getter = getattr(read_tool.code_index, "get_build_context", None)
        context = getter(self.build_context_id) if self.build_context_id and callable(getter) else None
        dependencies = context.get("dependencies") if isinstance(context, Mapping) else None
        dependency_paths = None
        if isinstance(dependencies, Mapping) and dependencies:
            dependency_paths = {access.relative_source(path) for path in dependencies} - {""}

        matches: dict[str, list[Dict[str, Any]]] = {}
        for record in records:
            if record["kind"] != "macro":
                continue
            form = (record.get("macro") or {}).get("form")
            names = invoked if form == "function_like" else identifiers
            if record["name"] not in names:
                continue
            file = record["file"]
            if dependency_paths is not None:
                if file not in dependency_paths:
                    continue
            elif file != candidate_file:
                path = Path(file)
                if path.suffix.lower() not in _PREFETCH_HEADER_SUFFIXES or "CMakeFiles" in path.parts:
                    continue
            if read_tool.catalog.resolve(record["symbol_id"]) is not None:
                matches.setdefault(record["name"], []).append(record)
        return (items[0] for items in matches.values() if len(items) == 1)

    def reusable_queries(self) -> List[Dict[str, Any]]:
        """Save local prefetches as replays only when a condition used them."""
        if self.conditions is None or not self._locally_prefetched_queries:
            return self.observed_queries
        from ...core.validation.condition_tasks import query_id

        condition_queries = {
            qid for row in self.conditions.rows.values()
            if row["status"] in {"supported", "refuted"}
            for qid in row["query_ids"]
        }
        used_prefetches = [
            step for step in self._locally_prefetched_queries
            if query_id(step["name"], step["arguments"]) in condition_queries
        ]
        return [*self.observed_queries, *used_prefetches][: self.query_plans.MAX_PREFETCH_QUERIES]

    def _prefetch_evidence_slice(
        self, code: Dict[str, Any], source: Dict[str, Any], ref: str, access: ProjectSourceAccess
    ) -> Dict[str, Any]:
        projected = dict(code)
        for key in ("function_context", "function_code"):
            if projected.get(key):
                projected[key] = {"evidence_ref": ref}
        snippet = projected.get("location_snippet")
        if isinstance(snippet, dict) and access.relative_source(snippet.get("file")) == source["file"]:
            start, end = snippet.get("start_line"), snippet.get("end_line")
            if isinstance(start, int) and isinstance(end, int):
                if source["start_line"] <= start <= end <= source["end_line"]:
                    projected["location_snippet"] = {"evidence_ref": ref}
                else:
                    body = snippet.get("code") or snippet.get("content") or snippet.get("text") or ""
                    outside = [
                        line for number, line in enumerate(body.splitlines(keepends=True), start)
                        if not source["start_line"] <= number <= source["end_line"]
                    ]
                    projected["location_snippet"] = {
                        "evidence_ref": ref, "surrounding_code": "".join(outside)
                    }
        elif isinstance(snippet, str) and snippet and snippet in source["code"]:
            projected["location_snippet"] = {"evidence_ref": ref}
        return {**self.evidence_slice, "code": projected}

    def accept_result(self, payload: Any) -> Dict[str, Any]:
        # 先清掉上次结论，免得这次回答失败时还显示上次的成功结果。
        self.accepted_result = None
        self.accepted_review.clear()
        self.terminal_output = (
            payload if isinstance(payload, DecisionOutput) else DecisionOutput.from_payload(payload)
        )
        payload = self.terminal_output.payload
        if not isinstance(payload, dict):
            return {"valid": False, "error": "invalid Validator decision object"}
        decision = payload.get("decision") if self.review_enabled else payload
        if not isinstance(decision, dict):
            return {"valid": False, "error": "invalid review decision object"}
        request = decision.get("missing_fact_request")
        if (
            isinstance(request, dict)
            and isinstance(request.get("fact_kind"), str)
            and request["fact_kind"] not in self.allowed_fact_kinds
        ):
            return {"valid": False, "error": "unsupported investigation fact kind"}
        confirmations = {
            recipe["confirmation_ref"]: recipe
            for recipe in (self.conditions.ready.values() if self.conditions else [])
        }
        inline: list[tuple[dict[str, Any], Any]] = []
        allowed_refs = self.allowed_refs | set(confirmations)
        if self.inline_facts_enabled and "recorded_facts" in decision:
            decision = dict(decision)
            records = decision.pop("recorded_facts")
            if not isinstance(records, list) or len(records) > _MAX_RECORDED_FACTS:
                return {
                    "valid": False,
                    "error": f"recorded_facts: expected an array of at most {_MAX_RECORDED_FACTS} facts",
                }
            for idx, item in enumerate(records):
                prepared = self._prepare_fact(item)
                if not prepared["success"]:
                    return {"valid": False, "error": f"recorded_facts[{idx}]: {prepared['error']}"}
                inline.append((prepared["fact"], item))
            refs = decision.get("evidence_refs")
            if inline and isinstance(refs, list) and all(isinstance(ref, str) for ref in refs):
                inline_refs = [fact["fact_uid"] for fact, _ in inline]
                merged = list(dict.fromkeys([*refs, *inline_refs]))
                if len(merged) > 32:
                    return {"valid": False, "error": "evidence_refs: at most 32 references allowed"}
                decision["evidence_refs"] = merged
                allowed_refs.update(inline_refs)
        parsed = bind_validator_decision(
            decision,
            candidate_uid=self.candidate_uid,
            validation_cluster_uid=self.cluster_uid,
            expected_pass=self.pass_kind,
            allowed_evidence_refs=allowed_refs,
            allowed_missing_fact_kinds=self.allowed_fact_kinds,
            subject_uid=self.subject_uid,
            function_uid=self.function_uid,
        )
        if parsed is None:
            return {
                "valid": False,
                "error": validator_decision_error(
                    decision,
                    {
                        "candidate_uid": self.candidate_uid,
                        "validation_cluster_uid": self.cluster_uid,
                        "expected_pass": self.pass_kind,
                        "allowed_evidence_refs": allowed_refs,
                    },
                ),
            }
        # 如果本轮证据推翻了问题成立的必要条件，这次就不能接受“已确认”。
        if self.conditions and not inline and self.conditions.contradicts_verdict(
            parsed, self.investigation_facts
        ):
            return {"valid": False, "error": "Verified contradicts refuted required conditions."}
        if self.review_enabled:
            from ...core.validation.review_protocol import (
                REVIEW_VERSION,
                parse_review_result,
                adjudicate_review,
            )

            adapted = {**payload, "decision": parsed.to_dict()}
            # 简短格式由程序补上版本号。旧格式自己带版本号，后面会核对。
            if "schema_version" not in decision and "schema_version" not in payload:
                adapted["schema_version"] = REVIEW_VERSION
            envelope = parse_review_result(
                adapted,
                candidate_uid=self.candidate_uid,
                cluster_uid=self.cluster_uid,
                expected_pass=self.pass_kind,
                allowed_refs=self.allowed_refs,
                rejection_expected=self.input_data.get("review_rejection_expected") is True,
            )
            if envelope is None:
                return {"valid": False, "error": "invalid versioned review envelope"}
            accepted, reason = adjudicate_review(
                envelope, backed_refs=set(self.tool_fact_catalog) | self.fact_ids
            )
            self.accepted_review.update(envelope=envelope, decision=accepted, reason=reason)
            self.accepted_result = accepted
        else:
            selected = {
                ref: confirmations[ref] for ref in parsed.evidence_refs if ref in confirmations
            }
            confirmed: list[tuple[dict[str, Any], Any]] = []
            if self.conditions is not None and selected:
                prepared = self._prepare_confirmations(list(selected.values()))
                if not prepared["success"]:
                    return {"valid": False, "error": prepared["error"]}
                confirmed = prepared["facts"]
            bound = {ref: fact["fact_uid"] for ref, (fact, _) in zip(selected, confirmed)}
            refs = [bound.get(ref, ref) for ref in parsed.evidence_refs]
            if inline:
                refs = list(dict.fromkeys(refs))
                if self.conditions is not None:
                    new_facts = {
                        fact["fact_uid"]: fact
                        for fact, _ in [*confirmed, *inline]
                        if fact["fact_uid"] not in self.fact_ids
                    }
                    if self.conditions.contradicts_verdict(
                        replace(parsed, evidence_refs=tuple(refs)),
                        [*self.investigation_facts, *new_facts.values()],
                    ):
                        return {"valid": False, "error": "Verified contradicts refuted required conditions."}
            if (parsed.verdict == "verified" and self.pass_kind == "investigation_synthesis"
                    and self.input_data.get("autonomous_validation") is True):
                cited = set(refs)
                resolved = {
                    kind
                    for fact in [*self.investigation_facts, *(f for f, _ in confirmed + inline)]
                    if fact["fact_uid"] in cited
                    for kind in fact["satisfies_fact_kinds"]
                }
                remaining = sorted(self.required_fact_kinds - resolved)
                if remaining:
                    return {
                        "valid": False,
                        "missing_fact_kinds": remaining,
                        "error": "Verified still needs cited facts for " + ", ".join(remaining)
                        + ". Cite a recorded FACT_V3 or record each supported kind from current "
                        "reads. If evidence is unavailable, finish uncertain.",
                    }
            if (parsed.verdict == "rejected" and self.pass_kind == "investigation_synthesis"
                    and self.input_data.get("autonomous_validation") is True):
                from ...core.validation.condition_tasks import UNIVERSAL_COUNTERFACTS

                cited = set(refs)
                all_facts = [*self.investigation_facts, *(f for f, _ in confirmed + inline)]
                counters = [
                    fact
                    for fact in all_facts
                    if fact["fact_uid"] in cited
                    and fact.get("fact_kind") == "counterexample"
                    and (not self.subject_uid or fact.get("subject_uid") == self.subject_uid)
                ]
                if self.subject_uid and not counters:
                    return {
                        "valid": False,
                        "error": (
                            "Rejected requires a cited counterexample fact recorded from current "
                            f"reads (fact_kind='counterexample', subject_uid='{self.subject_uid}', "
                            "claim_scope='candidate_premise'). Include it in recorded_facts or "
                            f"call {self.fact_tool_name}; if evidence is unavailable, finish uncertain."
                        ),
                    }
                if self.is_protocol_effect_rule:
                    has_protocol_witness = any(
                        fact.get("condition_outcome") == "refuted"
                        and isinstance(fact.get("rule_witness"), dict)
                        and fact["rule_witness"].get("condition") in self.rule_conditions
                        and fact["rule_witness"].get("condition") in (fact.get("condition_ids") or ())
                        for fact in counters
                    )
                    if not has_protocol_witness:
                        return {
                            "valid": False,
                            "error": (
                                "Rejected protocol candidate requires a cited counterexample with "
                                "condition_outcome='refuted', matching condition_ids and "
                                "rule_condition in [" + ", ".join(self.rule_conditions)
                                + "], and the exact complete source_line from a current read_code "
                                "receipt. Otherwise finish uncertain."
                            ),
                        }
                elif self.required_fact_kinds:
                    resolved = {
                        kind
                        for fact in all_facts
                        if fact["fact_uid"] in cited
                        for kind in fact["satisfies_fact_kinds"]
                    }
                    remaining = sorted(self.required_fact_kinds - resolved)
                    if remaining:
                        local_counterfacts = set(self.counter_conditions) - set(UNIVERSAL_COUNTERFACTS)
                        indexed_local = {
                            uid
                            for uid, row in self.input_fact_records.items()
                            if row.get("fact_kind") == "indexed_local_premise"
                        }
                        has_local_premise = any(
                            fact.get("claim_scope") == "candidate_premise"
                            and (
                                (
                                    set(self.positive_conditions).intersection(fact.get("condition_ids") or ())
                                    and fact.get("condition_outcome") == "refuted"
                                )
                                or (
                                    local_counterfacts.intersection(fact.get("condition_ids") or ())
                                    and fact.get("condition_outcome", "supported") != "refuted"
                                )
                                or bool(indexed_local.intersection(fact.get("evidence_refs") or ()))
                            )
                            for fact in counters
                        )
                        if (self.positive_conditions or local_counterfacts) and not has_local_premise:
                            return {
                                "valid": False,
                                "missing_fact_kinds": remaining,
                                "error": (
                                    "Rejected with open fact kinds (" + ", ".join(remaining)
                                    + ") needs either cited facts for them or a candidate_premise "
                                    "counterexample that names a refuted positive condition ("
                                    + ", ".join(self.positive_conditions)
                                    + ", condition_outcome='refuted') or a supported local "
                                    "counterfact citing the site read_code ref. Otherwise finish uncertain."
                                ),
                            }
            for fact, args in confirmed:
                self._register_fact(fact, args)
                if self.conditions is not None:
                    self.conditions.counts["reconfirmed_conditions"] += len(fact["condition_ids"])
            for fact, args in inline:
                self._register_fact(fact, args)
            self.accepted_result = {**parsed.to_dict(), "evidence_refs": refs}
        return {"valid": True, "payload": self.accepted_result}
