"""Exercise strict Validator terminal admission through the real tool loop."""

import json

import pytest

from test_validator_compact_runtime import _decision
from test_validator_v3_protocol import _ReadOnlyEvidenceTool, _result, _slice
from zscope.agents.validator_agent import agent as agent_module
from zscope.agents.validator_agent.agent import ValidatorAgent
from zscope.common.cancellation import CancellationError
from zscope.common.validator_protocol import decode_validator_json
from zscope.framework.llm_client import LLMClient


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr("zscope.framework.llm_client.get_conversation_recorder", lambda: None)
    instance = LLMClient("offline-test", "https://example.test/v1", ["offline-model"])
    yield instance
    instance.close()


def terminal_reply(arguments, name="emit_validator_result_v3"):
    return {
        "choices": [
            {
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "terminal-1",
                            "type": "function",
                            "function": {"name": name, "arguments": arguments},
                        }
                    ],
                },
            }
        ],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5},
    }


@pytest.mark.parametrize("nested", [False, True])
def test_investigation_rejects_duplicate_keys_before_handler(client, monkeypatch, nested):
    decision = _decision()
    evidence = _slice()
    if nested:
        decision.update(
            verdict="uncertain",
            missing_fact_request={"fact_kind": "value_range", "reason": "Need the upper bound"},
        )
        evidence["allowed_missing_fact_kinds"] = ["value_range"]
        raw = json.dumps(decision).replace(
            '"fact_kind": "value_range"',
            '"fact_kind": "cleanup_coverage", "fact_kind": "value_range"',
        )
    else:
        raw = '{"verdict":"rejected",' + json.dumps(decision)[1:]
    monkeypatch.setattr(client, "chat_completion", lambda *a, **k: terminal_reply(raw))
    admissions = []
    accept = agent_module.InvestigationSession.accept_result

    def observed(session, payload):
        admissions.append(payload)
        return accept(session, payload)

    monkeypatch.setattr(agent_module.InvestigationSession, "accept_result", observed)
    response = ValidatorAgent(client, []).investigate(
        {"evidence_slice": evidence}, max_iterations=1
    )
    assert admissions == []
    assert response.data["verdict"] == "uncertain"
    assert response.metadata["validator_protocol_audit"]["parsed"] is False


@pytest.mark.parametrize("historical", [False, True])
def test_investigation_decodes_valid_terminal_once_and_retains_audit(
    client, monkeypatch, historical
):
    payload = _result(**{"pass": "investigation_synthesis"}) if historical else _decision()
    raw = json.dumps(payload)
    decoded = []

    def decode(value):
        decoded.append(value)
        return decode_validator_json(value)

    monkeypatch.setattr(agent_module, "decode_validator_json", decode)
    monkeypatch.setattr(client, "chat_completion", lambda *a, **k: terminal_reply(raw))
    response = ValidatorAgent(client, []).investigate(
        {"evidence_slice": _slice()}, max_iterations=1
    )
    assert decoded == [raw]
    assert response.data["verdict"] == "verified"
    assert response.metadata["validator_protocol_audit"]["raw_response"] == payload


@pytest.mark.parametrize("python_literal", [False, True])
def test_investigation_never_repairs_non_json_terminal_arguments(
    client, monkeypatch, python_literal
):
    raw = repr(_decision()) if python_literal else json.dumps(_decision())[:-1] + ",}"
    monkeypatch.setattr(client, "chat_completion", lambda *a, **k: terminal_reply(raw))
    response = ValidatorAgent(client, []).investigate(
        {"evidence_slice": _slice()}, max_iterations=1
    )
    assert response.data["verdict"] == "uncertain"
    assert response.metadata["validator_protocol_audit"]["parsed"] is False


def test_terminal_decoder_cancellation_reaches_the_caller(client, monkeypatch):
    monkeypatch.setattr(
        client, "chat_completion", lambda *a, **k: terminal_reply(json.dumps(_decision()))
    )

    def cancelled(value):
        raise CancellationError("offline cancellation")

    monkeypatch.setattr(agent_module, "decode_validator_json", cancelled)
    with pytest.raises(CancellationError):
        ValidatorAgent(client, []).investigate({"evidence_slice": _slice()}, max_iterations=1)


def test_verified_retries_with_actual_missing_kinds_then_cites_inline_facts(client, monkeypatch):
    tool = _ReadOnlyEvidenceTool()
    monkeypatch.setattr(tool, "execute", lambda _: {
        "success": True, "data": {"file_path": "unit.c", "start_line": 7,
                                  "records": [{"statement": "unsigned n;"}]},
    })
    evidence = _slice()
    evidence["decision_facts"] = {"missing_fact_kinds": ["type_layout"]}
    evidence["allowed_missing_fact_kinds"] = ["type_layout", "caller_contract"]
    replies = []

    def complete(messages, **kwargs):
        replies.append(1)
        if len(replies) == 1:
            return terminal_reply(json.dumps({"query": "type"}), "read_validation_fact")
        decision = _decision()
        if len(replies) == 3:
            receipts = [json.loads(m["content"]) for m in messages if m["role"] == "tool"]
            assert receipts[-1]["missing_fact_kinds"] == ["type_layout"]
            decision["recorded_facts"] = [{"fact_kind": "type_layout",
                                           "summary": "The operand has unsigned integer type.",
                                           "evidence_refs": [receipts[0]["evidence_ref"]]}]
        return terminal_reply(json.dumps(decision))

    monkeypatch.setattr(client, "chat_completion", complete)
    response = ValidatorAgent(client, [tool]).investigate(
        {"evidence_slice": evidence, "autonomous_validation": True}, max_iterations=4
    )
    assert len(replies) == 3 and response.data["verdict"] == "verified"
    [fact] = response.metadata["validator_investigation_facts"]
    assert fact["fact_uid"] in response.data["evidence_refs"]


def _report_telemetry(outcome, monkeypatch):
    from zscope.orchestration.parallel_analyzer import ParallelAnalyzer, ReportAssembler

    analyzer = object.__new__(ParallelAnalyzer)
    analyzer.max_workers = 1
    monkeypatch.setattr(
        ReportAssembler, "_canonical_outcome_items", staticmethod(lambda _: [outcome])
    )
    return analyzer.generate_combined_report({})["metadata"]["fast_static_scan"]["validator"]


def _report_audit(response, monkeypatch):
    from zscope.core.validation.runner import ValidationRunner

    outcome = {"candidate_uid": "CAND_1", "validation_cluster_uid": "VAL_1"}
    ValidationRunner._record_validator_protocol_audit(
        outcome, response.metadata, validation_pass="investigation_synthesis"
    )
    [audit] = outcome["validator_audit_trail"]
    return audit, _report_telemetry(outcome, monkeypatch)


def test_provider_telemetry_distinguishes_local_misses_from_proven_absence(monkeypatch):
    statuses = ["not_found", "resolved", "not_found", "proven_absent", "failed", "unsupported"]
    outcome = {
        "candidate_uid": "CAND_1",
        "validation_cluster_uid": "VAL_1",
        "validator_pre_llm_fact_resolution": {"statuses": [{"status": s} for s in statuses]},
    }
    telemetry = _report_telemetry(outcome, monkeypatch)
    assert telemetry["provider_request_count"] == len(statuses)
    assert telemetry["provider_not_found_count"] == 2
    assert telemetry["provider_no_evidence_gain_count"] == 2
    assert telemetry["provider_proven_absent_count"] == 1
    assert telemetry["provider_resolved_count"] == 1
    assert telemetry["provider_failure_count"] == 1
    assert telemetry["provider_unsupported_count"] == 1


def test_forced_final_binds_refutation_then_submits_without_protocol_anomaly(client, monkeypatch):
    final_tool = "emit_validator_result_v3"
    fact_tool = "record_validator_investigation_fact"
    condition = "failure_changes_output_or_success_contract"
    source_line = "if (probe_status() < 0) return -1;"
    tool = _ReadOnlyEvidenceTool()

    def read_caller(args):
        data = {
            "file_path": "src/demo.c", "function": "caller", "start_line": 10,
            "records": [{"statement": source_line}],
        } if args["query"] == "caller" else {}
        return {"success": True, "data": data}

    monkeypatch.setattr(tool, "execute", read_caller)
    controls = []
    offered = []
    monkeypatch.setattr(
        client, "_record_control_event",
        lambda session, iteration, kind, detail=None: controls.append(kind),
    )

    def complete(messages, **kwargs):
        names = {schema["function"]["name"] for schema in kwargs["tools"]}
        offered.append(names)
        if "read_validation_fact" in names:
            query = "caller" if len(offered) == 1 else f"empty-{len(offered)}"
            return terminal_reply(json.dumps({"query": query}), "read_validation_fact")
        receipts = [json.loads(m["content"]) for m in messages if m["role"] == "tool"]
        if fact_tool in names:
            args = {
                "fact_kind": "counterexample", "summary": "The caller handles this status.",
                "subject_uid": "OBJECT_1", "claim_scope": "candidate_premise",
                "condition_ids": [condition], "condition_outcome": "refuted",
                # This mock returns a generic observation, not a build-bound
                # read_code receipt that could authorize a rule_witness.
                "evidence_refs": [receipts[0]["evidence_ref"]],
            }
            return terminal_reply(json.dumps(args), fact_tool)
        decision = _decision(
            verdict="rejected", reasoning="The recorded counterexample refutes the premise.",
            positive_evidence=[], negative_evidence=["The caller handles this status."],
            blocking_negative_evidence=True, evidence_refs=[receipts[-1]["fact"]["fact_uid"]],
        )
        return terminal_reply(json.dumps(decision), final_tool)

    monkeypatch.setattr(client, "chat_completion", complete)
    evidence = _slice()
    evidence["obligation"].update(
        rule_id="error_probe_can_return_success", positive_conditions=[condition]
    )
    response = ValidatorAgent(client, [tool]).investigate(
        {"evidence_slice": evidence, "scan_depth": "balanced", "autonomous_validation": True,
         "candidate_subject_uid": "OBJECT_1", "candidate_build_context_id": "BUILD_1"},
        max_iterations=12,
    )
    assert "forced_final_by_executor" in controls
    assert "final_iteration_tool_calls_rejected" not in controls
    assert offered[-2:] == [{fact_tool, final_tool}, {final_tool}]
    assert response.success and response.data["verdict"] == "rejected"
    [fact] = response.metadata["validator_investigation_facts"]
    assert fact["condition_outcome"] == "refuted" and "rule_witness" not in fact
    assert response.data["evidence_refs"] == [fact["fact_uid"]]
    audit, telemetry = _report_audit(response, monkeypatch)
    assert audit["parsed"] and telemetry["protocol_anomaly_count"] == 0


@pytest.mark.parametrize("repair", ["valid", "foreign_ref", "length", "wrong_tool", "prose", "error"])
def test_balanced_investigation_length_repair_reaches_report(client, monkeypatch, repair):
    truncated = terminal_reply('{"partial":', "record_validator_investigation_fact")
    truncated["choices"][0]["finish_reason"] = "length"
    truncated["choices"][0]["message"]["reasoning_content"] = "unfinished reasoning"
    truncated["usage"] = {"prompt_tokens": 30, "completion_tokens": 8192}
    decision = _decision(evidence_refs=["foreign"] if repair == "foreign_ref" else ["FACT_1"])
    reply = terminal_reply(json.dumps(decision))
    if repair == "length":
        reply = truncated
    elif repair == "wrong_tool":
        reply = terminal_reply('{"query":"unexpected"}', "read_validation_fact")
    elif repair == "prose":
        reply["choices"][0] = {
            "finish_reason": "stop",
            "message": {"role": "assistant", "content": json.dumps(decision)},
        }
    read = terminal_reply('{"query":"path"}', "read_validation_fact")
    calls = []
    replies = iter([read, truncated, reply])

    def complete(messages, **kwargs):
        calls.append((messages, kwargs))
        if repair == "error" and len(calls) == 3:
            raise RuntimeError("offline provider failure")
        return next(replies)

    monkeypatch.setattr(client, "chat_completion", complete)
    response = ValidatorAgent(client, [_ReadOnlyEvidenceTool()]).investigate(
        {"evidence_slice": _slice(), "scan_depth": "balanced", "v3_soft_token_budget": 1}, max_iterations=50
    )
    assert len(calls) == response.metadata["validator_api_call_count"] == 3
    assert any("advisory token budget" in str(m.get("content")) for m in calls[1][0])
    history, options = calls[-1]
    assert all(
        (before["role"], after["role"]) != ("user", "user")
        for before, after in zip(history, history[1:])
    )
    assert "advisory token budget" not in history[-1]["content"]
    assert [s["function"]["name"] for s in options["tools"]] == ["emit_validator_result_v3"]
    assert options["thinking"] == {"type": "disabled"} and options["tool_choice"] == "required"
    assert any(m["role"] == "tool" and "entry reaches sink" in m["content"] for m in history)
    assert "unfinished reasoning" not in json.dumps(history)
    assert all(
        call["function"]["arguments"] != '{"partial":'
        for message in history for call in message.get("tool_calls", [])
    )
    repair_tokens = 0 if repair == "error" else sum(reply["usage"].values())
    assert response.metadata["cumulative_total_tokens"] == 15 + 8222 + repair_tokens
    assert response.metadata["iterations_completed"] == (2 if repair == "error" else 3)
    assert response.data["verdict"] == ("verified" if repair == "valid" else "uncertain")

    audit, telemetry = _report_audit(response, monkeypatch)
    assert audit["first_attempt_audit"]["finish_reason"] == "length"
    assert audit["parsed"] is (repair == "valid")
    assert telemetry["protocol_anomaly_count"] == int(repair != "valid")
    assert telemetry["length_retry_count"] == telemetry["repair_thinking_disabled_count"] == 1


@pytest.mark.parametrize(
    "depth,limit,expected_retry",
    [("balanced", 1, True), ("balanced", 3, False), ("deep", 1, True)],
)
def test_length_without_a_tool_call_repairs_final_turn_at_both_depths(
    client, monkeypatch, depth, limit, expected_retry
):
    calls = []

    def complete(messages, **kwargs):
        if depth == "balanced" and limit == 1:
            assert len(messages) < 2 or (messages[-2]["role"], messages[-1]["role"]) != ("user", "user")
        calls.append(kwargs)
        if len(calls) == 1:
            message = {"role": "assistant", "content": "", "reasoning_content": "unfinished"}
            return {"choices": [{"finish_reason": "length", "message": message}]}
        return terminal_reply(json.dumps(_decision()))

    monkeypatch.setattr(client, "chat_completion", complete)
    response = ValidatorAgent(client, []).investigate(
        {"evidence_slice": _slice(), "scan_depth": depth}, max_iterations=limit
    )
    assert response.metadata["validator_length_retry_count"] == int(expected_retry)
    assert bool(calls[-1].get("thinking")) is expected_retry
    assert len(calls) == 2
    assert response.data["verdict"] == "verified"


@pytest.mark.parametrize("strict", [False, True])
def test_strict_terminal_decoder_preserves_portable_optional_null_restoration(
    client, monkeypatch, strict
):
    arguments = {"result": {"value": "current", "annotation": None}}
    schema = {
        "type": "function",
        "function": {
            "name": "emit_result",
            "parameters": {
                "type": "object",
                "properties": {
                    "result": {
                        "type": "object",
                        "properties": {
                            "value": {"type": "string"},
                            "annotation": {"type": "integer"},
                        },
                        "required": ["value"],
                    }
                },
                "required": ["result"],
            },
        },
    }
    monkeypatch.setattr(
        client,
        "chat_completion",
        lambda *a, **k: terminal_reply(json.dumps(arguments), "emit_result"),
    )
    admitted = []

    def accept(payload):
        admitted.append(payload)
        return {"valid": True, "payload": payload}

    result = client.run_conversation_with_tools(
        messages=[{"role": "user", "content": "Return a result"}],
        tools_schema=[schema],
        tool_executor=lambda *_: pytest.fail("No repository tool should execute"),
        terminal_tool_name="emit_result",
        terminal_tool_handler=accept,
        terminal_tool_json_decoder=decode_validator_json if strict else None,
        max_iterations=1,
    )
    assert admitted == [{"result": {"value": "current"}}]
    assert result["terminal_tool_valid"] is True


def test_other_agents_keep_permissive_terminal_arguments(client, monkeypatch):
    monkeypatch.setattr(
        client,
        "chat_completion",
        lambda *a, **k: terminal_reply("{'verdict': 'first', 'verdict': 'last'}", "emit_other"),
    )
    result = client.run_conversation_with_tools(
        messages=[],
        tools_schema=[],
        tool_executor=lambda *_: pytest.fail("No repository tool should execute"),
        terminal_tool_name="emit_other",
        terminal_tool_handler=lambda payload: {"valid": True, "payload": payload},
        max_iterations=1,
    )
    assert result["terminal_tool_payload"] == {"verdict": "last"}


@pytest.mark.parametrize("structured", [False, True])
def test_failed_legacy_repair_counts_every_dispatched_request(structured):
    class FailedRepairClient:
        supports_structured_output = structured

        def __init__(self):
            self.calls = 0

        def run_conversation_with_tools(self, **kwargs):
            self.calls += 1
            return {"content": "No complete result", "iterations": 1, "api_call_count": 1}

        def chat_completion(self, *args, **kwargs):
            self.calls += 1
            raise RuntimeError("synthetic failed repair")

    llm = FailedRepairClient()
    response = ValidatorAgent(llm, []).run({"finding": {"id": "legacy"}}, max_retries=1)
    assert not response.success
    assert response.metadata["validator_api_call_count"] == llm.calls == (3 if structured else 2)
    assert response.metadata["iterations"] == 1
    assert response.metadata["validator_repair_attempted"] == 1


def test_legacy_repair_preserves_cancellation():
    class CancelledClient:
        def run_conversation_with_tools(self, **kwargs):
            return {"content": "No complete result", "iterations": 1}

        def chat_completion(self, *args, **kwargs):
            raise CancellationError("offline cancellation")

    with pytest.raises(CancellationError):
        ValidatorAgent(CancelledClient(), []).run({"finding": {}}, max_retries=1)


def test_legacy_structured_fallback_counts_requests_without_duplicating_usage():
    class FallbackClient:
        supports_structured_output = True

        def __init__(self):
            self.calls = 0

        def run_conversation_with_tools(self, **kwargs):
            self.calls += 1
            return {
                "content": "No complete result",
                "iterations": 1,
                "api_call_count": 1,
                "cumulative_prompt_tokens": 20,
                "cumulative_completion_tokens": 5,
                "cumulative_total_tokens": 25,
            }

        def chat_completion(self, *args, **kwargs):
            self.calls += 1
            if self.calls == 2:
                raise RuntimeError("synthetic unsupported structured request")
            result = terminal_reply(
                json.dumps(
                    {
                        "type": "validation_result",
                        "verdict": "uncertain",
                        "reasoning": "Missing context",
                        "blocking_negative_evidence": False,
                    }
                ),
                "emit_validation_result",
            )
            result["usage"] = {"prompt_tokens": 30, "completion_tokens": 10}
            return result

    llm = FallbackClient()
    response = ValidatorAgent(llm, []).run({"finding": {"id": "legacy"}}, max_retries=1)
    assert response.success
    assert response.metadata["validator_api_call_count"] == llm.calls == 3
    assert response.metadata["iterations"] == 2
    assert response.metadata["cumulative_prompt_tokens"] == 50
    assert response.metadata["cumulative_completion_tokens"] == 15
    assert response.metadata["cumulative_total_tokens"] == 65


@pytest.mark.parametrize("cancelled", [False, True])
def test_legacy_compatibility_retry_keeps_failure_counts_and_cancellation(cancelled):
    class LegacyClient:
        calls = 0

        def run_conversation_with_tools(self, **kwargs):
            self.calls += 1
            return {"content": "Incomplete result", "iterations": 1, "api_call_count": 1}

        def chat_completion(self, *args, **kwargs):
            self.calls += 1
            if "response_format" in kwargs:
                raise TypeError("synthetic unsupported response argument")
            if cancelled:
                raise CancellationError("offline cancellation")
            raise RuntimeError("synthetic compatibility request failure")

    llm = LegacyClient()
    agent = ValidatorAgent(llm, [])
    if cancelled:
        with pytest.raises(CancellationError):
            agent.run({"finding": {}}, max_retries=1)
    else:
        response = agent.run({"finding": {}}, max_retries=1)
        assert not response.success
        assert response.metadata["validator_api_call_count"] == llm.calls == 3


@pytest.mark.parametrize("repair", ["valid", "malformed", "foreign_ref"])
def test_final_json_syntax_repair_uses_one_accounted_submission(client, monkeypatch, repair):
    from types import SimpleNamespace

    from test_llm_client_recording import _CompletedResponse
    from zscope.framework.llm_usage import ScanTokenUsageLedger

    malformed = '{"verdict" "verified"}'
    arguments = json.dumps(_decision(evidence_refs=["foreign"] if repair == "foreign_ref" else ["FACT_1"]))
    scripted = iter([malformed, malformed if repair == "malformed" else arguments])
    requests = []
    ledger = ScanTokenUsageLedger(depth="balanced")
    client.token_usage_ledger = ledger

    def post(*args, **kwargs):
        requests.append(kwargs["json"])
        return _CompletedResponse()

    def assemble(_response):
        reply = terminal_reply(next(scripted))
        return reply["choices"][0]["message"], "tool_calls", reply["usage"]

    monkeypatch.setattr(client, "_transport", "requests")
    monkeypatch.setattr(client, "_session_for_thread", lambda: SimpleNamespace(post=post))
    monkeypatch.setattr(client, "_assemble_chat_response_with_usage", assemble)
    result = ValidatorAgent(client, []).investigate({"evidence_slice": _slice(), "scan_depth": "balanced"},
                                                    max_iterations=1)
    assert len(requests) == 2
    retry = requests[1]
    assert [tool["function"]["name"] for tool in retry["tools"]] == ["emit_validator_result_v3"]
    assert retry["max_tokens"] <= requests[0]["max_tokens"]
    assert "Expecting ':' delimiter" in retry["messages"][-1]["content"]
    assert result.data["verdict"] == ("verified" if repair == "valid" else "uncertain")
    if repair != "valid":
        assert result.data["stop_reason"] == "malformed_output"
        from test_validation_claims import _issue, _Config
        from zscope.core.validation.pipeline import ValidationPipeline

        candidate = _issue()
        ValidationPipeline(_Config()).apply_validator_result(candidate, result.data, verdict="uncertain",
                                                             score_data={"final_score": 0.5})
        assert candidate["candidate_disposition"] == "needs_review"
    audit, telemetry = _report_audit(result, monkeypatch)
    assert audit["json_retry_count"] == telemetry["json_retry_count"] == 1
    assert telemetry["protocol_anomaly_count"] == int(repair != "valid")
    totals = ledger.snapshot()
    assert totals["conservation_passed"] and totals["reserved_tokens"] == 0
    assert totals["event_count"] == 2
    assert totals["stages"]["reserve"]["consumed_tokens"] == 30
    assert totals["provider_reported_tokens"] == totals["consumed_tokens"] == result.metadata["cumulative_total_tokens"] == 30
