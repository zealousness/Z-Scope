"""HTTP 4xx wire-shape diagnostics for LLMClient.

Customer gateways (e.g. DeepSeek-style OpenAI-compatible validators) reject
requests with HTTP 400 on fields the local benchmark replay never exercises.
These tests pin the ``[LLM-4xx-DIAG]`` summary that must be emitted on every
4xx so the offending protocol field is identifiable from logs alone.
"""

import json

import pytest

from zscope.common.validator_protocol import validator_result_schema_v3
from zscope.framework.llm_client import LLMClient


class _RejectedResponse:
    status_code = 400
    text = (
        '{"error":{"message":"Input validation error: max_tokens must be positive",'
        '"type":"invalid_request_error"}}'
    )

    def close(self):
        pass


def _client() -> LLMClient:
    return LLMClient(
        api_key="test",
        base_url="http://example.invalid/v1",
        models=["unit-model"],
        max_retries=0,
    )


def _v3_terminal_tool() -> dict:
    return {
        "type": "function",
        "function": {
            "name": "emit_validator_result_v3",
            "description": "Emit the strict Z-Scope ValidatorResult v3 object.",
            "parameters": validator_result_schema_v3(),
        },
    }


def test_400_logs_wire_shape_diagnostics(monkeypatch, caplog) -> None:
    client = _client()
    session = type(
        "Session",
        (),
        {"post": lambda self, *args, **kwargs: _RejectedResponse()},
    )()
    monkeypatch.setattr(client, "_session_for_thread", lambda: session)
    messages = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "hello"},
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [],
            "reasoning_content": "scratchpad that must not be replayed",
        },
        {"role": "tool", "tool_call_id": "t1", "content": "{}"},
    ]
    tool_choice = {
        "type": "function",
        "function": {"name": "emit_validator_result_v3"},
    }
    with caplog.at_level("WARNING", logger="zscope.framework.llm_client"):
        with pytest.raises(Exception, match="All models failed"):
            client.chat_completion(
                messages,
                tools=[_v3_terminal_tool()],
                tool_choice=tool_choice,
                max_tokens=8192,
            )

    diag_lines = [line for line in caplog.text.splitlines() if "[LLM-4xx-DIAG]" in line]
    assert len(diag_lines) >= 2
    summary = json.loads(diag_lines[0].split("[LLM-4xx-DIAG]", 1)[1])
    assert summary["status"] == 400
    assert "stream_options" in summary["payload_fields"]
    assert summary["stream_options"] == {"include_usage": True}
    assert summary["max_tokens"] == 8192
    assert summary["tool_choice"] == tool_choice
    assert summary["response_format"] is None
    assert summary["message_count"] == 4
    assert summary["role_counts"] == {"system": 1, "user": 1, "assistant": 1, "tool": 1}
    assert summary["assistant_with_reasoning_content"] == 1
    assert summary["message_extra_keys"] == []
    assert summary["tool_names"] == ["emit_validator_result_v3"]
    assert summary["tools_schema_hash"]
    assert summary["tool_schema_flags"]["type_union"] >= 1
    assert summary["tool_schema_flags"]["additionalProperties_false"] >= 1
    assert "provider_error" in caplog.text
    assert "max_tokens rejected" in caplog.text
    assert summary["thinking"] is None
    assert summary["reasoning_effort"] is None
    assert summary["prompt_chars"] == len("sys") + len("hello") + len("{}")
    detail_line = next(line for line in diag_lines if "provider_error_detail:" in line)
    detail = json.loads(detail_line.split("provider_error_detail:", 1)[1])
    assert detail["type"] == "invalid_request_error"
    assert "max_tokens must be positive" in detail["message"]


def test_http_error_never_persists_provider_echoed_secrets(monkeypatch, caplog) -> None:
    client = _client()
    response = _RejectedResponse()
    response.text = (
        '{"error":"invalid schema; Authorization: Bearer SECRET_KEY; '
        'sk-abcdefghijklmnop1234; PRIVATE_SOURCE_FUNC_BODY"}'
    )
    monkeypatch.setattr(
        client,
        "_session_for_thread",
        lambda: type("Session", (), {"post": lambda self, *args, **kwargs: response})(),
    )
    with caplog.at_level("WARNING", logger="zscope.framework.llm_client"):
        with pytest.raises(Exception, match="HTTP 400: tool schema rejected") as failure:
            client.chat_completion(
                [{"role": "user", "content": "PRIVATE_SOURCE_FUNC_BODY"}]
            )
    for text in (caplog.text, str(failure.value)):
        assert "SECRET_KEY" not in text
        assert "sk-abcdefghijklmnop1234" not in text
        assert "PRIVATE_SOURCE_FUNC_BODY" not in text
    assert "invalid schema" not in str(failure.value)
    assert "[redacted]" in caplog.text
    assert "[prompt-redacted]" in caplog.text


def test_400_diag_reports_json_schema_response_format(monkeypatch, caplog) -> None:
    client = _client()
    session = type(
        "Session",
        (),
        {"post": lambda self, *args, **kwargs: _RejectedResponse()},
    )()
    monkeypatch.setattr(client, "_session_for_thread", lambda: session)
    response_format = {
        "type": "json_schema",
        "json_schema": {
            "name": "validator_result_v3",
            "strict": True,
            "schema": validator_result_schema_v3(),
        },
    }
    with caplog.at_level("WARNING", logger="zscope.framework.llm_client"):
        with pytest.raises(Exception, match="All models failed"):
            client.chat_completion(
                [{"role": "user", "content": "hello"}],
                response_format=response_format,
            )
    diag_lines = [line for line in caplog.text.splitlines() if "[LLM-4xx-DIAG]" in line]
    summary = json.loads(diag_lines[0].split("[LLM-4xx-DIAG]", 1)[1])
    assert summary["response_format"] == {
        "type": "json_schema",
        "json_schema.name": "validator_result_v3",
        "json_schema.strict": True,
    }
    assert "tools" not in summary["payload_fields"]
    assert summary["tool_names"] == []


def test_schema_flags_detect_validator_v3_union_type() -> None:
    flags: dict = {}
    LLMClient._collect_json_schema_flags(validator_result_schema_v3(), flags)
    # Both missing_fact_request and review_memory_check use the nullable object form.
    assert flags["type_union"] == 2
    assert flags["maxLength"] >= 1
    assert flags["maxItems"] >= 1
    assert flags["additionalProperties_false"] >= 1


@pytest.mark.parametrize("allowed,expected", [(None, [8192]), (1024, [8192, 1024]), (1, [8192])])
def test_400_failure_is_redacted_and_at_most_one_clamp(monkeypatch, allowed, expected):
    from zscope.framework.llm_usage import ScanTokenUsageLedger

    client = _client()
    client.max_retries = 5
    client.retry_until_available = True
    client.token_usage_ledger = ScanTokenUsageLedger()
    seen = []

    def post(*args, **kwargs):
        seen.append(kwargs["json"]["max_tokens"])
        response = _RejectedResponse()
        if allowed:
            response.text = f"max_tokens must be at most {allowed}"
        return response

    from types import SimpleNamespace

    monkeypatch.setattr(client, "_session_for_thread", lambda: SimpleNamespace(post=post))
    with pytest.raises(RuntimeError, match="HTTP 400"):
        client.chat_completion(
            [{"role": "user", "content": "test"}],
            trace_label="candidate_uid=C1; validation_cluster_uid=V1; unit_id=F1; repair=true",
        )
    accounting = client.token_usage_ledger.snapshot(include_events=True)
    assert seen == expected
    assert accounting["http_error_breakdown"] == {"400_max_tokens_exceeded": len(expected)}
    assert accounting["http_status_counts"] == {400: len(expected)}
    assert accounting["conservation_passed"] and accounting["total_backoff_sleep_ms"] == 0
    for n, event in enumerate(accounting["events"], 1):
        assert (
            event["attempt"],
            event["candidate_uid"],
            event["validation_cluster_uid"],
            event["unit_id"],
            event["repair"],
        ) == (n, "C1", "V1", "F1", True)
    client.close()


def test_actual_waits_are_accounted_and_not_double_counted(monkeypatch):
    from types import SimpleNamespace
    from zscope.framework import llm_client
    from zscope.framework.llm_usage import ScanTokenUsageLedger

    client = _client()
    client.token_usage_ledger = ScanTokenUsageLedger()
    now = [40.0]
    monkeypatch.setattr(llm_client, "time", SimpleNamespace(monotonic=lambda: now[0]))
    for kind, duration in [
        ("backoff_sleep", 0.25),
        ("cooldown_wait", 0.125),
        ("semaphore_wait", 0.5),
    ]:
        with client._measure_wait(kind):
            now[0] += duration
    snap = client.token_usage_ledger.snapshot()
    assert [
        snap[f"total_{k}_ms"] for k in ("backoff_sleep", "cooldown_wait", "semaphore_wait")
    ] == [250, 125, 500]
    client.close()


def test_retry_and_endpoint_wait_measure_actual_elapsed_time(monkeypatch):
    from unittest.mock import Mock
    from types import SimpleNamespace
    import time
    from zscope.framework import llm_client
    from zscope.framework.llm_usage import ScanTokenUsageLedger

    client = _client()
    client.max_retries = 1
    client.token_usage_ledger = ScanTokenUsageLedger()
    now = [time.monotonic()]

    def advance(seconds):
        now[0] += seconds

    clock = Mock(wraps=time, monotonic=lambda: now[0], sleep=advance)
    monkeypatch.setattr(llm_client, "time", clock)
    monkeypatch.setattr(llm_client.random, "uniform", lambda a, b: 0)
    monkeypatch.setattr(client._base_url_condition, "wait", lambda timeout: advance(timeout))
    endpoint = client._base_url_states[0]
    endpoint.cooldown_until = now[0] + 0.25
    post = Mock(side_effect=[RuntimeError("synthetic failure"), _RejectedResponse()])
    monkeypatch.setattr(client, "_session_for_thread", lambda: SimpleNamespace(post=post))
    with pytest.raises(RuntimeError, match="HTTP 400"):
        client.chat_completion([{"role": "user", "content": "test"}])
    totals = client.token_usage_ledger.snapshot()
    assert post.call_count == 2
    assert totals["total_cooldown_wait_ms"] == pytest.approx(250)
    assert totals["total_backoff_sleep_ms"] == pytest.approx(1000)
    assert totals["http_status_counts"] == {400: 1}
    client.close()


@pytest.mark.parametrize(
    "message,first_limits",
    [
        ("max_tokens rejected", [8192]),
        ("max_tokens exceeds maximum allowed value 2048", [8192, 2048]),
        ("valid range of max_tokens is [1, 1024]", [8192, 1024]),
    ],
)
@pytest.mark.parametrize("second_clamps", [False, True])
def test_400_falls_back_with_original_limit_and_records_each_attempt(
    monkeypatch, message, first_limits, second_clamps
):
    from types import SimpleNamespace
    from unittest.mock import Mock
    from test_llm_client_base_url_balancing import _FakeResponse
    from zscope.framework.llm_usage import ScanTokenUsageLedger

    client = _client()
    client.models = ["model-a", "model-b"]
    client.retry_until_available = True
    client.token_usage_ledger = ScanTokenUsageLedger()
    trace = Mock()
    wire = []

    def post(url, *, json, **kwargs):
        model = json["model"]
        wire.append((model, json["max_tokens"]))
        if model == "model-a":
            return _FakeResponse(400, text=message)
        if second_clamps and json["max_tokens"] > 512:
            return _FakeResponse(400, text="max_tokens must be at most 512")
        return _FakeResponse()

    monkeypatch.setattr(client, "_session_for_thread", lambda: SimpleNamespace(post=post))
    monkeypatch.setattr(client, "_record_attempt_failure", trace)
    try:
        reply = client.chat_completion([{"role": "user", "content": "test"}], max_tokens=8192)
        assert reply["choices"][0]["message"]["content"] == "ok"
        second_limits = [8192, 512] if second_clamps else [8192]
        assert wire == [("model-a", limit) for limit in first_limits] + [
            ("model-b", limit) for limit in second_limits
        ]
        failures = [
            call.kwargs
            for call in trace.call_args_list
            if call.kwargs["outcome"] != "model_fallback"
        ]
        assert [(v["model"], v["attempt"], v["outcome"]) for v in failures] == [
            ("model-a", idx, "400_max_tokens_exceeded") for idx in range(1, len(first_limits) + 1)
        ] + ([("model-b", 1, "400_max_tokens_exceeded")] if second_clamps else [])
        snapshot = client.token_usage_ledger.snapshot(include_events=True)
        assert snapshot["http_error_breakdown"] == {"400_max_tokens_exceeded": len(failures)}
        assert snapshot["total_backoff_sleep_ms"] == 0 and snapshot["conservation_passed"]
        assert [entry["model"] for entry in snapshot["events"]] == [model for model, _ in wire]
    finally:
        client.close()


def test_400_optional_thinking_param_fallback_and_learning(monkeypatch, caplog) -> None:
    from types import SimpleNamespace
    from test_llm_client_base_url_balancing import _FakeResponse

    client = _client()
    seen_payloads = []

    def post(url, *, json, **kwargs):
        seen_payloads.append(dict(json))
        if "thinking" in json:
            return _FakeResponse(
                400,
                text='{"error":{"message":"Extra inputs are not permitted: thinking","type":"invalid_request_error","param":"thinking"}}',
            )
        return _FakeResponse()

    monkeypatch.setattr(client, "_session_for_thread", lambda: SimpleNamespace(post=post))
    try:
        with caplog.at_level("WARNING", logger="zscope.framework.llm_client"):
            first = client.chat_completion(
                [{"role": "user", "content": "hi"}],
                thinking={"type": "disabled"},
            )
            second = client.chat_completion(
                [{"role": "user", "content": "hi again"}],
                thinking={"type": "disabled"},
            )
        assert first["choices"][0]["message"]["content"] == "ok"
        assert second["choices"][0]["message"]["content"] == "ok"
        assert len(seen_payloads) == 3
        assert "thinking" in seen_payloads[0]
        assert "thinking" not in seen_payloads[1]
        assert "thinking" not in seen_payloads[2]
        assert "thinking/reasoning parameter rejected" in caplog.text
        assert "Extra inputs are not permitted: thinking" in caplog.text
    finally:
        client.close()


def test_400_optional_stream_options_fallback_and_learning(monkeypatch) -> None:
    from types import SimpleNamespace
    from test_llm_client_base_url_balancing import _FakeResponse

    client = _client()
    seen_payloads = []

    def post(url, *, json, **kwargs):
        seen_payloads.append(dict(json))
        if "stream_options" in json:
            return _FakeResponse(
                400,
                text='{"error":{"message":"Unsupported parameter: stream_options"}}',
            )
        return _FakeResponse()

    monkeypatch.setattr(client, "_session_for_thread", lambda: SimpleNamespace(post=post))
    try:
        first = client.chat_completion([{"role": "user", "content": "hi"}])
        second = client.chat_completion([{"role": "user", "content": "hi again"}])
        assert first["choices"][0]["message"]["content"] == "ok"
        assert second["choices"][0]["message"]["content"] == "ok"
        assert len(seen_payloads) == 3
        assert "stream_options" in seen_payloads[0]
        assert "stream_options" not in seen_payloads[1]
        assert "stream_options" not in seen_payloads[2]
    finally:
        client.close()
