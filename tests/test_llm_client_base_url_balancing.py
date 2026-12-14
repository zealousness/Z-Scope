import json
import errno
import ssl
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
import requests

from zscope.config.config import ConfigLoader
from zscope.framework import llm_client as llm_client_module
from zscope.framework.llm_client import LLMClient


class _FakeResponse:
    def __init__(self, status_code=200, text="ok", headers=None):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}
        self.closed = False

    def iter_lines(self):
        yield (b'data: {"choices":[{"delta":{"content":"ok"},' b'"finish_reason":"stop"}]}')
        yield b"data: [DONE]"

    def close(self):
        self.closed = True


@pytest.fixture()
def fast_llm_backoff(monkeypatch):
    """Collapse real cooldown/backoff waits in retry tests.

    Retry tests observe call order and response closing, never timing.  The
    client waits on ``_base_url_condition`` using cooldown deadlines, which
    ``time.sleep`` monkeypatching cannot reach, so clamp the cooldown seconds
    instead of burning multi-second real waits per retry.
    """

    original_mark_one = llm_client_module.LLMClient._mark_base_url_cooldown
    original_mark_all = llm_client_module.LLMClient._mark_all_base_urls_cooldown

    def _clamped(seconds: float) -> float:
        return 0.001 if seconds and seconds > 0.001 else seconds or 0.0

    def mark_one(self, state, seconds):
        original_mark_one(self, state, _clamped(seconds))

    def mark_all(self, seconds):
        original_mark_all(self, _clamped(seconds))

    monkeypatch.setattr(llm_client_module.LLMClient, "_mark_base_url_cooldown", mark_one)
    monkeypatch.setattr(llm_client_module.LLMClient, "_mark_all_base_urls_cooldown", mark_all)
    monkeypatch.setattr(llm_client_module.time, "sleep", lambda _seconds: None)


@pytest.fixture(autouse=True)
def _isolate_process_capacity_state(monkeypatch) -> None:
    monkeypatch.setattr(llm_client_module, "_ENDPOINT_CAPACITY_STATES", {})
    monkeypatch.setattr(
        llm_client_module,
        "_GLOBAL_CAPACITY_STATE",
        llm_client_module._GlobalCapacityState(),
    )


def test_same_url_routes_independent_credentials_and_quarantines_only_rate_limited_key(
    tmp_path, monkeypatch, caplog,
):
    monkeypatch.setenv("HOME", str(tmp_path))
    url = "http://same-quota.invalid/v1"
    keys = ("fixture-slot-credential-A", "fixture-slot-credential-B", "fixture-slot-credential-C")
    client = LLMClient(base_url=url, api_keys=keys, models=["unit"], adaptive_start=True, max_retries=0)
    initial = threading.Barrier(3)
    seen = []
    lock = threading.Lock()

    def post(_url, *, headers, **_kwargs):
        assert _url == url + "/chat/completions"
        key = headers["Authorization"].removeprefix("Bearer ")
        with lock:
            first = key not in seen
            seen.append(key)
        if first:
            initial.wait(timeout=4)
        if key == keys[0]:
            return _FakeResponse(status_code=429, text=f"quota for {key}", headers={"Retry-After": "10"})
        return _FakeResponse()

    monkeypatch.setattr(requests.Session, "post", lambda self, url, **kwargs: post(url, **kwargs))
    try:
        with ThreadPoolExecutor(max_workers=3) as pool:
            futures = [pool.submit(client.chat_completion, [{"role": "user", "content": "fixture"}]) for _ in keys]
            assert all(future.result(timeout=6)["choices"] for future in futures)
        assert set(seen[:3]) == set(keys)
        assert seen.count(keys[0]) == 1
        buckets = [client._endpoint_capacity_states[slot.slot_key] for slot in client._base_url_states]
        assert [bucket.overload_events for bucket in buckets] == [1, 0, 0]
        assert client._window(buckets[0], "unit").limit == 1
        assert all(client._window(bucket, "unit").limit >= 2 for bucket in buckets[1:])
        assert buckets[0].cooldown_until > time.monotonic()
        assert [bucket.cooldown_until for bucket in buckets[1:]] == [0, 0]
        assert len(client.endpoint_capacity_snapshot()) == 3
        assert not any(key in caplog.text for key in keys)
    finally:
        client.close()


def test_llm_client_balances_base_urls_by_recent_load(monkeypatch) -> None:
    client = LLMClient(
        api_key="test",
        base_url=["http://one.example/v1", "http://two.example/v1"],
        models=["unit-model"],
    )
    called_urls = []

    def fake_post(url, **kwargs):
        called_urls.append(url)
        return _FakeResponse()

    monkeypatch.setattr(client.session, "post", fake_post)

    for _ in range(3):
        response = client.chat_completion([{"role": "user", "content": "hello"}])
        assert response["choices"][0]["message"]["content"] == "ok"

    assert called_urls == [
        "http://one.example/v1/chat/completions",
        "http://two.example/v1/chat/completions",
        "http://one.example/v1/chat/completions",
    ]


def test_streaming_requests_explicitly_request_terminal_provider_usage(monkeypatch) -> None:
    client = LLMClient(
        api_key="test",
        base_url="http://usage.example/v1",
        models=["unit-model"],
    )
    payloads = []

    def fake_post(_url, **kwargs):
        payloads.append(kwargs["json"])
        return _FakeResponse()

    monkeypatch.setattr(client.session, "post", fake_post)

    client.chat_completion([{"role": "user", "content": "hello"}])

    assert payloads[0]["stream"] is True
    assert payloads[0]["stream_options"] == {"include_usage": True}


def test_request_local_thinking_control_is_forwarded_without_becoming_a_default(
    monkeypatch,
) -> None:
    client = LLMClient(
        api_key="test",
        base_url="http://usage.example/v1",
        models=["unit-model"],
    )
    payloads = []

    def fake_post(_url, **kwargs):
        payloads.append(kwargs["json"])
        return _FakeResponse()

    monkeypatch.setattr(client.session, "post", fake_post)

    client.chat_completion(
        [{"role": "user", "content": "return json"}],
        thinking={"type": "disabled"},
    )
    client.chat_completion([{"role": "user", "content": "analyze"}])

    assert payloads[0]["thinking"] == {"type": "disabled"}
    assert "thinking" not in payloads[1]


def test_llm_client_falls_back_to_another_base_url_after_rate_limit(monkeypatch) -> None:
    client = LLMClient(
        api_key="test",
        base_url=["http://limited.example/v1", "http://ready.example/v1"],
        models=["unit-model"],
        max_retries=0,
    )
    called_urls = []

    def fake_post(url, **kwargs):
        called_urls.append(url)
        if len(called_urls) == 1:
            return _FakeResponse(
                status_code=429,
                text="rate limited",
                headers={"Retry-After": "30"},
            )
        return _FakeResponse()

    monkeypatch.setattr(client.session, "post", fake_post)

    response = client.chat_completion([{"role": "user", "content": "hello"}])

    assert response["choices"][0]["message"]["content"] == "ok"
    assert called_urls == [
        "http://limited.example/v1/chat/completions",
        "http://ready.example/v1/chat/completions",
    ]


@pytest.mark.usefixtures("fast_llm_backoff")
def test_llm_client_retries_transient_errors_until_service_recovers(
    monkeypatch,
) -> None:
    client = LLMClient(
        api_key="test",
        base_url="http://recovering.example/v1",
        models=["unit-model"],
        max_retries=0,
        retry_until_available=True,
    )
    calls = []

    def fake_post(url, **kwargs):
        calls.append(url)
        if len(calls) <= 2:
            raise requests.exceptions.SSLError("temporary TLS EOF")
        return _FakeResponse()

    monkeypatch.setattr(client.session, "post", fake_post)
    monkeypatch.setattr(llm_client_module.time, "sleep", lambda _seconds: None)

    result = client.chat_completion([{"role": "user", "content": "hello"}])

    assert result["choices"][0]["message"]["content"] == "ok"
    assert len(calls) == 3


def test_llm_client_closes_streaming_response_on_success(monkeypatch) -> None:
    client = LLMClient(
        api_key="test",
        base_url="http://one.example/v1",
        models=["unit-model"],
    )
    responses = []

    def fake_post(url, **kwargs):
        response = _FakeResponse()
        responses.append(response)
        return response

    monkeypatch.setattr(client.session, "post", fake_post)

    result = client.chat_completion([{"role": "user", "content": "hello"}])

    assert result["choices"][0]["message"]["content"] == "ok"
    assert responses and responses[0].closed is True


def test_llm_client_closes_error_response_before_retry(monkeypatch) -> None:
    client = LLMClient(
        api_key="test",
        base_url=["http://limited.example/v1", "http://ready.example/v1"],
        models=["unit-model"],
        max_retries=0,
    )
    responses = []

    def fake_post(url, **kwargs):
        response = (
            _FakeResponse(status_code=429, text="rate limited", headers={"Retry-After": "0.01"})
            if not responses
            else _FakeResponse()
        )
        responses.append(response)
        return response

    monkeypatch.setattr(client.session, "post", fake_post)

    result = client.chat_completion([{"role": "user", "content": "hello"}])

    assert result["choices"][0]["message"]["content"] == "ok"
    assert [response.closed for response in responses] == [True, True]


@pytest.mark.usefixtures("fast_llm_backoff")
def test_llm_client_retries_one_isolated_401_after_prior_success(monkeypatch) -> None:
    client = LLMClient(
        api_key="test",
        base_url="http://auth.example/v1",
        models=["unit-model"],
        max_retries=0,
    )
    responses = [
        _FakeResponse(),
        _FakeResponse(status_code=401, text="transient auth failure"),
        _FakeResponse(),
    ]
    calls = []

    def fake_post(url, **kwargs):
        calls.append(url)
        return responses[len(calls) - 1]

    monkeypatch.setattr(client.session, "post", fake_post)
    monkeypatch.setattr(llm_client_module.time, "sleep", lambda _seconds: None)

    first = client.chat_completion([{"role": "user", "content": "first"}])
    recovered = client.chat_completion([{"role": "user", "content": "second"}])

    assert first["choices"][0]["message"]["content"] == "ok"
    assert recovered["choices"][0]["message"]["content"] == "ok"
    assert len(calls) == 3
    assert all(response.closed for response in responses)


def test_llm_client_does_not_retry_first_401_without_prior_success(monkeypatch) -> None:
    client = LLMClient(
        api_key="bad",
        base_url="http://auth.example/v1",
        models=["unit-model"],
        max_retries=0,
    )
    calls = []

    def fake_post(url, **kwargs):
        calls.append(url)
        return _FakeResponse(status_code=401, text="invalid credential")

    monkeypatch.setattr(client.session, "post", fake_post)

    with pytest.raises(Exception, match="HTTP 401"):
        client.chat_completion([{"role": "user", "content": "hello"}])

    assert len(calls) == 1


@pytest.mark.usefixtures("fast_llm_backoff")
def test_llm_client_retries_repeated_401_only_once(monkeypatch) -> None:
    client = LLMClient(
        api_key="test",
        base_url="http://auth.example/v1",
        models=["unit-model"],
        max_retries=0,
    )
    statuses = [200, 401, 401, 200]
    calls = []

    def fake_post(url, **kwargs):
        calls.append(url)
        return _FakeResponse(
            status_code=statuses[len(calls) - 1],
            text="auth failure",
        )

    monkeypatch.setattr(client.session, "post", fake_post)
    monkeypatch.setattr(llm_client_module.time, "sleep", lambda _seconds: None)

    client.chat_completion([{"role": "user", "content": "seed success"}])
    with pytest.raises(Exception, match="HTTP 401"):
        client.chat_completion([{"role": "user", "content": "hello"}])

    assert len(calls) == 3


def test_llm_client_closes_current_thread_session(monkeypatch) -> None:
    client = LLMClient(
        api_key="test",
        base_url="http://one.example/v1",
        models=["unit-model"],
    )
    initial_session = client._session_for_thread()
    closed = []

    def close_initial():
        closed.append(initial_session)

    monkeypatch.setattr(initial_session, "close", close_initial)

    client.close_thread_session()
    new_session = client._session_for_thread()

    assert closed == [initial_session]
    assert new_session is not initial_session


def test_llm_client_recovers_from_too_many_open_files(monkeypatch) -> None:
    client = LLMClient(
        api_key="test",
        base_url="http://one.example/v1",
        models=["unit-model"],
        max_retries=1,
    )
    client.close_thread_session()
    client.LOCAL_FD_EXHAUSTION_COOLDOWN_SECONDS = 0.0
    monkeypatch.setattr("zscope.framework.llm_client.random.uniform", lambda _a, _b: -1.0)
    sessions = []

    class FakeSession:
        def __init__(self, index):
            self.index = index
            self.closed = False

        def post(self, url, **kwargs):
            if self.index == 0:
                raise requests.exceptions.ConnectionError(
                    OSError(errno.EMFILE, "Too many open files")
                )
            return _FakeResponse()

        def close(self):
            self.closed = True

    def fake_new_session():
        session = FakeSession(len(sessions))
        sessions.append(session)
        with client._sessions_lock:
            client._sessions.add(session)
        return session

    monkeypatch.setattr(client, "_new_session", fake_new_session)

    result = client.chat_completion([{"role": "user", "content": "hello"}])

    assert result["choices"][0]["message"]["content"] == "ok"
    assert len(sessions) == 2
    assert sessions[0].closed is True
    assert sessions[1].closed is False


@pytest.mark.parametrize(
    ("transport_error", "expected_reason"),
    [
        (
            requests.exceptions.SSLError(
                ssl.SSLEOFError(8, "EOF occurred in violation of protocol")
            ),
            "ssl_error",
        ),
        (
            requests.exceptions.ConnectionError(
                ConnectionResetError(104, "Connection reset by peer")
            ),
            "connection_error",
        ),
        (
            requests.exceptions.ChunkedEncodingError("Response ended prematurely"),
            "connection_error",
        ),
    ],
    ids=["ssl-eof", "connection-reset", "truncated-stream"],
)
def test_llm_client_transport_disconnect_triggers_aimd_and_cooldown(
    monkeypatch,
    caplog,
    transport_error,
    expected_reason,
) -> None:
    shared_url = f"http://transport-overload-{uuid.uuid4().hex}.example/v1"
    client = LLMClient(
        api_key="test",
        base_url=shared_url,
        models=["unit-model"],
        max_retries=0,
        global_max_concurrent_requests=4,
    )
    endpoint = client._base_url_states[0]
    capacity = client._endpoint_capacity_states[endpoint.slot_key]
    capacity.success_streak = 11
    calls = 0

    class FakeSession:
        def post(self, url, **kwargs):
            nonlocal calls
            calls += 1
            raise transport_error

    monkeypatch.setattr(client, "_session_for_thread", lambda: FakeSession())
    monkeypatch.setattr(
        "zscope.framework.llm_client.random.uniform",
        lambda _a, _b: 0.0,
    )
    started_at = time.monotonic()

    with pytest.raises(Exception, match="All models failed"):
        client.chat_completion([{"role": "user", "content": "hello"}])

    snapshot = client.endpoint_capacity_snapshot()[shared_url]
    assert calls == 1
    assert snapshot["max_concurrent_requests"] == 2
    assert snapshot["overload_events"] == 1
    assert snapshot["in_flight"] == 0
    assert capacity.success_streak == 0
    assert endpoint.cooldown_until >= started_at + 0.9
    assert any(expected_reason in record.getMessage() for record in caplog.records)


def test_llm_client_usage_snapshot_is_thread_safe_at_response_boundary(
    monkeypatch,
) -> None:
    client = LLMClient(
        api_key="test",
        base_url=f"http://usage-{uuid.uuid4().hex}.example/v1",
        models=["unit-model"],
    )

    class FakeSession:
        def post(self, url, **kwargs):
            return _FakeResponse()

    monkeypatch.setattr(client, "_session_for_thread", lambda: FakeSession())
    messages = [{"role": "user", "content": "hello"}]

    with ThreadPoolExecutor(max_workers=16) as executor:
        responses = list(executor.map(lambda _index: client.chat_completion(messages), range(32)))

    expected_prompt = sum(int(response["usage"]["prompt_tokens"]) for response in responses)
    expected_completion = sum(int(response["usage"]["completion_tokens"]) for response in responses)
    snapshot = client.usage_snapshot()
    assert {
        key: snapshot[key]
        for key in (
            "successful_calls",
            "prompt_tokens",
            "completion_tokens",
            "total_tokens",
            "estimated_calls",
            "provider_reported_calls",
            "provider_usage_coverage",
        )
    } == {
        "successful_calls": 32,
        "prompt_tokens": expected_prompt,
        "completion_tokens": expected_completion,
        "total_tokens": expected_prompt + expected_completion,
        "estimated_calls": 32,
        "provider_reported_calls": 0,
        "provider_usage_coverage": 0.0,
    }
    assert snapshot["successful_call_wall_seconds_total"] >= 0.0
    assert snapshot["successful_call_wall_seconds_p95"] >= 0.0


def test_llm_client_usage_snapshot_tracks_provider_coverage_and_survives_failure(
    monkeypatch,
) -> None:
    client = LLMClient(
        api_key="test",
        base_url=f"http://provider-usage-{uuid.uuid4().hex}.example/v1",
        models=["unit-model"],
        max_retries=0,
    )
    client._transport = "curl"
    monkeypatch.setattr(
        client,
        "_curl_chat_completion",
        lambda _url, _payload, **_kwargs: (
            {"role": "assistant", "content": "ok"},
            "stop",
            {
                "prompt_tokens": 17,
                "completion_tokens": 5,
                "total_tokens": 22,
            },
        ),
    )

    response = client.chat_completion([{"role": "user", "content": "hello"}])
    snapshot_after_success = client.usage_snapshot()

    assert response["usage"]["estimated"] is False
    assert {
        key: snapshot_after_success[key]
        for key in (
            "successful_calls",
            "prompt_tokens",
            "completion_tokens",
            "total_tokens",
            "estimated_calls",
            "provider_reported_calls",
            "provider_usage_coverage",
        )
    } == {
        "successful_calls": 1,
        "prompt_tokens": 17,
        "completion_tokens": 5,
        "total_tokens": 22,
        "estimated_calls": 0,
        "provider_reported_calls": 1,
        "provider_usage_coverage": 1.0,
    }

    client._transport = "requests"

    class FailingSession:
        def post(self, url, **kwargs):
            raise requests.exceptions.ConnectionError("provider disconnected")

    monkeypatch.setattr(client, "_session_for_thread", lambda: FailingSession())
    monkeypatch.setattr(
        "zscope.framework.llm_client.random.uniform",
        lambda _a, _b: 0.0,
    )
    with pytest.raises(Exception, match="All models failed"):
        client.chat_completion([{"role": "user", "content": "fail now"}])

    client.close()
    assert client.usage_snapshot() == snapshot_after_success


def test_llm_client_usage_snapshot_records_successful_call_wall_distribution() -> None:
    client = LLMClient(
        api_key="test",
        base_url="https://example.test/v1",
        models=["model"],
    )
    usage = {
        "prompt_tokens": 1,
        "completion_tokens": 1,
        "total_tokens": 2,
        "estimated": True,
    }

    client._record_successful_usage(usage, duration_seconds=10.0)
    client._record_successful_usage(usage, duration_seconds=30.0)

    snapshot = client.usage_snapshot()
    assert snapshot["successful_call_wall_seconds_total"] == 40.0
    assert snapshot["successful_call_wall_seconds_mean"] == 20.0
    assert snapshot["successful_call_wall_seconds_p50"] == 20.0
    assert snapshot["successful_call_wall_seconds_p95"] == 30.0
    assert snapshot["successful_call_wall_seconds_max"] == 30.0


def test_active_stream_has_no_total_elapsed_budget(monkeypatch) -> None:
    client = LLMClient(
        api_key="unit-key",
        base_url=f"https://active-stream-{uuid.uuid4().hex}.example/v1",
        models=["unit-model"],
        timeout=120,
    )
    observed = {}

    def fake_chunks(_response, **kwargs):
        observed.update(kwargs)
        yield {
            "choices": [
                {
                    "delta": {"content": "complete"},
                    "finish_reason": "stop",
                }
            ]
        }

    monkeypatch.setattr(client, "_iter_chat_chunks", fake_chunks)

    message, finish_reason = client._assemble_chat_response(object())

    assert message["content"] == "complete"
    assert finish_reason == "stop"
    assert observed["max_stream_seconds"] is None
    assert observed["max_idle_valid_chunk_seconds"] == 120


def test_llm_client_limits_concurrent_requests_per_base_url(monkeypatch) -> None:
    client = LLMClient(
        api_key="test",
        base_url="http://limited.example/v1",
        models=["unit-model"],
        base_url_max_concurrent_requests=1,
    )
    active = 0
    max_active = 0
    lock = threading.Lock()

    class FakeSession:
        def post(self, url, **kwargs):
            nonlocal active, max_active
            with lock:
                active += 1
                max_active = max(max_active, active)
            time.sleep(0.05)
            with lock:
                active -= 1
            return _FakeResponse()

    fake_session = FakeSession()
    monkeypatch.setattr(client, "_session_for_thread", lambda: fake_session)

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [
            executor.submit(client.chat_completion, [{"role": "user", "content": "hello"}])
            for _ in range(2)
        ]
        for future in futures:
            assert future.result()["choices"][0]["message"]["content"] == "ok"

    assert max_active == 1


def test_llm_client_shares_concurrency_capacity_across_clients(monkeypatch) -> None:
    shared_url = f"http://shared-{uuid.uuid4().hex}.example/v1"
    client_a = LLMClient(
        api_key="test",
        base_url=shared_url,
        models=["unit-model"],
        base_url_max_concurrent_requests=1,
    )
    client_b = LLMClient(
        api_key="test",
        base_url=shared_url,
        models=["unit-model"],
        base_url_max_concurrent_requests=1,
    )
    active = 0
    max_active = 0
    lock = threading.Lock()

    class FakeSession:
        def post(self, url, **kwargs):
            nonlocal active, max_active
            with lock:
                active += 1
                max_active = max(max_active, active)
            time.sleep(0.05)
            with lock:
                active -= 1
            return _FakeResponse()

    fake_session = FakeSession()
    monkeypatch.setattr(client_a, "_session_for_thread", lambda: fake_session)
    monkeypatch.setattr(client_b, "_session_for_thread", lambda: fake_session)

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [
            executor.submit(client_a.chat_completion, [{"role": "user", "content": "hello"}]),
            executor.submit(client_b.chat_completion, [{"role": "user", "content": "hello"}]),
        ]
        for future in futures:
            assert future.result()["choices"][0]["message"]["content"] == "ok"

    assert max_active == 1


def test_llm_client_caps_total_inflight_across_distinct_endpoints(monkeypatch) -> None:
    client_a = LLMClient(
        api_key="test",
        base_url=f"http://global-a-{uuid.uuid4().hex}.example/v1",
        models=["unit-model"],
    )
    client_b = LLMClient(
        api_key="test",
        base_url=f"http://global-b-{uuid.uuid4().hex}.example/v1",
        models=["unit-model"],
    )
    active = 0
    max_active = 0
    lock = threading.Lock()
    reached_global_limit = threading.Event()
    release_requests = threading.Event()

    class FakeSession:
        def post(self, url, **kwargs):
            nonlocal active, max_active
            with lock:
                active += 1
                max_active = max(max_active, active)
                if active >= LLMClient.DEFAULT_GLOBAL_MAX_INFLIGHT:
                    reached_global_limit.set()
            release_requests.wait(timeout=5.0)
            with lock:
                active -= 1
            return _FakeResponse()

    fake_session = FakeSession()
    monkeypatch.setattr(client_a, "_session_for_thread", lambda: fake_session)
    monkeypatch.setattr(client_b, "_session_for_thread", lambda: fake_session)

    clients = [client_a, client_b] * 6
    with ThreadPoolExecutor(max_workers=len(clients)) as executor:
        futures = [
            executor.submit(
                client.chat_completion,
                [{"role": "user", "content": "hello"}],
            )
            for client in clients
        ]
        try:
            assert reached_global_limit.wait(timeout=3.0)
            time.sleep(0.05)
            with lock:
                active_while_blocked = active
            assert active_while_blocked == LLMClient.DEFAULT_GLOBAL_MAX_INFLIGHT
            assert client_a.global_capacity_snapshot()["in_flight"] == 8
        finally:
            release_requests.set()

        for future in futures:
            assert future.result()["choices"][0]["message"]["content"] == "ok"

    assert max_active == LLMClient.DEFAULT_GLOBAL_MAX_INFLIGHT
    assert client_b.global_capacity_snapshot()["in_flight"] == 0


def test_llm_client_defaults_to_global_endpoint_cap_of_eight() -> None:
    shared_url = f"http://default-cap-{uuid.uuid4().hex}.example/v1"
    client = LLMClient(
        api_key="test",
        base_url=shared_url,
        models=["unit-model"],
    )

    state = client.endpoint_capacity_snapshot()[shared_url]

    assert state["hard_max_concurrent_requests"] == 8
    assert state["max_concurrent_requests"] == 8
    assert client.global_capacity_snapshot() == {
        "hard_max_concurrent_requests": 8,
        "in_flight": 0,
    }


def test_llm_client_legacy_nonpositive_global_cap_maps_to_eight() -> None:
    shared_url = f"http://legacy-cap-{uuid.uuid4().hex}.example/v1"
    client = LLMClient(
        api_key="test",
        base_url=shared_url,
        models=["unit-model"],
        global_max_concurrent_requests=0,
    )

    state = client.endpoint_capacity_snapshot()[shared_url]
    assert state["hard_max_concurrent_requests"] == 8
    assert state["max_concurrent_requests"] == 8


def test_llm_client_uses_strictest_positive_cap_for_shared_endpoint() -> None:
    shared_url = f"http://strict-cap-{uuid.uuid4().hex}.example/v1"
    client_a = LLMClient(
        api_key="test",
        base_url=shared_url,
        models=["unit-model"],
        base_url_max_concurrent_requests=6,
        global_max_concurrent_requests=8,
    )
    client_b = LLMClient(
        api_key="test",
        base_url=shared_url,
        models=["unit-model"],
        base_url_max_concurrent_requests=3,
        global_max_concurrent_requests=8,
    )

    assert client_a.endpoint_capacity_snapshot()[shared_url]["hard_max_concurrent_requests"] == 3
    assert client_b.endpoint_capacity_snapshot()[shared_url]["max_concurrent_requests"] == 3


def test_llm_client_uses_strictest_positive_process_cap_across_endpoints() -> None:
    client_a = LLMClient(
        api_key="test",
        base_url=f"http://process-cap-a-{uuid.uuid4().hex}.example/v1",
        models=["unit-model"],
        global_max_concurrent_requests=6,
    )
    client_b = LLMClient(
        api_key="test",
        base_url=f"http://process-cap-b-{uuid.uuid4().hex}.example/v1",
        models=["unit-model"],
        global_max_concurrent_requests=3,
    )

    assert client_a.global_capacity_snapshot()["hard_max_concurrent_requests"] == 3
    assert client_b.global_capacity_snapshot()["hard_max_concurrent_requests"] == 3


def test_llm_client_shared_aimd_reduces_and_recovers_endpoint_cap() -> None:
    shared_url = f"http://aimd-{uuid.uuid4().hex}.example/v1"
    client_a = LLMClient(
        api_key="test",
        base_url=shared_url,
        models=["unit-model"],
        global_max_concurrent_requests=8,
    )
    client_b = LLMClient(
        api_key="test",
        base_url=shared_url,
        models=["unit-model"],
        global_max_concurrent_requests=8,
    )
    client_a.AIMD_SUCCESS_THRESHOLD = 2
    endpoint = client_a._base_url_states[0]

    client_a._record_endpoint_overload(endpoint, reason="unit_test")

    assert client_b.endpoint_capacity_snapshot()[shared_url]["max_concurrent_requests"] == 4

    client_a._record_endpoint_success(endpoint)
    client_a._record_endpoint_success(endpoint)

    assert client_b.endpoint_capacity_snapshot()[shared_url]["max_concurrent_requests"] == 5


def test_llm_client_aimd_never_reduces_below_two(caplog) -> None:
    shared_url = f"http://aimd-floor-{uuid.uuid4().hex}.example/v1"
    client = LLMClient(
        api_key="test",
        base_url=shared_url,
        models=["unit-model"],
        global_max_concurrent_requests=3,
    )
    endpoint = client._base_url_states[0]

    client._record_endpoint_overload(endpoint, reason="unit_test")
    client._record_endpoint_overload(endpoint, reason="unit_test")

    assert client.endpoint_capacity_snapshot()[shared_url]["max_concurrent_requests"] == 2
    assert not any(
        "reduced concurrency from 2 to 2" in record.getMessage() for record in caplog.records
    )


def test_rate_limited_wait_observes_cancellation_without_slot_release(monkeypatch):
    from zscope.common.cancellation import (
        CancellationError,
        CancellationToken,
        bind_cancellation_token,
    )

    url = "http://cancel-quota.invalid/v1"
    client = LLMClient(
        api_key="test", base_url=url, models=["unit"], base_url_rate_limit_per_minute=1
    )
    client._release_base_url(client._select_base_url())
    token = CancellationToken()
    waiting = threading.Event()
    condition = client._base_url_condition
    wait = condition.wait

    def observe_wait(timeout):
        waiting.set()
        return wait(timeout)

    def select():
        with bind_cancellation_token(token):
            return client._select_base_url()

    monkeypatch.setattr(condition, "wait", observe_wait)
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(select)
        try:
            assert waiting.wait(timeout=2)
            token.cancel("quota-stop")
            with pytest.raises(CancellationError, match="quota-stop"):
                pending.result(timeout=1)
            state = client.endpoint_capacity_snapshot()[url]
            assert state["in_flight"] == 0
            assert state["recent_requests"] == 1
        finally:
            client.close()


def test_llm_client_shares_rate_budget_across_clients() -> None:
    shared_url = f"http://shared-rate-{uuid.uuid4().hex}.example/v1"
    client_a = LLMClient(
        api_key="test",
        base_url=shared_url,
        models=["unit-model"],
        base_url_rate_limit_per_minute=2,
    )
    client_b = LLMClient(
        api_key="test",
        base_url=shared_url,
        models=["unit-model"],
        base_url_rate_limit_per_minute=2,
    )

    selected_a = client_a._select_base_url()
    client_a._release_base_url(selected_a)
    selected_b = client_b._select_base_url()
    client_b._release_base_url(selected_b)

    endpoint = client_b._endpoint_capacity_states[selected_b.slot_key]
    assert client_b.endpoint_capacity_snapshot()[shared_url]["recent_requests"] == 2
    assert client_b._has_minute_capacity(endpoint) is False


def test_config_loader_parses_multiple_llm_base_urls(tmp_path) -> None:
    config_path = tmp_path / "zscope.yaml"
    config_path.write_text(
        json.dumps(
            {
                "config_version": 3,
                "llms": {
                    "default": {
                        "api_key": "test",
                        "base_urls": [
                            "http://one.example/v1/",
                            "http://two.example/v1",
                        ],
                        "base_url_rate_limit_per_minute": 12,
                        "base_url_max_concurrent_requests": 5,
                        "retry_until_available": True,
                        "models": ["unit-model"],
                    }
                },
                "project": {
                    "targets": [{"id": "main", "compile_commands": "build/compile_commands.json"}],
                    "language": "c_cpp",
                },
                "scan": {"task": ""},
                "indexing": {"backend": "regex"},
                "concurrency": {
                    "entry_workers": 2,
                    "validator_workers": 2,
                    "investigator_workers": 1,
                    "evidence_completion_workers": 2,
                    "index_workers": 2,
                    "svf_workers": 1,
                    "llm_max_inflight": 2,
                },
            }
        ),
        encoding="utf-8",
    )

    config = ConfigLoader.load(str(config_path))

    assert config.llms["default"].base_url == "http://one.example/v1"
    assert config.llms["default"].base_urls == [
        "http://one.example/v1",
        "http://two.example/v1",
    ]
    assert config.llms["default"].base_url_rate_limit_per_minute == 12
    assert config.llms["default"].base_url_max_concurrent_requests == 5
    assert config.llms["default"].retry_until_available is True


class _SseResponse:
    """A raw SSE response whose lines are fully controlled by the test."""

    def __init__(self, lines):
        self.status_code = 200
        self.text = "ok"
        self._lines = list(lines)

    def iter_lines(self):
        yield from self._lines

    def close(self):
        pass


@pytest.mark.parametrize(
    "damage",
    [
        "null_item",
        "numeric_id",
        "object_args",
        "numeric_name",
        "bad_function",
        "bad_list",
        "bad_index",
        "bad_type",
        None,
    ],
)
def test_streamed_tool_batch_is_validated_before_execution(monkeypatch, damage):
    from unittest.mock import Mock

    client = LLMClient(
        api_key="test",
        base_url="http://tool-stream.invalid/v1",
        models=["unit"],
        max_retries=0,
        retry_until_available=True,
    )
    client._transport = "requests"
    first = {
        "index": 0,
        "id": "call_",
        "type": "function",
        "function": {"name": "ec", "arguments": '{"q":'},
    }
    last = {"index": 0, "id": "1", "function": {"name": "ho", "arguments": '"ok"}'}}
    tail = [last]
    if damage == "null_item":
        tail.append(None)
    elif damage == "numeric_id":
        last["id"] = 1
    elif damage == "object_args":
        first["function"]["arguments"] = {"q": "ok"}
        last["function"]["arguments"] = ""
    elif damage == "numeric_name":
        last["function"]["name"] = 42
    elif damage == "bad_function":
        tail.append({"index": 0, "function": "invalid"})
    elif damage == "bad_list":
        tail = {"unexpected": last}
    elif damage == "bad_index":
        last["index"] = False
    elif damage == "bad_type":
        first["type"] = "invalid"
        last["type"] = "function"

    def chunk(calls, finish=None):
        choice = {"delta": {"tool_calls": calls}, "finish_reason": finish}
        return "data: " + json.dumps({"choices": [choice]})

    session = Mock()
    session.post.side_effect = [
        _SseResponse([chunk([first]), chunk(tail, "tool_calls")]),
        _FakeResponse(),
    ]
    monkeypatch.setattr(client, "_session_for_thread", lambda: session)
    execute = Mock(spec=lambda name, args: None, return_value="ok")

    def converse():
        return client.run_conversation_with_tools(
            messages=[{"role": "user", "content": "start"}],
            tools_schema=[{"type": "function", "function": {"name": "echo"}}],
            tool_executor=execute,
            max_iterations=3,
        )

    try:
        if damage:
            with pytest.raises(RuntimeError, match="All models failed"):
                converse()
            execute.assert_not_called()
            assert session.post.call_count == 1
        else:
            assert converse()["finish_reason"] == "stop"
            execute.assert_called_once_with("echo", {"q": "ok"})
    finally:
        client.close()


def test_streamed_function_name_fragments_preserve_numeric_tool_order():
    client = LLMClient(api_key="test", base_url="http://example.invalid/v1", models=["unit"])
    chunks = []
    for index in range(12):
        for name, arguments, call_id in (("read_", '{"q":', "call_"), ("code", '"x"}', str(index))):
            chunks.append(
                "data: "
                + json.dumps(
                    {
                        "choices": [
                            {
                                "delta": {
                                    "tool_calls": [
                                        {
                                            "index": index,
                                            "id": call_id,
                                            "type": "function",
                                            "function": {"name": name, "arguments": arguments},
                                        }
                                    ]
                                }
                            }
                        ]
                    }
                )
            )
    chunks.append('data: {"choices":[{"delta":{},"finish_reason":"tool_calls"}]}')
    try:
        message, finish = client._assemble_chat_response(_SseResponse(chunks))
        assert finish == "tool_calls"
        assert [call["id"] for call in message["tool_calls"]] == [f"call_{i}" for i in range(12)]
        for call in message["tool_calls"]:
            assert "index" not in call
            assert call["function"] == {"name": "read_code", "arguments": '{"q":"x"}'}
    finally:
        client.close()


@pytest.mark.parametrize("line", [b": ping", b"event: keepalive"])
def test_idle_stream_guard_covers_nonempty_invalid_chunks(monkeypatch, line):
    clock = iter([0.0, 0.5, 2.0])
    monkeypatch.setattr(llm_client_module.time, "monotonic", lambda: next(clock))
    response = _SseResponse([line, line])
    with pytest.raises(TimeoutError, match="valid JSON chunk"):
        list(LLMClient._iter_chat_chunks(response, max_idle_valid_chunk_seconds=1.0))


def test_valid_stream_chunks_reset_idle_guard(monkeypatch):
    clock = iter([0.0, 0.5, 0.5, 1.25, 1.25, 2.0])
    monkeypatch.setattr(llm_client_module.time, "monotonic", lambda: next(clock))
    response = _SseResponse([b'data: {"choices": []}', b'data: {"choices": []}', b"data: [DONE]"])
    assert len(list(LLMClient._iter_chat_chunks(response, max_idle_valid_chunk_seconds=1.0))) == 2


def test_assembly_raises_on_stream_without_payload_or_finish_reason() -> None:
    # A stream that ends without any content, reasoning, tool call, or
    # finish_reason chunk is a truncated stream and must surface as a
    # retryable chunked-encoding failure instead of an empty "stop" response.
    client = LLMClient(
        api_key="test",
        base_url=f"http://empty-stream-{uuid.uuid4().hex}.example/v1",
        models=["unit-model"],
    )

    with pytest.raises(requests.exceptions.ChunkedEncodingError):
        client._assemble_chat_response(_SseResponse([]))


def test_assembly_raises_on_usage_only_stream_without_finish_reason() -> None:
    # The terminal usage chunk (include_usage) carries no choices; a stream
    # that delivers only it never framed a complete response.
    client = LLMClient(
        api_key="test",
        base_url=f"http://usage-only-{uuid.uuid4().hex}.example/v1",
        models=["unit-model"],
    )

    with pytest.raises(requests.exceptions.ChunkedEncodingError):
        client._assemble_chat_response(
            _SseResponse([b'data: {"usage":{"prompt_tokens":5,"completion_tokens":0}}'])
        )


@pytest.mark.parametrize("done", [False, True])
def test_assembly_rejects_partial_content_without_finish_reason(done):
    client = LLMClient(
        api_key="test", base_url="http://no-finish.invalid/v1", models=["unit-model"]
    )
    lines = [b'data: {"choices":[{"delta":{"content":"partial"}}]}']
    if done:
        lines.append(b"data: [DONE]")
    with pytest.raises(requests.exceptions.ChunkedEncodingError, match="finish_reason"):
        client._assemble_chat_response(_SseResponse(lines))


def test_chat_completion_retries_after_empty_truncated_stream(
    monkeypatch, fast_llm_backoff
) -> None:
    # The empty-stream ChunkedEncodingError must ride the existing transport
    # retry path: a failed attempt is retried, and a later healthy stream
    # completes the request.
    client = LLMClient(
        api_key="test",
        base_url=f"http://empty-retry-{uuid.uuid4().hex}.example/v1",
        models=["unit-model"],
        max_retries=1,
    )
    calls = 0

    class FakeSession:
        def post(self, url, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 1:
                return _SseResponse([])
            return _SseResponse(
                [
                    b'data: {"choices":[{"delta":{"content":"ok"},"finish_reason":"stop"}]}',
                    b"data: [DONE]",
                ]
            )

    monkeypatch.setattr(client, "_session_for_thread", lambda: FakeSession())
    monkeypatch.setattr(
        "zscope.framework.llm_client.random.uniform",
        lambda _a, _b: 0.0,
    )

    response = client.chat_completion([{"role": "user", "content": "hello"}])

    assert calls == 2
    assert response["choices"][0]["message"]["content"] == "ok"
    assert response["choices"][0]["finish_reason"] == "stop"
