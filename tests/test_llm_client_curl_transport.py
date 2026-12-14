import json
import subprocess
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from zscope.common.cancellation import CancellationError, CancellationToken
from zscope.framework.llm_client import LLMClient


@pytest.mark.parametrize("keys", [("key-alpha",), ("key-alpha", "key-bravo", "key-charlie")])
def test_curl_transport_parses_non_streaming_chat_response(monkeypatch, keys) -> None:
    monkeypatch.setenv("Z_SCOPE_LLM_TRANSPORT", "curl")
    monkeypatch.setenv("Z_SCOPE_CURL_BIN", "curl-test")
    captured = {}

    class FakeProcess:
        returncode = 0

        def __init__(self, command, **kwargs):
            captured["command"] = command
            config_path = command[command.index("--config") + 1]
            with open(config_path, encoding="utf-8") as handle:
                captured["config"] = handle.read()

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def communicate(self, *, input, timeout):
            captured["payload"] = json.loads(input.decode("utf-8"))
            body = json.dumps({
                "choices": [{
                    "message": {"role": "assistant", "content": '{"ok": true}'},
                    "finish_reason": "stop",
                }],
                "usage": {"prompt_tokens": 2, "completion_tokens": 3, "total_tokens": 5},
            })
            return (body + "\n__Z_SCOPE_HTTP_STATUS__:200").encode("utf-8"), b""

    monkeypatch.setattr(subprocess, "Popen", FakeProcess)
    credential_args = {"api_key": keys[0]} if len(keys) == 1 else {"api_keys": keys}
    client = LLMClient(
        **credential_args,
        base_url=f"https://curl-{len(keys)}.invalid/v1",
        models=["test-model"],
        max_retries=0,
    )

    try:
        for key in keys:
            response = client.chat_completion([{"role": "user", "content": "hello"}])
            assert response["choices"][0]["message"]["content"] == '{"ok": true}'
            assert response["choices"][0]["finish_reason"] == "stop"
            assert response["usage"]["total_tokens"] == 5
            assert captured["payload"]["stream"] is False
            assert captured["command"] == ["curl-test", "--config", captured["command"][2]]
            assert not any(value in " ".join(captured["command"]) for value in keys)
            assert "http1.1" in captured["config"]
            assert f"Authorization: Bearer {key}" in captured["config"]
            assert not Path(captured["command"][2]).exists()
    finally:
        client.close()


@pytest.mark.parametrize(
    "status,until_available,recovered,overloads",
    [
        (503, True, True, 1),
        (429, True, True, 1),
        (500, True, True, 0),
        (503, False, False, 1),
        (400, True, False, 0),
        (422, True, False, 0),
    ],
)
def test_curl_http_retry_policy(monkeypatch, status, until_available, recovered, overloads):
    from zscope.framework.llm_usage import ScanTokenUsageLedger

    monkeypatch.setenv("Z_SCOPE_LLM_TRANSPORT", "curl")
    monkeypatch.setenv("Z_SCOPE_CURL_BIN", "curl-test")
    popen = MagicMock()
    process = popen.return_value.__enter__.return_value
    process.returncode = 0
    body = json.dumps({"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}]})
    process.communicate.side_effect = [
        (f"error\n__Z_SCOPE_HTTP_STATUS__:{status}".encode(), b""),
        (f"{body}\n__Z_SCOPE_HTTP_STATUS__:200".encode(), b""),
    ]
    monkeypatch.setattr(subprocess, "Popen", popen)
    url = f"https://curl-{status}-{until_available}.invalid/v1"
    client = LLMClient(
        api_key="test",
        base_url=url,
        models=["unit"],
        max_retries=0,
        retry_until_available=until_available,
    )
    client.token_usage_ledger = ScanTokenUsageLedger()
    cooldown = MagicMock()
    monkeypatch.setattr(client, "_mark_base_url_cooldown", cooldown)
    messages = [{"role": "user", "content": "hello"}]
    try:
        if recovered:
            result = client.chat_completion(messages)
            assert result["choices"][0]["message"]["content"] == "ok"
        else:
            with pytest.raises(RuntimeError, match=f"HTTP {status}"):
                client.chat_completion(messages)
        assert popen.call_count == (2 if recovered else 1)
        assert cooldown.call_count == int(status == 429 or status >= 500)
        state = client.endpoint_capacity_snapshot()[url]
        assert state["overload_events"] == overloads
        assert state["in_flight"] == 0
        assert client.token_usage_ledger.snapshot()["http_status_counts"] == {status: 1}
    finally:
        client.close()


def test_curl_cancellation_kills_and_reaps_process(monkeypatch):
    token = CancellationToken()
    captured = {}

    class PendingProcess:
        returncode = None

        def __init__(self, command, **kwargs):
            captured["config"] = Path(command[command.index("--config") + 1])
            captured["process"] = self

        def __enter__(self):
            return self

        def __exit__(self, *args):
            captured["closed"] = True

        def communicate(self, input=None, timeout=None):
            if timeout is not None:
                assert timeout <= 0.2
                token.cancel("user_stop")
                raise subprocess.TimeoutExpired("curl", timeout)
            captured["reaped"] = True
            return b"", b""

        def poll(self):
            return self.returncode

        def kill(self):
            captured["killed"] = True
            self.returncode = -9

    monkeypatch.setattr(subprocess, "Popen", PendingProcess)
    monkeypatch.setattr("zscope.framework.llm_client.current_cancellation_token", lambda: token)
    client = LLMClient(api_key="test", base_url="https://example.test/v1", models=["unit"])
    client._transport = "curl"
    monkeypatch.setattr(client, "_curl_executable", lambda: "curl-test")
    try:
        with pytest.raises(CancellationError, match="user_stop"):
            client.chat_completion([{"role": "user", "content": "hello"}])
        assert captured["killed"] and captured["reaped"] and captured["closed"]
        assert not captured["config"].exists()
    finally:
        client.close()
