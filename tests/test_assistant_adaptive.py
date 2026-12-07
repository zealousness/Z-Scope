from dataclasses import asdict
import json
from pathlib import Path

import pytest
import yaml

from zscope.config.config import ConfigLoader
from zscope.core.validation.runner import ValidationRunner, _PreparedValidation
from zscope.framework.llm_client import LLMClient
from zscope.framework.llm_capacity import ModelWindow
from zscope.orchestration import adaptive_spec
from zscope.retrieval import indexing_runtime
from zscope.web.projects import ProjectLibrary


def test_admitted_plan_explicit_choices_and_low_memory(tmp_path, monkeypatch):
    root = tmp_path / "src"
    root.mkdir()
    library = ProjectLibrary(tmp_path / "recent.json")
    library.create(
        {
            "directory": str(root),
            "language": "c_cpp",
            "compile_commands": "commands.json",
            "model": "fixture",
            "base_url": "http://localhost:1/v1",
            "api_key": "fixture",
        }
    )
    path = root / "zscope.yaml"
    (root / "commands.json").write_text(json.dumps([{"file": f"a{i}.c"} for i in range(150)]))
    limits = {
        "cpu_count": 12,
        "available_memory_bytes": 16 << 30,
        "task_memory_budget_bytes": 12 << 30,
    }
    monkeypatch.setattr(adaptive_spec, "resource_limits", lambda: limits)
    monkeypatch.setattr(adaptive_spec.shutil, "which", lambda name: name)

    def plan():
        return adaptive_spec.AdaptiveSpecPlanner().plan(
            ConfigLoader.load(str(path), read_only=True)
        )

    assert plan().lazy_bitcode and plan().svf_scope == "entry"
    with monkeypatch.context() as missing:
        missing.setattr(adaptive_spec.shutil, "which", lambda name: None if name == "wpa" else name)
        assert plan().backend == "clang" and "svf_tool_unavailable" in plan().coverage_notes
    limits.update(available_memory_bytes=4 << 30, task_memory_budget_bytes=3 << 30)
    assert plan().backend == "clang" and plan().svf_skipped
    document = yaml.safe_load(path.read_text())
    document.update(
        indexing={"backend": "unified", "svf": {"scope": "full"}},
        concurrency={"index_workers": 1, "llm_max_inflight": 3},
    )
    path.write_text(yaml.safe_dump(document))
    explicit = plan()
    assert explicit.backend == "unified" and not explicit.lazy_bitcode
    assert explicit.workers["index_workers"] == 1 and explicit.workers["llm_max_inflight"] == 3
    limits.update(task_memory_budget_bytes=127 << 20)
    assert plan().state == "needs_attention" and plan().workers["validator_workers"] == 0


def test_slow_start_latency_cutback_and_ttl(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))

    def window():
        return ModelWindow("http://localhost/v1", "small", "quota", 8)

    w = window()
    for _ in range(2):
        w.success(0.1, 2, 8, 20)
    assert w.limit == 4
    for _ in range(4):
        w.success(0.1, 4, 8, 20)
    assert w.limit == 8 and window().limit == 4
    for _ in range(2):
        w.success(1.0, 8, 8, 20)
    assert w.limit < 8 and not w.slow_start
    w.overload(8)
    for _ in range(20):
        w.success(0.1, w.limit, 8, 20)
    assert w.path.exists()
    w.path.write_text(json.dumps({"timestamp": 0, "stable": 7}))
    assert window().limit == 2


def test_adaptive_shared_hard_cap_and_quota_isolation(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))

    def client(key):
        return LLMClient(
            key,
            "http://adaptive.example/v1",
            ["small"],
            adaptive_start=True,
            global_max_concurrent_requests=3,
        )

    one, two = client("first"), client("second")
    endpoint = one._base_url_states[0]
    try:
        assert one.endpoint_capacity_snapshot()[endpoint.url]["max_concurrent_requests"] == 2
        one._record_endpoint_overload(endpoint, reason="http_429", model="small")
        assert one.endpoint_capacity_snapshot()[endpoint.url]["max_concurrent_requests"] == 1
        assert two.endpoint_capacity_snapshot()[endpoint.url]["max_concurrent_requests"] == 2
    finally:
        one.close()
        two.close()


def test_backpressure_delays_child_and_static_queue_ranks(tmp_path, monkeypatch):
    states = iter([0, 0, 1])
    monkeypatch.setattr(indexing_runtime, "admitted_workers", lambda *args: next(states))
    result = indexing_runtime.run_process(
        ["true"], cwd=tmp_path, output_prefix=tmp_path / "child", timeout=2
    )
    assert result.returncode == 0 and result.metrics["admission_wait_s"] >= 0.19

    def score(issue):
        return ValidationRunner._queue_score(_PreparedValidation(0, issue, "fn", "", {}), None)

    assert (
        score(
            {
                "severity": "high",
                "candidate_source": "clang_ast_cfg",
                "diff_relevance_granularity": "changed_line",
            }
        )
        > score({"severity": "high"})
        > score({"severity": "low"})
    )


def test_adaptive_model_leases_and_weighted_routing(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    client = LLMClient(
        "test-key",
        ["http://one.local/v1", "http://two.local/v1"],
        ["main", "other"],
        adaptive_start=True,
        global_max_concurrent_requests=8,
        base_url_rate_limit_per_minute=10,
    )
    try:
        slow, fast = client._base_url_states
        a, b = (client._endpoint_capacity_states[state.url] for state in (slow, fast))
        client._window(a, "main").rate = 1
        client._window(b, "main").rate = 10
        lease = client._select_base_url("main")
        assert lease is fast and client._window(b, "main").in_flight == 1
        assert client._window(b, "other").in_flight == 0
        client._release_base_url(lease, "main")
        assert client._window(b, "main").in_flight == 0
        import time

        b.requests_started.extend([time.monotonic()] * 8)
        lease = client._select_base_url("main")
        assert lease is slow
        client._release_base_url(lease, "main")
    finally:
        client.close()


def test_isolated_slow_call_and_full_model_wait(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    w = ModelWindow("fixture", "fixture", "q", 8)
    w.limit = 8
    for latency in [0.1] * 8 + [5.0, 0.1, 0.1]:
        w.success(latency, 1, 8, 20)
    assert w.limit == 8
    client = LLMClient(
        "fixture",
        "http://wait.local/v1",
        ["m"],
        adaptive_start=True,
        global_max_concurrent_requests=8,
    )
    state = client._base_url_states[0]
    window = client._window(client._endpoint_capacity_states[state.url], "m")
    window.in_flight = window.limit
    waits = []
    monkeypatch.setattr(
        client,
        "_log_base_url_wait",
        lambda concurrency, interval, now: waits.append((concurrency, interval)),
    )

    def interrupt(timeout):
        raise InterruptedError

    monkeypatch.setattr(client._base_url_condition, "wait", interrupt)
    try:
        with pytest.raises(InterruptedError):
            client._select_base_url("m")
        assert waits[0][0] and waits[0][1] >= 0.49
    finally:
        window.in_flight = 0
        client.close()
