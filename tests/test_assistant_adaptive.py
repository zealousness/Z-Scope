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


def test_same_url_pool_plans_and_starts_io_workers_above_cpu_cap(tmp_path, monkeypatch):
    from zscope.orchestration.scheduler import ScanScheduler

    path = tmp_path / "zscope.yaml"
    document = {
        "config_version": 3,
        "llms": {"default": {"base_urls": ["http://quota.invalid/v1"], "models": ["unit"],
                              "api_keys": ["key-alpha", "key-bravo", "key-charlie"]}},
        "project": {"language": "java", "targets": [{"id": "main"}]},
    }
    limits = {"cpu_count": 2, "available_memory_bytes": 16 << 30, "task_memory_budget_bytes": 8 << 30}
    monkeypatch.setattr(adaptive_spec, "resource_limits", lambda: limits)
    monkeypatch.setattr(indexing_runtime, "resource_limits", lambda: limits)

    def plan():
        path.write_text(yaml.safe_dump(document), encoding="utf-8")
        config = ConfigLoader.load(str(path), read_only=True)
        return adaptive_spec.AdaptiveSpecPlanner().apply(config).workers

    workers = plan()
    assert workers["llm_max_inflight"] == workers["validator_workers"] == 48
    with ScanScheduler(entry_workers=workers["entry_workers"], validator_workers=48, investigator_workers=6) as scheduler:
        assert scheduler.limits.entry_workers == 2
        assert scheduler.limits.validator_workers == 48
        assert scheduler.limits.investigator_workers == 6
    limits["task_memory_budget_bytes"] = 1 << 30
    workers = plan()
    assert workers["llm_max_inflight"] == 48 and workers["validator_workers"] == 8
    with ScanScheduler(entry_workers=2, validator_workers=48, investigator_workers=10) as scheduler:
        assert scheduler.limits.validator_workers == scheduler.limits.investigator_workers == 8
    document["concurrency"] = {"llm_max_inflight": 5, "validator_workers": 7, "investigator_workers": 3}
    workers = plan()
    assert [workers[field] for field in ("llm_max_inflight", "validator_workers", "investigator_workers")] == [5, 7, 3]
    document["execution"] = {"max_workers": 4}
    document["concurrency"] = {"llm_max_inflight": 6}
    assert plan()["validator_workers"] == 4


def test_probe_authenticates_every_slot_and_redacts_provider_echo(tmp_path, monkeypatch, caplog):
    import httpx
    from zscope.mcp.assistant import _probe

    keys = ["fixture-probe-key-one", "fixture-probe-key-two", "fixture-probe-key-three"]
    url = "http://probe.invalid/v1"
    for i, key in enumerate(keys):
        monkeypatch.setenv(f"FIXTURE_PROBE_KEY_{i}", key)
    path = tmp_path / "zscope.yaml"
    path.write_text(yaml.safe_dump({
        "config_version": 3,
        "llms": {"default": {"base_urls": [url], "models": ["unit", "fallback"],
                              "api_keys": [f"${{FIXTURE_PROBE_KEY_{i}}}" for i in range(3)]}},
        "project": {"language": "java", "targets": [{"id": "main"}]},
    }), encoding="utf-8")
    seen = []

    def handler(request):
        key = request.headers["Authorization"].removeprefix("Bearer ")
        seen.append(key)
        if key == keys[1]:
            return httpx.Response(429, text="quota error " + " ".join(keys))
        return httpx.Response(200, json={"choices": [{"message": {"content": '{"ok":true}'}}]})

    real_client = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kwargs: real_client(transport=httpx.MockTransport(handler), **kwargs))
    report = _probe(path)
    assert sorted(seen) == sorted(keys * 2)
    assert {row["slot"] for row in report["probes"]} == {1, 2, 3}
    assert all(row["endpoint"] == url for row in report["probes"])
    assert len({row["quota_fingerprint"] for row in report["probes"]}) == 3
    marker = next((tmp_path / ".zscope" / "jobs").rglob("llm_probe.json"))
    recorded = marker.read_text(encoding="utf-8") + json.dumps(report) + caplog.text
    assert not any(key in recorded for key in keys)
    cfg = ConfigLoader.load(str(path), read_only=True)
    assert adaptive_spec.AdaptiveSpecPlanner().plan(cfg).workers["llm_max_inflight"] == 32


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
        a, b = (client._endpoint_capacity_states[state.slot_key] for state in (slow, fast))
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
    window = client._window(client._endpoint_capacity_states[state.slot_key], "m")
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


def test_model_window_coalesces_simultaneous_overload_burst(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    w = ModelWindow("http://burst.local/v1", "flash", "quota", 16)
    w.limit = 16

    # 14 simultaneous in-flight failures from one transient blip halve once (16 -> 8).
    applied = [w.overload(16, now=100.0 + i * 0.05) for i in range(14)]
    assert applied[0] is True
    assert not any(applied[1:])
    assert w.limit == 8
    assert w.slow_start is False

    # A sustained overload after the coalescing window still halves again (8 -> 4).
    assert w.overload(16, now=100.0 + w.OVERLOAD_COALESCE_SECONDS + 0.1) is True
    assert w.limit == 4
