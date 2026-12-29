"""Tests for provider-indexed LLM pools, per-model RPM, two-level backoff, zscope-serve config, and call-site utilization."""

from __future__ import annotations

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
import requests
import yaml

from zscope.config.config import (
    ConfigLoader,
    LLMConfig,
    LLMModelSpec,
    LLMProviderConfig,
    resolve_llm_profile_ref,
)
from zscope.config.v3 import parse_user_config_v3, public_json_schema
from zscope.framework import llm_client as llm_client_module
from zscope.framework.llm_client import LLMClient
from zscope.mcp.assistant import AssistantProvider
from zscope.web.projects import ProjectLibrary


class _FakeResponse:
    def __init__(self, status_code=200, text="ok", headers=None, content="ok"):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}
        self._content = content
        self.closed = False

    def iter_lines(self):
        payload = json.dumps(
            {"choices": [{"delta": {"content": self._content}, "finish_reason": "stop"}]}
        ).encode("utf-8")
        yield b"data: " + payload
        yield b"data: [DONE]"

    def close(self):
        self.closed = True


@pytest.fixture(autouse=True)
def _isolate_capacity_state(monkeypatch) -> None:
    monkeypatch.setattr(llm_client_module, "_ENDPOINT_CAPACITY_STATES", {})
    monkeypatch.setattr(llm_client_module, "_BASE_URL_HEALTH_STATES", {})
    monkeypatch.setattr(
        llm_client_module,
        "_GLOBAL_CAPACITY_STATE",
        llm_client_module._GlobalCapacityState(),
    )


def _write_yaml(tmp_path: Path, data: dict, name: str = "zscope.yaml") -> Path:
    path = tmp_path / name
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


def _base_doc(llms: dict, scan: dict | None = None) -> dict:
    doc: dict = {
        "config_version": 3,
        "llms": llms,
        "project": {"language": "java", "targets": [{"id": "main"}]},
    }
    if scan is not None:
        doc["scan"] = scan
    return doc


# --- 1. Provider-indexed v3 config parsing & validation -------------------------


def test_providers_config_parses_routes_redacts_repr_and_validates_uniqueness(tmp_path: Path):
    doc = _base_doc(
        {
            "default": {
                "providers": [
                    {
                        "base_url": "https://prov-a.invalid/v1/",
                        "api_keys": ["secret-a1", "secret-a2"],
                        "models": [
                            {
                                "id": "model-fast",
                                "rate_limit_per_minute": 30,
                                "max_concurrent_requests": 4,
                                "context_window": 128000,
                            },
                            "model-backup",
                        ],
                        "rate_limit_per_minute": 100,
                        "max_concurrent_requests": 8,
                        "supports_structured_output": True,
                    },
                    {
                        "base_url": "https://prov-b.invalid/v1",
                        "api_key": "secret-b1",
                        "models": [
                            {"id": "prov-b/model-x", "rate_limit_per_minute": 20},
                        ],
                        "max_concurrent_requests": 4,
                    },
                ],
                "retry_until_available": True,
            },
            "wiki_pool": {
                "base_urls": ["https://wiki.invalid/v1"],
                "models": ["wiki-m1", "wiki-m2"],
                "api_key": "secret-w",
                "model_rate_limits_per_minute": {"wiki-m1": 15},
            },
            "mem_pool": {
                "base_urls": ["https://mem.invalid/v1"],
                "models": ["mem-m1"],
                "api_key": "secret-m",
            },
        },
        scan={
            "preset": "fast",
            "llm_profiles": {
                "modeling": "default",
                "analysis": "default",
                "validation": "default",
                "wiki_compiler": "wiki_pool",
                "review_memory": "mem_pool",
            },
        },
    )
    path = _write_yaml(tmp_path, doc)
    cfg = ConfigLoader.load(str(path), read_only=True)
    llm = cfg.llms["default"]
    assert llm.base_urls == ["https://prov-a.invalid/v1", "https://prov-b.invalid/v1"]
    assert llm.models == ["model-fast", "model-backup", "prov-b/model-x"]
    assert len(llm.endpoint_slots) == 3
    # Provider A: 2 keys x 2 models = 4 routes; Provider B: 1 key x 1 model = 1 route
    assert len(llm.route_specs) == 5
    by_route = {(r.base_url, r.api_key, r.model): r for r in llm.route_specs}
    r_fast = by_route[("https://prov-a.invalid/v1", "secret-a1", "model-fast")]
    assert r_fast.model_rate_limit_per_minute == 30
    assert r_fast.model_max_concurrent_requests == 4
    assert r_fast.provider_rate_limit_per_minute == 100
    assert r_fast.provider_max_concurrent_requests == 8
    assert r_fast.context_window == 128000
    assert r_fast.supports_structured_output is True
    r_b = by_route[("https://prov-b.invalid/v1", "secret-b1", "prov-b/model-x")]
    assert r_b.model_rate_limit_per_minute == 20
    assert r_b.supports_structured_output is False
    # Provider A's models must never appear under Provider B and vice versa.
    assert ("https://prov-b.invalid/v1", "secret-b1", "model-fast") not in by_route
    assert ("https://prov-a.invalid/v1", "secret-a1", "prov-b/model-x") not in by_route
    # Credentials must never leak in repr.
    for secret in ("secret-a1", "secret-a2", "secret-b1"):
        assert secret not in repr(llm)
        assert secret not in repr(llm.providers)
    # Role resolution honors explicit scan.llm_profiles bindings.
    assert resolve_llm_profile_ref(cfg, "wiki_compiler") == "wiki_pool"
    assert resolve_llm_profile_ref(cfg, "review_memory") == "mem_pool"
    # Flat profile model_rate_limits_per_minute propagates to routes.
    wiki_routes = {r.model: r.model_rate_limit_per_minute for r in cfg.llms["wiki_pool"].route_specs}
    assert wiki_routes == {"wiki-m1": 15, "wiki-m2": None}


def test_providers_rejects_duplicate_base_url_duplicate_model_and_flat_mixing(tmp_path: Path):
    dup_url = _base_doc(
        {
            "default": {
                "providers": [
                    {"base_url": "https://a.invalid/v1", "api_key": "k1", "models": ["m1"]},
                    {"base_url": "https://a.invalid/v1/", "api_key": "k2", "models": ["m2"]},
                ]
            }
        }
    )
    with pytest.raises(ValueError, match="duplicate base_url"):
        parse_user_config_v3(str(_write_yaml(tmp_path, dup_url, "dup_url.yaml")))

    dup_model = _base_doc(
        {
            "default": {
                "providers": [
                    {
                        "base_url": "https://a.invalid/v1",
                        "api_key": "k1",
                        "models": ["m1", {"id": "m1", "rate_limit_per_minute": 10}],
                    }
                ]
            }
        }
    )
    with pytest.raises(ValueError, match="duplicate model id"):
        parse_user_config_v3(str(_write_yaml(tmp_path, dup_model, "dup_model.yaml")))

    mixed = _base_doc(
        {
            "default": {
                "providers": [
                    {"base_url": "https://a.invalid/v1", "api_key": "k1", "models": ["m1"]}
                ],
                "base_urls": ["https://b.invalid/v1"],
            }
        }
    )
    with pytest.raises(ValueError, match="cannot mix 'providers'"):
        parse_user_config_v3(str(_write_yaml(tmp_path, mixed, "mixed.yaml")))


# --- 2. LLMClient pool routing, per-model RPM, and two-level backoff ------------


def test_concurrent_requests_utilize_all_providers_keys_and_models(monkeypatch):
    cfg = LLMConfig(
        providers=[
            LLMProviderConfig(
                base_url="http://prov-a.invalid/v1",
                api_keys=("key-a1", "key-a2"),
                models=(LLMModelSpec("model-a1"), LLMModelSpec("model-a2")),
            ),
            LLMProviderConfig(
                base_url="http://prov-b.invalid/v1",
                api_keys=("key-b1",),
                models=(LLMModelSpec("model-b1"), LLMModelSpec("model-b2")),
            ),
        ]
    )
    client = LLMClient(
        route_specs=cfg.route_specs,
        models=cfg.models,
        global_max_concurrent_requests=16,
        max_retries=0,
    )
    barrier = threading.Barrier(6)
    seen: list[tuple[str, str, str]] = []
    lock = threading.Lock()

    def post(self, url, *, headers, json, **_kwargs):
        key = headers["Authorization"].removeprefix("Bearer ")
        with lock:
            seen.append((url, key, json["model"]))
        barrier.wait(timeout=5)
        return _FakeResponse(content=json["model"])

    monkeypatch.setattr(requests.Session, "post", post)
    try:
        with ThreadPoolExecutor(max_workers=6) as pool:
            futures = [
                pool.submit(client.chat_completion, [{"role": "user", "content": f"req-{i}"}])
                for i in range(6)
            ]
            results = [f.result(timeout=6) for f in futures]
        assert len(results) == 6
        assert set(seen) == {
            ("http://prov-a.invalid/v1/chat/completions", "key-a1", "model-a1"),
            ("http://prov-a.invalid/v1/chat/completions", "key-a1", "model-a2"),
            ("http://prov-a.invalid/v1/chat/completions", "key-a2", "model-a1"),
            ("http://prov-a.invalid/v1/chat/completions", "key-a2", "model-a2"),
            ("http://prov-b.invalid/v1/chat/completions", "key-b1", "model-b1"),
            ("http://prov-b.invalid/v1/chat/completions", "key-b1", "model-b2"),
        }
    finally:
        client.close()


def test_per_model_rpm_switches_to_sibling_model_without_blocking(monkeypatch):
    cfg = LLMConfig(
        providers=[
            LLMProviderConfig(
                base_url="http://single.invalid/v1",
                api_keys=("key-1",),
                models=(
                    LLMModelSpec("tight-model", rate_limit_per_minute=2),
                    LLMModelSpec("wide-model", rate_limit_per_minute=10),
                ),
            )
        ]
    )
    client = LLMClient(route_specs=cfg.route_specs, models=cfg.models, max_retries=0)
    called_models: list[str] = []

    def post(self, url, *, json, **_kwargs):
        called_models.append(json["model"])
        return _FakeResponse()

    monkeypatch.setattr(requests.Session, "post", post)
    try:
        started = time.monotonic()
        for _ in range(5):
            client.chat_completion([{"role": "user", "content": "hi"}])
        elapsed = time.monotonic() - started
        assert elapsed < 2.0
        assert called_models.count("tight-model") <= 2
        assert called_models.count("wide-model") >= 3
        assert len(called_models) == 5
    finally:
        client.close()


def test_429_cools_only_failed_model_then_backs_off_whole_base_url_when_all_models_fail(monkeypatch):
    cfg = LLMConfig(
        providers=[
            LLMProviderConfig(
                base_url="http://prov-a.invalid/v1",
                api_keys=("key-a",),
                models=(LLMModelSpec("a-m1"), LLMModelSpec("a-m2")),
            ),
            LLMProviderConfig(
                base_url="http://prov-b.invalid/v1",
                api_keys=("key-b",),
                models=(LLMModelSpec("b-m1"),),
            ),
        ]
    )
    client = LLMClient(
        route_specs=cfg.route_specs,
        models=cfg.models,
        max_retries=0,
        retry_until_available=True,
    )
    calls: list[tuple[str, str]] = []
    fail_a_m2 = {"fail": False}

    def post(self, url, *, json, **_kwargs):
        model = json["model"]
        calls.append((url, model))
        if model == "a-m1":
            return _FakeResponse(status_code=429, text="rate limited", headers={"Retry-After": "30"})
        if model == "a-m2" and fail_a_m2["fail"]:
            return _FakeResponse(status_code=429, text="rate limited", headers={"Retry-After": "30"})
        return _FakeResponse(content=model)

    monkeypatch.setattr(requests.Session, "post", post)
    try:
        # Phase 1: a-m1 returns 429; prov-a still has healthy a-m2, so prov-a base_url must NOT cool down.
        started = time.monotonic()
        reply = client.chat_completion([{"role": "user", "content": "step1"}])
        assert time.monotonic() - started < 2.0
        assert reply["model"] in {"a-m2", "b-m1"}
        snap = {(r["base_url"], r["model"]): r for r in client.route_capacity_snapshot()}
        assert snap[("http://prov-a.invalid/v1", "a-m1")]["route_cooldown_remaining_s"] > 0
        assert snap[("http://prov-a.invalid/v1", "a-m2")]["route_cooldown_remaining_s"] == 0
        assert snap[("http://prov-a.invalid/v1", "a-m2")]["slot_cooldown_remaining_s"] == 0
        assert snap[("http://prov-a.invalid/v1", "a-m2")]["base_url_cooldown_remaining_s"] == 0

        # Phase 2: now a-m2 also hits 429 -> ALL models under prov-a are unavailable ->
        # prov-a enters whole-base_url backoff, and request switches cleanly to prov-b/b-m1.
        fail_a_m2["fail"] = True
        calls.clear()
        reply2 = client.chat_completion([{"role": "user", "content": "step2"}])
        assert reply2["model"] == "b-m1"
        if ("http://prov-a.invalid/v1/chat/completions", "a-m2") not in calls:
            # Force a call through prov-a/a-m2 if prov-b was picked first due to lower recent load.
            for _ in range(3):
                reply2 = client.chat_completion([{"role": "user", "content": "step2b"}])
                if ("http://prov-a.invalid/v1/chat/completions", "a-m2") in calls:
                    break
        assert ("http://prov-a.invalid/v1/chat/completions", "a-m2") in calls
        snap2 = {(r["base_url"], r["model"]): r for r in client.route_capacity_snapshot()}
        assert snap2[("http://prov-a.invalid/v1", "a-m1")]["base_url_cooldown_remaining_s"] > 0
        assert snap2[("http://prov-a.invalid/v1", "a-m2")]["base_url_cooldown_remaining_s"] > 0
        assert snap2[("http://prov-b.invalid/v1", "b-m1")]["base_url_cooldown_remaining_s"] == 0

        # Phase 3: subsequent calls go straight to prov-b without touching backed-off prov-a.
        calls.clear()
        reply3 = client.chat_completion([{"role": "user", "content": "step3"}])
        assert reply3["model"] == "b-m1"
        assert all("prov-b.invalid" in u for u, _m in calls)
    finally:
        client.close()


def test_single_provider_401_and_404_fail_over_to_healthy_provider(monkeypatch):
    cfg = LLMConfig(
        providers=[
            LLMProviderConfig(
                base_url="http://bad-auth.invalid/v1",
                api_keys=("dead-key",),
                models=(LLMModelSpec("m1"),),
            ),
            LLMProviderConfig(
                base_url="http://good-prov.invalid/v1",
                api_keys=("good-key",),
                models=(LLMModelSpec("missing-model"), LLMModelSpec("working-model")),
            ),
        ]
    )
    client = LLMClient(route_specs=cfg.route_specs, models=cfg.models, max_retries=0)
    seen: list[tuple[str, str]] = []

    def post(self, url, *, json, **_kwargs):
        seen.append((url, json["model"]))
        if "bad-auth.invalid" in url:
            return _FakeResponse(status_code=401, text="invalid api key")
        if json["model"] == "missing-model":
            return _FakeResponse(status_code=404, text="model not found")
        return _FakeResponse(content="success")

    monkeypatch.setattr(requests.Session, "post", post)
    try:
        reply = client.chat_completion([{"role": "user", "content": "hello"}])
        assert reply["model"] == "working-model"
        assert reply["choices"][0]["message"]["content"] == "success"
        assert ("http://good-prov.invalid/v1/chat/completions", "working-model") in seen
    finally:
        client.close()


# --- 3. zscope-serve (AssistantProvider) config guidance & probing --------------


def test_assistant_configure_providers_role_bindings_and_probe_all(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    seen_probes: list[tuple[str, str, str]] = []
    lock = threading.Lock()

    class MockGateway(BaseHTTPRequestHandler):
        def do_POST(self):
            data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            key = self.headers["Authorization"].removeprefix("Bearer ")
            with lock:
                seen_probes.append((self.path, key, data["model"]))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"choices":[{"message":{"content":"{\\"ok\\": true}"}}]}')

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), MockGateway)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        provider = AssistantProvider(ProjectLibrary(tmp_path / "registry"))
        # Schema exposes providers, llm_profiles, vision_llm_ref without top-level oneOf/anyOf.
        configure_tool = next(
            t for t in provider.list_tools() if t["name"] == "zscope.llm.configure"
        )
        assert "oneOf" not in configure_tool["inputSchema"]
        assert "anyOf" not in configure_tool["inputSchema"]
        props = configure_tool["inputSchema"]["properties"]
        assert "providers" in props["profiles"]["additionalProperties"]["properties"]
        assert set(props["llm_profiles"]["properties"]) >= {
            "modeling",
            "analysis",
            "validation",
            "wiki_compiler",
            "review_memory",
        }
        assert "vision_llm_ref" in props

        # Guided skill prompt conveys providers + llm_profiles + probe_llm(profile="all").
        prompt_text = provider.get_prompt("zscope.guided_setup_and_scan")["messages"][0]["content"][
            "text"
        ]
        assert "providers" in prompt_text
        assert "llm_profiles" in prompt_text
        assert "rate_limit_per_minute" in prompt_text
        assert 'probe_llm(profile="all")' in prompt_text

        pid = provider.call_tool(
            "zscope.projects.create", {"directory": str(tmp_path), "language": "java"}
        )["project"]["project_id"]
        port = server.server_port
        res = provider.call_tool(
            "zscope.llm.configure",
            {
                "project_id": pid,
                "profiles": {
                    "default": {
                        "providers": [
                            {
                                "base_url": f"http://127.0.0.1:{port}/provA/v1",
                                "api_keys": ["secret-a1", "secret-a2"],
                                "models": [
                                    {"id": "a-m1", "rate_limit_per_minute": 30},
                                    "a-m2",
                                ],
                            },
                            {
                                "base_url": f"http://127.0.0.1:{port}/provB/v1",
                                "api_key": "secret-b1",
                                "models": ["b-m1"],
                            },
                        ],
                        "retry_until_available": True,
                    },
                    "validator_pool": {
                        "providers": [
                            {
                                "base_url": f"http://127.0.0.1:{port}/val/v1",
                                "api_key": "secret-val",
                                "models": [{"id": "val-m1", "rate_limit_per_minute": 60}],
                            }
                        ],
                    },
                },
                "llm_profiles": {
                    "modeling": "default",
                    "validation": "validator_pool",
                    "review_memory": "validator_pool",
                },
            },
        )
        assert set(res["profiles"]) == {"default", "validator_pool"}
        assert res["llm_profiles"]["validation"] == "validator_pool"
        # No plaintext secrets written into zscope.yaml.
        yaml_text = (tmp_path / "zscope.yaml").read_text(encoding="utf-8")
        for secret in ("secret-a1", "secret-a2", "secret-b1", "secret-val"):
            assert secret not in yaml_text

        # Probing all profiles hits ONLY each provider's own (url, key, model) routes.
        probed = provider.call_tool(
            "zscope.config.probe_llm", {"project_id": pid, "profile": "all"}
        )["probes"]
        assert len(probed) == 6  # default: (2x2 + 1x1) = 5; validator_pool: 1
        assert all(row["reachable"] for row in probed)
        assert {
            (row["profile"], row["endpoint"].split(f":{port}")[1], row["model"]) for row in probed
        } == {
            ("default", "/provA/v1", "a-m1"),
            ("default", "/provA/v1", "a-m2"),
            ("default", "/provB/v1", "b-m1"),
            ("validator_pool", "/val/v1", "val-m1"),
        }
        provider.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


# --- 4. Downstream call-site utilization fixes ----------------------------------


def test_parallel_analyzer_streaming_limits_use_configured_validation_profile():
    from zscope.orchestration.parallel_analyzer import ParallelAnalyzer

    small_default = LLMClient(
        base_url="http://small.invalid/v1",
        api_key="k1",
        models=["m1"],
        base_url_max_concurrent_requests=1,
        global_max_concurrent_requests=32,
    )
    large_validator = LLMClient(
        base_url="http://large.invalid/v1",
        api_keys=("k1", "k2", "k3", "k4"),
        models=["v1"],
        base_url_max_concurrent_requests=4,
        global_max_concurrent_requests=32,
    )
    try:
        pa = ParallelAnalyzer.__new__(ParallelAnalyzer)
        pa.base_config = SimpleNamespace(
            llms={"default": object(), "custom_validator": object()},
            scan=SimpleNamespace(llm_profiles=SimpleNamespace(validation="custom_validator")),
        )
        pa._shared_llm_clients = {"default": small_default, "custom_validator": large_validator}
        # Validator has 4 slots x 4 = 16 capacity while default only has 1;
        # streaming limits must use custom_validator (effective_workers=16 -> scope_cap=32, obligation_cap=48)
        # rather than capping down to 4 via default.
        scopes, obligations, _pressure = pa._streaming_admission_limits(16)
        assert obligations >= 32
        assert scopes >= 16
    finally:
        small_default.close()
        large_validator.close()


def test_proposal_llm_workers_uses_total_slot_capacity():
    from zscope.orchestration.primitive_contract_proposals import _proposal_llm_workers

    client = LLMClient(
        base_url="http://pool.invalid/v1",
        api_keys=("k1", "k2", "k3", "k4", "k5"),
        models=["m1"],
        base_url_max_concurrent_requests=2,
        global_max_concurrent_requests=20,
    )
    try:
        # 5 slots x 2 per slot = 10 total concurrency (previously stuck at 2!).
        assert client.total_endpoint_capacity() == 10
        assert _proposal_llm_workers(client, batch_count=30) == 10
    finally:
        client.close()


def test_adaptive_spec_scales_llm_max_inflight_across_all_active_profiles(tmp_path, monkeypatch):
    from zscope.orchestration import adaptive_spec

    doc = _base_doc(
        {
            "default": {
                "base_urls": ["http://val.invalid/v1"],
                "models": ["v1"],
                "api_key": "kv",
            },
            "modeling_pool": {
                "providers": [
                    {
                        "base_url": "http://mod-a.invalid/v1",
                        "api_keys": ["ka1", "ka2"],
                        "models": ["m1", "m2"],
                    },
                    {
                        "base_url": "http://mod-b.invalid/v1",
                        "api_keys": ["kb1", "kb2"],
                        "models": ["m3"],
                    },
                ]
            },
        },
        scan={"preset": "fast", "llm_profiles": {"modeling": "modeling_pool", "validation": "default"}},
    )
    path = _write_yaml(tmp_path, doc)
    limits = {"cpu_count": 4, "available_memory_bytes": 16 << 30, "task_memory_budget_bytes": 12 << 30}
    monkeypatch.setattr(adaptive_spec, "resource_limits", lambda: limits)
    cfg = ConfigLoader.load(str(path), read_only=True)
    spec = adaptive_spec.AdaptiveSpecPlanner().plan(cfg)
    # modeling_pool has 4 slots -> 16 * 4 = 64 (previously only looked at validation's 1 slot = 16).
    assert spec.workers["llm_max_inflight"] == 64


def test_review_memory_and_wiki_compiler_honor_role_profiles_and_actual_model(tmp_path):
    from zscope.cli.review_memory import _llm_client
    from zscope.wiki.compiler.llm_compiler import LLMWikiCompilerProvider

    doc = _base_doc(
        {
            "default": {"base_urls": ["http://def.invalid/v1"], "models": ["d1"], "api_key": "kd"},
            "mem_role": {
                "providers": [
                    {
                        "base_url": "http://mem.invalid/v1",
                        "api_keys": ["km1", "km2"],
                        "models": ["mm1", "mm2"],
                    }
                ]
            },
        },
        scan={"preset": "fast", "llm_profiles": {"review_memory": "mem_role"}},
    )
    cfg = ConfigLoader.load(str(_write_yaml(tmp_path, doc)), read_only=True)
    client = _llm_client(cfg)
    try:
        assert client.llm_ref == "mem_role"
        assert client.models == ["mm1", "mm2"]
        assert client.adaptive_start is True
        assert client.total_endpoint_capacity() >= 16
    finally:
        client.close()

    # Wiki compiler metadata records actual provider_model rather than always models[0].
    from zscope.wiki.compiler.workset import build_ingest_workset, split_workset_by_document
    from zscope.wiki.source_index import SourceIndex
    from zscope.wiki.source_manifest import build_source_manifest

    class _SwitchingLLM:
        supports_structured_output = False
        models = ["primary-model", "switched-model"]

        def run_conversation_with_tools(self, messages, **kwargs):
            validation = kwargs["terminal_tool_handler"]({"constraint_proposals": []})
            return {
                "terminal_tool_valid": validation["valid"],
                "terminal_tool_payload": validation.get("payload"),
                "provider_model": "switched-model",
            }

    src_root = Path(__file__).parent / "fixtures" / "wiki_project"
    manifest = build_source_manifest(
        src_root,
        project_id="p",
        created_at="2026-01-01T00:00:00Z",
    )
    index = SourceIndex(tmp_path / "source.db")
    index.rebuild(src_root, manifest=manifest)
    workset = split_workset_by_document(build_ingest_workset(manifest, source_index=index))[0]
    changeset = LLMWikiCompilerProvider(_SwitchingLLM())(workset)
    assert changeset["compiler"]["model"] == "switched-model"


def test_pdf_vision_ocr_runs_concurrently_and_preserves_page_order(monkeypatch):
    from zscope.wiki.ingestion import converters

    class _FakePage:
        images = {"img0": object()}

        def extract_text(self):
            return ""

    class _FakePdfReader:
        def __init__(self, _stream):
            self.pages = [_FakePage(), _FakePage(), _FakePage()]

    import pypdf

    monkeypatch.setattr(pypdf, "PdfReader", _FakePdfReader)
    monkeypatch.setattr(converters, "_render_page", lambda _raw, idx: f"png-{idx}".encode("ascii"))

    barrier = threading.Barrier(3)

    class _ConcurrentVisionClient:
        def total_endpoint_capacity(self):
            return 4

        def chat_completion(self, messages, **_kwargs):
            url = messages[0]["content"][1]["image_url"]["url"]
            barrier.wait(timeout=5)
            # Decode png index from base64 payload so we can verify exact page order.
            import base64

            raw = base64.b64decode(url.split(",", 1)[1]).decode("ascii")
            return {
                "model": f"vision-{raw}",
                "choices": [{"message": {"content": f"text-for-{raw}"}}],
            }

    conversion = converters._pdf(b"%PDF-fake", _ConcurrentVisionClient(), max_pages=10)
    assert conversion.vision_transcribed_pages == [1, 2, 3]
    pos0 = conversion.text.index("text-for-png-0")
    pos1 = conversion.text.index("text-for-png-1")
    pos2 = conversion.text.index("text-for-png-2")
    assert pos0 < pos1 < pos2
