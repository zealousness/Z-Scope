import json
import os
import subprocess
import sys
import threading
from contextlib import contextmanager
from pathlib import Path
from urllib.request import Request, urlopen

import pytest
import yaml

from zscope.cli.serve import AssistantServer
from zscope.config.config import ConfigLoader
from zscope.config.project_semantics import require_project_semantics_ready
from zscope.mcp.assistant import AssistantProvider
from zscope.web.projects import ProjectLibrary


def test_same_listener_from_empty_workspace(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    provider = AssistantProvider()
    with AssistantServer(("127.0.0.1", 0), provider, endpoint="/assistant") as server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            base = "http://127.0.0.1:" + str(server.server_port)
            request = Request(
                base + "/assistant",
                data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}).encode(),
            )
            hello = json.load(urlopen(request))["result"]
            assert hello["capabilities"]["tools"] == {}
            for tool in ("projects.overview", "onboard.inspect", "jobs.list", "scan.status"):
                assert "zscope." + tool in hello["instructions"]
            assert provider._library is None
            assert b"<html" in urlopen(base + "/").read().lower()
            assert json.load(urlopen(base + "/api/projects"))["projects"] == []
        finally:
            server.shutdown()
            thread.join()


def test_assistant_discovery_guides_new_and_returning_clients():
    provider = AssistantProvider()
    tools = {item["name"]: item for item in provider.list_tools()}
    for name, item in tools.items():
        fallback = name.removeprefix("zscope.").replace(".", " ").replace("_", " ")
        assert item["description"] and item["description"] != fallback, name
    assert tools["zscope.projects.overview"]["inputSchema"]["required"] == ["path"]
    assert "readiness" in tools["zscope.onboard.inspect"]["description"]
    assert "job_id" in tools["zscope.jobs.list"]["description"]
    assert "report_available" in tools["zscope.findings.list"]["description"]
    assert "next_offset" in tools["zscope.wiki.search"]["description"]
    assert "auto_promoted" in tools["zscope.semantics.review"]["description"]
    assert "prevalidation_plan" in tools["zscope.scan.status"]["description"]
    assert "snapshot_sync_pending" in tools["zscope.findings.feedback"]["description"]
    assert "worker_caps" in tools["zscope.scan.plan"]["description"]
    for key in ("include_schema", "include_reference"):
        assert tools["zscope.config.get"]["inputSchema"]["properties"][key]["default"] is False
    prompt = provider.get_prompt("zscope.guided_setup_and_scan")["messages"][0]["content"]["text"]
    for cue in ("zscope.projects.overview", "zscope.jobs.list", "report_available", "include_schema",
                "next_offset", "auto_promoted", "prevalidation_plan", "snapshot_sync_pending"):
        assert cue in prompt
    assert provider._library is None


@contextmanager
def _assistant_session(registry):
    def call(tool, **args):
        request = Request(
            f"http://127.0.0.1:{server.server_port}/mcp",
            data=json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "zscope." + tool, "arguments": args},
                }
            ).encode(),
        )
        with urlopen(request, timeout=10) as response:
            body = json.load(response)
        if "error" in body:
            raise ValueError(body["error"]["message"])
        result = body["result"]
        assert not result["isError"], result
        assert result["structuredContent"] == json.loads(result["content"][0]["text"])
        return result["structuredContent"]

    provider = AssistantProvider(ProjectLibrary(registry))
    with AssistantServer(("127.0.0.1", 0), provider) as server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield call
        finally:
            server.shutdown()
            thread.join()


def test_http_assistant_opens_a_fresh_project_and_recovers_it_later(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    for key in ("Z_SCOPE_API_KEY", "Z_SCOPE_LLM_MODEL", "Z_SCOPE_LLM_BASE_URL"):
        monkeypatch.delenv(key, raising=False)
    root = tmp_path / "project"
    root.mkdir()
    (root / "CMakeLists.txt").touch()
    (root / "main.cpp").write_text("int main() {}\n", encoding="utf-8")
    registry = tmp_path / "projects.json"

    with _assistant_session(registry) as call:
        with pytest.raises(ValueError, match="projects.overview"):
            call("projects.open", path=str(root))
        overview = call("projects.overview", path=str(root))
        assert overview["build_files"] == ["CMakeLists.txt"]
        created = call("projects.create", directory=str(root), language=overview["suggested_language"])
        project_id = created["project"]["project_id"]
        result = call("onboard.inspect", project_id=project_id)
        assert {
            "Z_SCOPE_LLM_MODEL",
            "compile_commands_missing",
            "project_semantics_not_ready",
        } <= set(result["readiness"]["missing_required"])

    with _assistant_session(registry) as call:
        (saved,) = call("projects.list")["projects"]
        assert saved["project_id"] == project_id
        history = call("jobs.list", project_id=saved["project_id"])
        assert history["data"]["jobs"] == []
        page = call("findings.list", project_id=saved["project_id"])
        assert not page["report_available"] and page["report_status"] == "missing"


def test_http_assistant_finds_and_explains_failed_job_after_restart(tmp_path, monkeypatch):
    from test_scan_schedules import real_service

    monkeypatch.setenv("HOME", str(tmp_path))
    registry = tmp_path / "registry.json"
    _, engine, _ = real_service(tmp_path)
    with _assistant_session(registry) as call:
        call("projects.open", path=str(tmp_path))
        job = engine.start(request_id="offline-job").payload["job"]
        engine._locate_store().update_job(
            job["job_id"],
            expected_revision=job["revision"],
            updates={"status": "failed", "error_code": "working_directory_missing"},
        )

    with _assistant_session(registry) as call:
        (project,) = call("projects.list")["projects"]
        project_id = project["project_id"]
        page = call("jobs.list", project_id=project_id, status="failed")
        (row,) = page["data"]["jobs"]
        assert row["job_id"] == job["job_id"]
        status = call("scan.status", project_id=project_id, job_id=row["job_id"])
        assert status["diagnosis"]["summary"] == row["failure_reason"]
        assert status["diagnosis"]["next_tool"] == "zscope.scan.events"
        assert "工作目录" in status["diagnosis"]["next_step"]


@pytest.mark.parametrize(
    "default,override,expected", [(None, None, 16), (1, None, 1), (1, 3, 3), (4, 1, 1)]
)
def test_fast_static_limit_in_preparation_plan_and_runtime(tmp_path, monkeypatch, default, override, expected):
    from zscope.config.v3_preparation import prepare_saved_config
    from zscope.orchestration.adaptive_spec import AdaptiveSpecPlanner
    from zscope.retrieval.indexing_runtime import admitted_fast_static_workers

    monkeypatch.setenv("HOME", str(tmp_path))
    root = tmp_path / "project"
    root.mkdir()
    provider = AssistantProvider(ProjectLibrary(tmp_path / "projects.json"))
    limits = {"available_memory_bytes": 32 * 1024**3, "memory_limit_bytes": 64 * 1024**3,
              "cpu_count": 32, "task_memory_budget_bytes": 24 * 1024**3}
    monkeypatch.setattr("zscope.orchestration.adaptive_spec.resource_limits", lambda: limits)
    try:
        project = provider.library.create({
            "directory": str(root), "language": "c_cpp", "model": "offline",
            "base_url": "http://127.0.0.1:1/v1", "api_key": "synthetic",
        })["project"]
        path = root / "zscope.yaml"
        doc = yaml.safe_load(path.read_text())
        doc["execution"] = {"max_workers": default} if default else {}
        doc["concurrency"] = ({"fast_static_workers": override, "wiki_compiler_workers": override}
                              if override else {})
        path.write_text(yaml.safe_dump(doc))
        policy = prepare_saved_config(str(path))["version3"]["fast_static"]
        assert policy["max_workers"] == expected
        assert policy["automatic"] == (default is None and override is None)
        plan = provider.call_tool("scan.plan", {"project_id": project["project_id"]})
        assert plan["worker_caps"]["fast_static_workers"] == expected
        assert plan["workers"]["fast_static_workers"] == expected
        assert plan["thresholds"]["fast_static_min_builds"] == policy["min_builds"] == 8
        assert plan["prevalidation_plan_limits"] == {"raw_bytes": 4 * 1024**3, "compressed_bytes": 1024**3}
        config = ConfigLoader.load(str(path), read_only=True)
        assert config.concurrency.wiki_compiler_workers == (override or default or 4)
        AdaptiveSpecPlanner().apply(config)
        requested = config.concurrency.fast_static_workers
        assert requested == (override or default)
        assert [admitted_fast_static_workers(n, requested, limits=limits) for n in (7, 8, 64)] == [
            1, min(expected, 8), expected,
        ]
    finally:
        provider.close()


def test_two_projects_configure_skip_and_detached_load(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    provider = AssistantProvider(ProjectLibrary(tmp_path / "projects.json"))
    for name in ("first", "second"):
        root = tmp_path / name
        root.mkdir()
        (root / "api.h").write_text(name)
        (root / "compile_commands.json").write_text("[]")
        project_id = provider.call_tool(
            "zscope.projects.create", {"directory": str(root), "language": "c_cpp"}
        )["project"]["project_id"]

        def call(tool, **params):
            return provider.call_tool("zscope." + tool, {"project_id": project_id, **params})

        assert set(call("onboard.inspect")["readiness"]) == {
            "missing_required",
            "ambiguous_choices",
            "suggested_questions",
            "next_actions",
        }
        path = root / "zscope.yaml"
        result = call(
            "llm.configure",
            profiles={
                "default": {
                    "models": ["small", "large"],
                    "base_urls": ["http://localhost:1/v1"],
                    "api_key": "secret-" + name,
                }
            },
        )
        assert Path(result["env_path"]).stat().st_mode & 0o077 == 0
        assert name not in yaml.safe_load(path.read_text())["llms"]["default"]["api_key"]
        command = [
            sys.executable,
            "-c",
            "from zscope.config.config import ConfigLoader; import sys; print(ConfigLoader.load(sys.argv[1], read_only=True).llm.api_key)",
            str(path),
        ]
        assert subprocess.check_output(command, text=True).strip() == "secret-" + name
        assert call("entries.preview_patterns", patterns=["*.h"])["patterns"][0]["samples"] == [
            "api.h"
        ]
        assert call("workspace.read_files", paths=["api.h"])["files"][0]["text"] == name
        with pytest.raises(ValueError):
            call("workspace.read_files", paths=[".."])
        assert call("semantics.status")["stage"] == "undeclared"
        assert not call("semantics.skip", reason="unsure")["success"]
        assert (
            call("semantics.skip", reason="user_declined_discovery")["stage"]
            == "ready_builtin_only"
        )
        assert (
            require_project_semantics_ready(ConfigLoader.load(str(path), read_only=True)).mode
            == "builtin_only_skipped"
        )
        bad = call("config.apply", config={"config_version": 2})
        assert bad["success"] is False and bad["readiness"]["missing_required"]
        var = yaml.safe_load(path.read_text())["llms"]["default"]["api_key"][2:-1]
        with monkeypatch.context() as ctx:
            ctx.setenv(var, "override")
            assert ConfigLoader.load(str(path), read_only=True).llm.api_key == "override"
        with monkeypatch.context() as ctx:
            ctx.setenv("ZSCOPE_DISABLE_PROJECT_ENV", "1")
            with pytest.raises(ValueError, match="unset environment"):
                ConfigLoader.load(str(path), read_only=True)
    provider.close()


def test_pasted_env_and_measured_streaming_probe(tmp_path, monkeypatch):
    import time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Model(BaseHTTPRequestHandler):
        def do_POST(self):
            data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            assert self.headers["Authorization"] == "Bearer local-test-key"
            assert self.path == "/v1/chat/completions"
            assert data["max_tokens"] >= 128
            if data["model"] == "missing":
                self.send_response(404)
                self.end_headers()
                self.wfile.write(b"unknown model: " + b"x" * 500)
                return
            if data["model"] == "plain" and "response_format" in data:
                self.send_response(422)
                self.end_headers()
                return
            self.send_response(200)
            streaming = data.get("stream", False)
            self.send_header(
                "Content-Type", "text/event-stream" if streaming else "application/json"
            )
            self.end_headers()
            if streaming:
                chunk = {"choices": [{"delta": {"content": '{"ok":true}'}}]}
                if data["model"] == "thinking":
                    chunk = {"choices": [{"delta": {"reasoning_content": "working"}}]}
                self.wfile.write(b"data: " + json.dumps(chunk).encode() + b"\n\n")
                self.wfile.flush()
                time.sleep(0.08)
                self.wfile.write(b"data: [DONE]\n\n")
            else:
                self.wfile.write(b'{"choices":[{"message":{"content":"ok"}}]}')

    monkeypatch.setenv("HOME", str(tmp_path))
    server = ThreadingHTTPServer(("127.0.0.1", 0), Model)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        provider = AssistantProvider(ProjectLibrary(tmp_path / "registry"))
        pid = provider.call_tool(
            "zscope.projects.create", {"directory": str(tmp_path), "language": "java"}
        )["project"]["project_id"]
        params = {"project_id": pid}
        variables = {
            "Z_SCOPE_API_KEY": "local-test-key",
            "Z_SCOPE_LLM_MODEL": "stream",
            "Z_SCOPE_LLM_BASE_URL": f"http://127.0.0.1:{server.server_port}/v1",
        }
        monkeypatch.setenv("Z_SCOPE_API_KEY", "stale")
        pasted = "\n".join(f"export {k}='{v}'" for k, v in variables.items())
        provider.call_tool("zscope.llm.configure", {**params, "env": pasted})
        cfg = ConfigLoader.load(str(tmp_path / "zscope.yaml"), read_only=True)
        assert cfg.llm.api_key == variables["Z_SCOPE_API_KEY"]
        profile = {
            "api_key": "${Z_SCOPE_API_KEY}",
            "models": ["stream", "plain", "thinking", "missing"],
            "base_urls": "${Z_SCOPE_LLM_BASE_URL}/chat/completions",
            "max_tokens": 1024,
        }
        provider.call_tool(
            "zscope.llm.configure", {**params, "env": variables, "profiles": {"default": profile}}
        )
        assert not provider.library._contexts
        probes = provider.call_tool("zscope.config.probe_llm", params)["probes"]
        structured, plain, thinking, missing = probes
        assert (
            thinking["reachable"]
            and thinking["ttft_ms"] is not None
            and not thinking["supports_structured_output"]
        )
        assert missing["status"] == 404 and not missing["reachable"]
        assert (
            missing["error_detail"].startswith("unknown model:")
            and len(missing["error_detail"]) == 300
        )
        assert structured["reachable"] and structured["supports_structured_output"]
        assert 0 <= structured["ttft_ms"] < structured["latency_ms"]
        assert (
            plain["reachable"]
            and not plain["supports_structured_output"]
            and plain["ttft_ms"] is None
        )
        assert provider.call_tool("zscope.scan.plan", params)["llm_probes"] == probes
        probe_tool = next(t for t in provider.list_tools() if t["name"] == "zscope.config.probe_llm")
        assert probe_tool["inputSchema"]["properties"]["timeout_seconds"] == {
            "type": "number", "minimum": 3, "maximum": 600, "default": 60,
        }
        for timeout in (2, 601):
            with pytest.raises(ValueError, match="timeout_seconds"):
                provider.call_tool("config.probe_llm", {**params, "timeout_seconds": timeout})
        update = {**params, "profiles": {"default": {"models": "stream"}}}
        provider.call_tool("llm.configure", update)
        path = tmp_path / "zscope.yaml"
        assert yaml.safe_load(path.read_text())["llms"]["default"]["max_tokens"] == 1024
        provider.call_tool("config.probe_llm", {**params, "timeout_seconds": 3})
        from zscope.orchestration.adaptive_spec import AdaptiveSpecPlanner

        def effective():
            cfg = ConfigLoader.load(str(path), read_only=True)
            spec = AdaptiveSpecPlanner().apply(cfg)
            return cfg.llms["default"].supports_structured_output, spec.structured_output_profiles

        assert effective() == (True, ["default"])
        doc = yaml.safe_load(path.read_text())
        doc["llms"]["default"]["supports_structured_output"] = False
        path.write_text(yaml.safe_dump(doc))
        provider.call_tool("config.probe_llm", {**params, "timeout_seconds": 600})
        assert effective() == (False, [])
        assert "local-test-key" not in (tmp_path / "zscope.yaml").read_text()
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_explicit_skip_reaches_shared_launchers_and_saved_report(tmp_path, monkeypatch):
    from zscope.orchestration.jobs.models import JobError
    from zscope.orchestration.jobs.service import ScanJobService
    from zscope.reporting.json_io import read_report
    from zscope.orchestration.scan_request import ScanRequestService
    from zscope.orchestration.scan_session import ScanSessionRunner

    monkeypatch.setenv("HOME", str(tmp_path))
    provider = AssistantProvider(ProjectLibrary(tmp_path / "recent.json"))
    opened = provider.call_tool(
        "zscope.projects.create", {"directory": str(tmp_path), "language": "c_cpp"}
    )
    params = {"project_id": opened["project"]["project_id"]}
    provider.call_tool(
        "zscope.llm.configure",
        {
            **params,
            "profiles": {
                "default": {
                    "api_key": "fixture",
                    "base_urls": ["http://localhost:1/v1"],
                    "models": ["test"],
                }
            },
        },
    )
    path = tmp_path / "zscope.yaml"
    raw = yaml.safe_load(path.read_text())
    raw["scan"]["reproduction"] = "auto"
    raw["indexing"] = {"backend": "regex"}
    provider.call_tool("zscope.config.apply", {**params, "config": raw})
    assert provider.call_tool("scan.plan", params)["static_only"]
    monkeypatch.setenv("ZSCOPE_STATIC_JOB", "1")
    assert ConfigLoader.load(str(path), read_only=True).analysis.dynamic_reproduction_mode == "off"
    assert yaml.safe_load(path.read_text())["scan"]["reproduction"] == "auto"
    service = ScanJobService(path)
    with pytest.raises(JobError, match="原语|semantics"):
        service.require_semantics()
    provider.call_tool("zscope.semantics.skip", {**params, "reason": "user_declined_discovery"})
    service.require_semantics()
    prepared = provider.call_tool("zscope.config.prepare", params)
    assert prepared["preparation"]["version3"]["project_semantics"]["ready"]

    # Exercise Web launch up to the subprocess boundary without starting a second model session.
    class Launched(Exception):
        pass

    def launch(*args, **kwargs):
        raise Launched

    with pytest.raises(Launched):
        ScanRequestService(path, process_factory=launch).start()
    config = ConfigLoader.load(str(path), read_only=True)
    runner = ScanSessionRunner(config)
    monkeypatch.setattr(
        runner,
        "_plan_diff_impact_entries",
        lambda state: state.update(trivial_diff_only=True, diff_impact_result={"scope": "test"}),
    )
    result = runner.run()
    report = read_report(result.reports[0], strict=True)
    assert report["metadata"]["semantics_mode"] == "builtin_only_skipped"
    assert report["metadata"]["formal_qualified"] is False
    assert report["metadata"]["adaptive_spec"]["backend"] == "regex"


def test_probe_total_timeout_includes_streaming_heartbeats(tmp_path, monkeypatch):
    import time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class SlowModel(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            try:
                for _ in range(14):
                    self.wfile.write(b": heartbeat\n\n")
                    self.wfile.flush()
                    time.sleep(0.25)
                self.wfile.write(
                    b'data: {"choices":[{"delta":{"reasoning_content":"ok"}}]}\n\ndata: [DONE]\n\n'
                )
            except (BrokenPipeError, ConnectionResetError):
                pass

    monkeypatch.setenv("HOME", str(tmp_path))
    with ThreadingHTTPServer(("127.0.0.1", 0), SlowModel) as server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        provider = AssistantProvider(ProjectLibrary(tmp_path / "registry"))
        try:
            pid = provider.call_tool(
                "projects.create", {"directory": str(tmp_path), "language": "java"}
            )["project"]["project_id"]
            params = {"project_id": pid}
            provider.call_tool(
                "llm.configure",
                {
                    **params,
                    "profiles": {
                        "default": {
                            "models": "slow",
                            "base_urls": f"http://127.0.0.1:{server.server_port}",
                            "api_key": "fixture",
                        }
                    },
                },
            )
            short = provider.call_tool("config.probe_llm", {**params, "timeout_seconds": 3})[
                "probes"
            ][0]
            assert short["error"] == "Timeout" and not short["reachable"]
            normal = provider.call_tool("config.probe_llm", params)["probes"][0]
            assert normal["reachable"] and normal["ttft_ms"] >= 3000
        finally:
            provider.close()
            server.shutdown()
            thread.join()


def test_config_get_resources_and_incremental_patch_apply(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    provider = AssistantProvider(ProjectLibrary(tmp_path / "registry"))
    try:
        resources = {item["uri"] for item in provider.list_resources()}
        assert resources == {
            "zscope://config/schema",
            "zscope://config/reference/c_cpp",
            "zscope://config/reference/java",
        }
        schema_doc = json.loads(provider.read_resource("zscope://config/schema")["contents"][0]["text"])
        assert "interface_files" in (
            schema_doc["properties"]["project"]["properties"]["entry_discovery"]["properties"]
        )
        ref_cpp = provider.read_resource("zscope://config/reference/c_cpp")["contents"][0]["text"]
        assert "interface_files" in ref_cpp and "config_version: 3" in ref_cpp

        pid = provider.call_tool(
            "zscope.projects.create", {"directory": str(tmp_path), "language": "c_cpp"}
        )["project"]["project_id"]
        params = {"project_id": pid}
        provider.call_tool(
            "zscope.llm.configure",
            {
                **params,
                "profiles": {
                    "default": {
                        "base_urls": ["http://localhost:1/v1"],
                        "models": ["model-a"],
                        "api_key": "secret-token",
                    }
                },
            },
        )
        fetched = provider.call_tool(
            "zscope.config.get", {**params, "include_schema": True, "include_reference": True}
        )
        assert fetched["config_version"] == 3 and fetched["language"] == "c_cpp"
        assert fetched["config"]["llms"]["default"]["api_key"].startswith("${")
        assert "secret-token" not in json.dumps(fetched)
        assert "interface_files" in (
            fetched["schema"]["properties"]["project"]["properties"]["entry_discovery"]["properties"]
        )
        assert "compile_flags" in fetched["reference_yaml"]

        minimal = provider.call_tool(
            "zscope.config.get", {**params, "include_schema": False, "include_reference": False}
        )
        assert "schema" not in minimal and "reference_yaml" not in minimal
        assert provider.call_tool("zscope.config.get", params) == minimal
        assert minimal["config"] == fetched["config"]
        for flag, field in (("include_schema", "schema"), ("include_reference", "reference_yaml")):
            selected = provider.call_tool("zscope.config.get", {**params, flag: True})
            assert selected == {**minimal, field: fetched[field]}

        patched = provider.call_tool(
            "zscope.config.apply",
            {
                **params,
                "patch": {
                    "project": {
                        "entry_discovery": {"interface_files": ["include/*.h"]},
                        "exclude_paths": ["third_party"],
                    },
                    "scan": {"preset": "balanced"},
                    "execution": {"timezone": "Asia/Shanghai", "stop_at": "08:00"},
                    "llms": {"default": {"timeout": None}},
                },
            },
        )
        saved = patched["config"]
        assert saved["project"]["entry_discovery"]["interface_files"] == ["include/*.h"]
        assert saved["project"]["exclude_paths"] == ["third_party"]
        assert saved["project"]["wiki"]["mode"] == "active"
        assert saved["project"]["review_memory"]["mode"] == "active"
        assert saved["project"]["semantics_file"] == "zscope.semantics.yaml"
        assert saved["llms"]["default"]["api_key"].startswith("${")
        assert saved["llms"]["default"]["timeout"] is None
        assert saved["scan"]["preset"] == "balanced"
        assert saved["execution"] == {"timezone": "Asia/Shanghai", "stop_at": "08:00"}

        cleared = provider.call_tool(
            "zscope.config.apply",
            {**params, "patch": {"execution": {"stop_at": None, "timezone": None}}},
        )
        assert cleared["config"]["execution"] == {}
        assert cleared["config"]["llms"]["default"]["timeout"] is None

        bad = provider.call_tool(
            "zscope.config.apply",
            {**params, "patch": {"project": {"interface_headers": ["include/*.h"]}}},
        )
        assert bad["success"] is False
        assert "zscope.config.get" in bad["readiness"]["next_actions"]
        assert "include_schema=true" in bad["hint"]
        # Failed patch must leave the saved document untouched.
        assert yaml.safe_load((tmp_path / "zscope.yaml").read_text())["project"]["entry_discovery"][
            "interface_files"
        ] == ["include/*.h"]

        with pytest.raises(ValueError, match="either patch"):
            provider.call_tool("zscope.config.apply", params)
        with pytest.raises(ValueError, match="either patch"):
            provider.call_tool("zscope.config.apply", {**params, "config": saved, "patch": {}})
        with pytest.raises(ValueError, match="missing required: project_id"):
            provider.call_tool("zscope.llm.configure", {"profiles": {}})
        # Keep top-level tool schemas free of anyOf/oneOf so MCP clients render typed signatures.
        for tool in provider.list_tools():
            assert "anyOf" not in tool["inputSchema"] and "oneOf" not in tool["inputSchema"]
        diag_tool = next(t for t in provider.list_tools() if t["name"] == "zscope.build.diagnostics")
        assert diag_tool["inputSchema"]["properties"]["scan_depth"]["enum"] == [
            "fast",
            "balanced",
            "deep",
        ]
    finally:
        provider.close()
