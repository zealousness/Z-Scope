import json
import os
import subprocess
import sys
import threading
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
            assert json.load(urlopen(request))["result"]["capabilities"]["tools"] == {}
            assert provider._library is None
            assert b"<html" in urlopen(base + "/").read().lower()
            assert json.load(urlopen(base + "/api/projects"))["projects"] == []
        finally:
            server.shutdown()
            thread.join()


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
        fetched = provider.call_tool("zscope.config.get", params)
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
        assert "hint" in bad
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
