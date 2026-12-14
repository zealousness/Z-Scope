"""The assistant can inspect an unregistered tree and an unconfigured project offline."""

import json
from pathlib import Path

import pytest
import yaml

from zscope.config.v3_preparation import prepare_saved_config
from zscope.mcp import assistant_onboarding as onboarding
from zscope.mcp.assistant import AssistantProvider
from zscope.web.projects import ProjectLibrary


@pytest.fixture
def provider(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    for name in ("Z_SCOPE_LLM_BASE_URL", "Z_SCOPE_API_KEY", "Z_SCOPE_LLM_MODEL"):
        monkeypatch.delenv(name, raising=False)
    assistant = AssistantProvider(ProjectLibrary(tmp_path / "projects.json"))
    try:
        yield assistant
    finally:
        assistant.close()


def test_overview_samples_names_without_registering_or_opening_files(tmp_path, provider):
    project = tmp_path / "source"
    (project / "build").mkdir(parents=True)
    (project / "CMakeLists.txt").touch()
    (project / "build/compile_commands.json").touch()
    (project / "api.hpp").write_text("must not be read")
    (project / "zscope.yaml").write_text("invalid: [")
    (project / "other.yml").touch()
    (project / ".git").mkdir()
    (project / ".git/ignored.java").touch()
    (tmp_path / "foreign.java").touch()
    (project / "link").symlink_to(tmp_path)
    (project / "link.java").symlink_to(tmp_path / "foreign.java")
    result = provider.call_tool("zscope.projects.overview", {"path": str(project)})
    assert result["path"] == str(project)
    assert result["suggested_language"] == "c_cpp"
    assert result["source_samples"] == {"c_cpp": ["api.hpp"], "java": []}
    assert result["build_files"] == ["CMakeLists.txt", "build/compile_commands.json"]
    assert result["compile_commands"] == ["build/compile_commands.json"]
    assert result["yaml_files"] == ["zscope.yaml", "other.yml"]
    assert result["next_actions"] == ["zscope.projects.open"]
    assert not result["truncated"]
    assert not (tmp_path / "projects.json").exists()
    assert not (project / ".zscope_snapshots").exists()
    assert "must not be read" not in json.dumps(result)


def test_overview_reports_ambiguous_and_unknown_language(tmp_path):
    def overview():
        return onboarding.project_overview(str(tmp_path))

    assert overview()["suggested_language"] is None
    (tmp_path / "src/main/java/org/example").mkdir(parents=True)
    (tmp_path / "src/main/java/org/example/App.java").touch()
    (tmp_path / "build.gradle.kts").touch()
    assert overview()["suggested_language"] == "java"
    (tmp_path / "my-config.yml").touch()
    assert "zscope.projects.open" in overview()["next_actions"]
    assert overview()["names_only"]
    (tmp_path / "native.cc").touch()
    result = overview()
    assert result["languages"] == ["c_cpp", "java"]
    assert result["suggested_language"] is None
    assert result["suggested_questions"]
    with pytest.raises(ValueError, match="绝对路径"):
        onboarding.project_overview(".")
    with pytest.raises(ValueError, match="目录"):
        onboarding.project_overview(str(tmp_path / "native.cc"))


def test_overview_stops_at_budget(tmp_path, monkeypatch):
    monkeypatch.setattr(onboarding, "_MAX_ENTRIES", 7)
    for index in range(15):
        (tmp_path / f"{index}.cpp").touch()
    result = onboarding.project_overview(str(tmp_path))
    assert result["truncated"]
    assert result["entries_examined"] == 7
    assert len(result["source_samples"]["c_cpp"]) == 5


def _create(provider, root: Path, language: str):
    result = provider.call_tool(
        "zscope.projects.create", {"directory": str(root), "language": language}
    )
    return {"project_id": result["project"]["project_id"]}


def test_inspect_unset_models_keeps_database_and_semantics_checks(tmp_path, provider, monkeypatch):
    args = _create(provider, tmp_path, "c_cpp")
    path = tmp_path / "zscope.yaml"
    before = path.read_bytes()
    monkeypatch.setenv("Z_SCOPE_API_KEY", "dummy-not-returned")
    result = provider.call_tool("zscope.onboard.inspect", args)
    assert set(result["readiness"]["missing_required"]) == {
        "Z_SCOPE_LLM_BASE_URL",
        "Z_SCOPE_LLM_MODEL",
        "compile_commands_missing",
        "project_semantics_not_ready",
    }
    assert set(result["checks"]["unresolved_environment"]) == {
        "llms.default.base_urls[0]",
        "llms.default.models[0]",
    }
    assert result["checks"]["human_decisions"]
    assert "zscope.build.preflight" in result["checks"]["not_run"]
    assert result["config"]["llms"]["default"]["api_key"] == "${Z_SCOPE_API_KEY}"
    assert "dummy-not-returned" not in json.dumps(result)
    prepared = result["preparation"]
    assert prepared["build"]["status"] == "missing"
    assert not prepared["models"][0]["connection_checked"]
    assert not prepared["models"][0]["configured"]
    assert not prepared["version3"]["start_capability"]["startable"]
    assert path.read_bytes() == before
    assert not (tmp_path / ".zscope_snapshots").exists()
    with pytest.raises(ValueError, match="unset environment"):
        prepare_saved_config(str(path))


def test_inspect_java_never_reports_native_gaps_and_matches_preparer(
    tmp_path, provider, monkeypatch
):
    args = _create(provider, tmp_path, "java")
    result = provider.call_tool("zscope.onboard.inspect", args)
    assert not result["preparation"]["version3"]["start_capability"]["startable"]
    assert "zscope.build.preflight" not in result["checks"]["not_run"]
    assert not result["checks"]["human_decisions"]
    assert set(result["readiness"]["missing_required"]) == {
        "Z_SCOPE_LLM_BASE_URL",
        "Z_SCOPE_API_KEY",
        "Z_SCOPE_LLM_MODEL",
    }
    monkeypatch.setenv("Z_SCOPE_API_KEY", "dummy")
    monkeypatch.setenv("Z_SCOPE_LLM_BASE_URL", "http://dummy.invalid/v1")
    monkeypatch.setenv("Z_SCOPE_LLM_MODEL", "test")
    result = provider.call_tool("zscope.config.prepare", args)
    assert result["preparation"] == prepare_saved_config(str(tmp_path / "zscope.yaml"))
    assert result["preparation"]["version3"]["start_capability"]["startable"]
    assert "zscope.config.probe_llm" in result["checks"]["not_run"]
    assert result["readiness"]["missing_required"] == []


def test_inspect_preserves_target_specific_diagnostics_and_does_not_guess_paths(tmp_path, provider):
    args = _create(provider, tmp_path, "c_cpp")
    path = tmp_path / "zscope.yaml"
    config = yaml.safe_load(path.read_text())
    config["project"]["targets"].append({"id": "alt", "compile_commands": "commands.json"})
    (tmp_path / "commands.json").write_text("[]")
    result = provider.call_tool("zscope.config.apply", {**args, "config": config})
    assert result["readiness"]["ambiguous_choices"] == ["multi_target_execution_unwired"]
    assert [(m["target_id"], m["code"]) for m in result["checks"]["warnings"]] == [
        ("main", "compile_commands_missing"),
        ("alt", "compile_commands_incomplete"),
    ]
    config["project"]["targets"][0]["compile_commands"] = "${ZSCOPE_TEST_DB_PATH}"
    path.write_text(yaml.safe_dump(config))
    result = provider.call_tool("zscope.onboard.inspect", args)
    assert "ZSCOPE_TEST_DB_PATH" in result["readiness"]["missing_required"]
    assert "compile_commands_missing" not in result["readiness"]["missing_required"]
    assert "zscope.onboard.inspect" in result["readiness"]["next_actions"]
