"""Dashboard configuration regressions over local HTTP, without running scans."""

import os
from pathlib import Path
import subprocess

import pytest
import yaml

from test_web_projects import create, http, library
from zscope.orchestration.jobs.schedules import ScanScheduleService
from zscope.orchestration.jobs.service import ScanJobService
from zscope.web.scan_jobs_service import ScanJobsHttpService


pytestmark = pytest.mark.skipif(
    not os.environ.get("ZSCOPE_UI_PLAYWRIGHT_MODULE"), reason="Requires Linux Playwright"
)


@pytest.fixture
def editor(tmp_path, http, library, monkeypatch):
    root = tmp_path / "project"
    project = create(library, root)["project_id"]
    path = root / "zscope.yaml"
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    doc["project"]["wiki"] = {"mode": "off", "auto_maintain": False, "max_files": 23}
    doc["project"]["review_memory"] = {"mode": "off", "auto_fold_verified_matches": False}
    doc["concurrency"] = {"index_workers": 3}

    job_service = ScanJobService(path, spawn_owner=False)
    schedules = ScanScheduleService(path, engine=job_service, spawn_daemon=False)
    monkeypatch.setattr(ScanJobsHttpService, "_service", lambda self: job_service)
    monkeypatch.setattr(ScanJobsHttpService, "_schedules", lambda self: schedules)

    def run(scenario, *, host="127.0.0.1", language="c_cpp"):
        if language == "java":
            doc["project"]["language"] = "java"
            doc["project"].pop("semantics_file", None)
            doc["project"]["targets"][0].pop("compile_commands")
            doc["indexing"] = {
                "backend": "java_source",
                "java": {"structure_frontend": "builtin"},
                "tools": {"joern": {"port": 8123}},
            }
        else:
            doc["indexing"] = {
                "backend": "clang",
                "clang": {"frontend": "auto"},
                "svf": {"scope": "auto"},
                "tools": {"clangd": "clangd"},
                "compile_flags": {"extra_flags": ["-DDEMO"]},
            }
            doc["concurrency"].update(svf_workers=1, hierarchical_workers=2, fast_static_workers=3)
        path.write_text(yaml.safe_dump(doc), encoding="utf-8")
        subprocess.run(
            [
                "node",
                "tests/fixtures/web_config_editor_ui.cjs",
                f"http://{host}:{http.port}/?project={project}",
                scenario,
            ],
            cwd=Path(__file__).resolve().parents[1],
            check=True,
            timeout=60,
        )
        return yaml.safe_load(path.read_text(encoding="utf-8"))

    try:
        yield run
    finally:
        library.close()


@pytest.mark.parametrize("host", ["127.0.0.1", "dashboard.test"])
def test_http_editor_and_request_ids(editor, host):
    saved = editor("ids", host=host, language="java")
    assert saved["project"]["targets"] == [{"id": "edited"}]
    assert saved["indexing"]["backend"] == "java_source"


@pytest.mark.parametrize("section", ["wiki", "review_memory"])
def test_enable_with_unsaved_config(editor, section):
    saved = editor(section)
    assert saved["scan"]["preset"] == "balanced"
    assert saved["project"][section]["mode"] == "active"
    if section == "wiki":
        assert saved["project"]["wiki"]["auto_maintain"] is True
        assert saved["project"]["wiki"]["max_files"] == 23
    else:
        assert saved["project"]["review_memory"]["extraction"] == "auto_extract"
        assert saved["project"]["review_memory"]["auto_fold_verified_matches"] is False


@pytest.mark.parametrize("language", ["c_cpp", "java"])
def test_switch_language_with_explicit_backend(editor, language):
    saved = editor("language", language=language)
    assert "indexing" not in saved
    assert saved["concurrency"] == {"index_workers": 3}
    if language == "c_cpp":
        assert saved["project"]["language"] == "java"
        assert "semantics_file" not in saved["project"]
        assert "compile_commands" not in saved["project"]["targets"][0]
        assert saved["scan"]["preset"] == "fast"
    else:
        assert saved["project"]["language"] == "c_cpp"
        assert saved["project"]["targets"][0]["compile_commands"] == "compile_commands.json"
