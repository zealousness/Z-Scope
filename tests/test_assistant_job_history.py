"""Project-bound assistant history, using real stores with owner launch disabled."""

from copy import deepcopy
from pathlib import Path

import pytest

from test_scan_schedules import real_service
from zscope.mcp.assistant import AssistantProvider
from zscope.mcp.assistant_jobs import add_job_diagnosis
from zscope.mcp.jobs_adapter import McpJobsAdapter
from zscope.orchestration.jobs.models import JOB_STATUSES
from zscope.orchestration.jobs.service import ScanJobService
from zscope.web.projects import ProjectLibrary


@pytest.fixture
def assistant(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    library = ProjectLibrary(tmp_path / "registry")
    provider = AssistantProvider(library)
    try:
        yield provider
    finally:
        provider.close()


def _project(provider, root):
    root.mkdir()
    schedules, engine, _ = real_service(root)
    opened = provider.call_tool("projects.open", {"path": str(schedules.config_path)})
    return opened["project"]["project_id"], engine


def _failed_job(engine):
    job = engine.start(request_id="failed", maintain=True).payload["job"]
    store = engine._locate_store()
    log = store.db_path.parent / job["job_id"] / job["run_id"] / "scanner.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text("out of memory\n" + "x" * 128 + "\nmain.c:2: fatal error: a.h not found\n")
    return store.update_job(
        job["job_id"],
        expected_revision=job["revision"],
        updates={
            "status": "failed",
            "phase": None,
            "error_code": "scan_failed",
            "error_message": "scanner exited with code 2",
            "artifacts_json": [{"kind": "scanner_log", "path": str(log)}],
        },
    )


def test_history_uses_selected_store_without_loading_llms(assistant, tmp_path, monkeypatch):
    project_id, engine = _project(assistant, tmp_path / "first")
    failed = _failed_job(engine)
    active = engine.start(request_id="active").payload["job"]
    other_id, _ = _project(assistant, tmp_path / "second")
    engine.config_path.write_text("config_version: 3\n")
    monkeypatch.setattr(
        "zscope.mcp.assistant._read_job_log_tail", lambda *_: pytest.fail("log read")
    )

    def history(**args):
        response = assistant.call_tool("zscope.jobs.list", {"project_id": project_id, **args})
        assert response["success"]
        return response["data"]

    page = history(limit=1)
    assert page["total"] == page["filtered_total"] == 2
    assert page["has_more"] and page["next_offset"] == 1
    assert [row["job_id"] for row in page["jobs"]] == [active["job_id"]]
    assert "failure_reason" not in page["jobs"][0]
    second = history(offset=page["next_offset"], limit=1)
    assert not second["has_more"] and second["next_offset"] is None
    filtered = history(status="failed", limit=1)
    assert filtered["filtered_total"] == 1 and filtered["total"] == 2
    assert filtered["latest_job_id"] == active["job_id"]
    assert filtered["capabilities"]["create"] is False
    assert filtered["jobs"] == second["jobs"]
    (row,) = filtered["jobs"]
    for key in ("job_id", "run_id", "revision", "phase", "status", "created_at", "updated_at"):
        assert row[key] == failed[key]
    assert row["scan_mode"] == "maintain" and row["error_code"] == "scan_failed"
    assert "退出码为 2" in row["failure_reason"]
    assert not row["report_available"]
    assert not {"artifacts", "log_tail", "questions", "owner"} & row.keys()
    assert history(status="failed", offset=1)["jobs"] == []
    empty = assistant.call_tool("jobs.list", {"project_id": other_id})["data"]
    assert empty["jobs"] == [] and empty["limit"] == 20 and empty["offset"] == 0
    with pytest.raises(ValueError):
        assistant.call_tool("jobs.list", {"project_id": "missing"})


def test_history_reconciles_active_jobs_without_loading_details(assistant, tmp_path, monkeypatch):
    project_id, engine = _project(assistant, tmp_path / "project")
    failed = _failed_job(engine)
    active = engine.start(request_id="active").payload["job"]
    store = engine._locate_store()
    store.update_job(
        active["job_id"],
        expected_revision=active["revision"],
        updates={"owner_pid": 2**30, "status": "running"},
    )
    is_file = Path.is_file

    def check_path(path):
        assert path.name != "scanner.log", "history checked a scanner artifact"
        return is_file(path)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "is_file", check_path)
        patch.setattr(ScanJobService, "validation_snapshot", lambda *_: pytest.fail("snapshot"))
        patch.setattr(ScanJobService, "_owner_state", lambda *_: pytest.fail("owner details"))
        result = assistant.call_tool("jobs.list", {"project_id": project_id, "limit": 1})
    assert result["success"], result
    data = result["data"]
    assert data["capabilities"]["create"] and data["has_more"]
    assert data["jobs"][0]["status"] == "lost"
    assert data["jobs"][0]["error_code"] == "owner_lost"
    assert store.get_job(active["job_id"])["status"] == "lost"

    adapter = McpJobsAdapter(engine.config_path)
    assert adapter.list({"compact": True})["code"] == "invalid_request"
    first = adapter.list({})["data"]["jobs"][0]
    assert first["job_id"] == failed["job_id"]
    assert first["artifacts"][0]["status"] == "available"
    assert {"validation_progress", "owner", "progress", "coverage"} <= first.keys()


def test_history_contract_and_validation_before_store_access(assistant, tmp_path, monkeypatch):
    project_id, _ = _project(assistant, tmp_path / "project")
    tool = next(t for t in assistant.list_tools() if t["name"] == "zscope.jobs.list")
    schema = tool["inputSchema"]
    assert schema["required"] == ["project_id"]
    assert schema["properties"]["status"]["enum"] == list(JOB_STATUSES)
    assert schema["properties"]["offset"]["type"] == "integer"
    monkeypatch.setattr(
        McpJobsAdapter, "list_summaries", lambda *_: pytest.fail("queried job history")
    )
    for key, value in (
        ("limit", 0),
        ("limit", 101),
        ("offset", -1),
        ("offset", False),
        ("status", "done"),
        ("status", None),
        ("path", "outside"),
    ):
        with pytest.raises(ValueError, match=key):
            assistant.call_tool("jobs.list", {"project_id": project_id, key: value})


def test_history_preserves_service_error(assistant, tmp_path, monkeypatch):
    project_id, _ = _project(assistant, tmp_path / "project")
    monkeypatch.setattr(McpJobsAdapter, "_engine", lambda _: None)
    response = assistant.call_tool("jobs.list", {"project_id": project_id})
    assert response["success"] is False and response["code"] == "unavailable"
    assert "data" not in response


def test_status_uses_only_requested_tail_and_preserves_service_data(assistant, tmp_path):
    project_id, engine = _project(assistant, tmp_path / "project")
    job = _failed_job(engine)
    args = {"project_id": project_id, "job_id": job["job_id"]}
    status = assistant.call_tool("scan.status", {**args, "log_tail_bytes": 64})
    assert status["success"] and status["data"] == engine.detail(job["job_id"]).payload
    assert "fatal error" in status["log_tail"] and "memory" not in status["log_tail"]
    diagnosis = status["diagnosis"]
    assert diagnosis["code"] == "scan_failed" and "退出码为 2" in diagnosis["summary"]
    assert diagnosis["next_tool"] == "zscope.build.diagnostics"
    assert diagnosis["log_hint"] and diagnosis["next_step"]
    no_log = assistant.call_tool("scan.status", {**args, "log_tail_bytes": 0})
    assert "log_tail" not in no_log and "log_hint" not in no_log["diagnosis"]
    assert no_log["diagnosis"]["next_tool"] == "zscope.scan.events"


@pytest.mark.parametrize(
    "tail, hint", [("MemoryError", "内存"), ("No space left on device", "磁盘")]
)
def test_resource_hints_do_not_echo_log_text_or_override_durable_error(tail, hint):
    job = {"status": "failed", "error": {"code": "scan_failed", "message": "scan stopped"}}
    result = {"success": True, "data": {"job": job}, "log_tail": f"{tail}: private message"}
    add_job_diagnosis(result)
    diagnosis = result["diagnosis"]
    assert hint in diagnosis["log_hint"] and "private message" not in str(diagnosis)
    assert diagnosis["summary"] == "scan stopped"
    assert diagnosis["next_tool"] == "zscope.scan.events"


@pytest.mark.parametrize(
    "status, code, next_tool",
    [
        ("failed", "scanner_spawn_failed", "zscope.scan.events"),
        ("lost", "owner_lost", "zscope.scan.events"),
        ("partial", "stop_window_reached", "zscope.schedules.list"),
        ("partial", "scan_incomplete", "zscope.scan.result"),
        ("failed", "other", "zscope.scan.events"),
        ("failed", None, "zscope.scan.events"),
    ],
)
def test_diagnosis_for_terminal_problems(status, code, next_tool):
    job = {
        "status": status,
        "error": {"code": code, "message": "details\n" * 100} if code else None,
        "report": {"available": status == "partial"},
    }
    result = {"success": True, "data": {"job": job}}
    original = deepcopy(result)
    add_job_diagnosis(result)
    diagnosis = result.pop("diagnosis")
    assert result == original
    assert diagnosis["code"] == code
    assert 0 < len(diagnosis["summary"]) <= 200 and "\n" not in diagnosis["summary"]
    assert diagnosis["next_tool"] == next_tool and diagnosis["next_step"]


@pytest.mark.parametrize("status", ["queued", "running", "stopping", "cancelled", "completed"])
def test_no_failure_inferred_from_unrelated_log_lines(status):
    result = {"success": True, "data": {"job": {"status": status}}, "log_tail": "out of memory"}
    add_job_diagnosis(result)
    assert "diagnosis" not in result
