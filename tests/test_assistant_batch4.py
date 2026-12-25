import json
from pathlib import Path

import pytest
import yaml

from test_scan_schedules import real_service
from zscope.mcp.assistant import AssistantProvider
from zscope.mcp.jobs_adapter import McpJobsAdapter
from zscope.orchestration.build_preflight import BuildPreflightService
from zscope.web.projects import ProjectLibrary


@pytest.fixture
def assistant(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    schedules, engine, _ = real_service(tmp_path)
    library = ProjectLibrary(tmp_path / "registry")
    provider = AssistantProvider(library)
    pid = library.open(str(schedules.config_path))["project"]["project_id"]

    def call(name, **kw):
        return provider.call_tool(name, {"project_id": pid, **kw})

    yield call, library, pid, engine
    provider.close()


@pytest.mark.parametrize(
    "options",
    [
        {"maintain": True},
        {"diff_base": "release", "diff_paths": ["src/a.c", "module"]},
        {"diff_base": "HEAD", "diff_head": "WORKTREE", "diff_paths": ["src/a.c"]},
    ],
)
def test_persistent_scan_options(assistant, tmp_path, monkeypatch, options):
    call, library, pid, engine = assistant
    engine.static_only = True
    monkeypatch.setattr(McpJobsAdapter, "_engine", lambda self: engine)

    def unexpected(*args, **kw):
        pytest.fail("an immediate job launched a second deep build")

    monkeypatch.setattr(BuildPreflightService, "launch", unexpected)
    mode = "maintain" if "maintain" in options else "diff"
    assert call("scan.plan", **options)["scan_mode"] == mode
    started = call("scan.run", request_id="start", **options)
    assert started["success"], started
    job = started["data"]["job"]
    assert call("scan.status", job_id=job["job_id"])["data"]["job"]["scan_mode"] == mode
    launch = next(tmp_path.rglob("launch.json"))
    data = json.loads(launch.read_bytes())
    assert data["static_only"]
    expected = (
        ["--maintain"]
        if mode == "maintain"
        else [
            "--diff-base",
            options["diff_base"],
            "--diff-head",
            options.get("diff_head", "HEAD"),
            *[part for path in options.get("diff_paths", []) for part in ("--diff-path", path)],
        ]
    )
    assert data["argv"][-len(expected) :] == expected
    again = call("scan.run", request_id="start", **options)
    assert again["data"]["job"]["run_id"] == job["run_id"]
    conflict = call("scan.run", request_id="start", diff_base="another")
    assert not conflict["success"] and conflict["status_code"] == 409
    store = engine._locate_store()
    failed = store.update_job(
        job["job_id"], expected_revision=job["revision"], updates={"status": "failed"}
    )
    resumed = call(
        "scan.resume", job_id=job["job_id"], base_revision=failed["revision"], request_id="resume"
    )
    assert resumed["success"] and resumed["data"]["job"]["scan_mode"] == mode
    launches = list(tmp_path.rglob("launch.json"))
    assert len(launches) == 2 and all(
        json.loads(p.read_bytes())["argv"][-len(expected) :] == expected for p in launches
    )


def test_direct_diff_or_maintain_does_not_force_static_only(tmp_path):
    _, engine, _ = real_service(tmp_path)
    assert not engine.static_only
    response = engine.start(request_id="direct-maintain", scan_depth=None, maintain=True)
    assert response.status_code == 202, response.payload
    launch = next(tmp_path.rglob("launch.json"))
    data = json.loads(launch.read_bytes())
    assert not data.get("static_only")
    assert data["argv"][-1:] == ["--maintain"]


@pytest.mark.parametrize(
    "bad",
    [
        {"diff_paths": ["x"]},
        {"diff_base": "ref", "maintain": True},
        {"diff_head": "HEAD"},
        {"diff_base": "ref", "diff_paths": "../x"},
        {"diff_base": "ref", "diff_paths": ["../x"]},
        {"maintain": None},
        {"diff_base": "--not-a-ref"},
    ],
)
def test_invalid_scan_options_rejected_before_launch(assistant, bad):
    *_, engine = assistant
    data = McpJobsAdapter(engine.config_path, service=engine).start({"request_id": "bad", **bad})
    assert not data["success"] and data["code"] == "invalid_request"
    assert not list(engine.config_path.parent.rglob("launch.json"))


def test_preview_respects_filters_and_file_decoding(assistant, tmp_path):
    call, *_ = assistant
    path = tmp_path / "zscope.yaml"
    doc = yaml.safe_load(path.read_text())
    doc["project"].update(include_paths=["src"], exclude_paths=["src/vendor"])
    path.write_text(yaml.safe_dump(doc))
    for directory in ("src", "src/vendor", "src/.git", "src/.zscope_state", "outside"):
        (tmp_path / directory).mkdir(exist_ok=True)
        (tmp_path / directory / "api.h").write_bytes(b"/* \xff */")
    assert call("entries.preview_patterns", patterns=["*.h"])["patterns"][0]["samples"] == [
        "src/api.h"
    ]
    assert "\ufffd" in call("workspace.read_files", paths=["src/api.h"])["files"][0]["text"]
    for patterns in ("*.h", [1], [r"src\*.h"], ["^src"]):
        with pytest.raises(ValueError):
            call("entries.preview_patterns", patterns=patterns)


def test_paged_findings_and_shared_feedback_and_dispositions(assistant, tmp_path):
    call, library, pid, engine = assistant
    config = tmp_path / "zscope.yaml"
    doc = yaml.safe_load(config.read_text())
    doc["project"]["review_memory"] = {"mode": "archive"}
    config.write_text(yaml.safe_dump(doc))
    ctx = library.context(pid)
    issues = [
        {
            "id": f"item-{i}",
            "dedup_key": f"key-{i}",
            "severity": "high",
            "category": "ownership",
            "title": f"Finding {i}",
            "description": "Unreleased handle",
            "function": f"method{i}",
            "file": ("src/mod" if i < 4 else "src/mod-old") + f"/{i}.java",
            "line": 2,
            "validation_status": "needs_review",
            "validation_source": "validator",
        }
        for i in range(6)
    ]
    for issue in issues:
        path = tmp_path / issue["file"]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("class Module {\n  int field;\n}\n")
    report = {"issues": issues, "metadata": {"run_id": "r"}}
    ctx._report_feedback_service.save_report(report)
    final = ctx._report_feedback_service.snapshot_store.snapshot_dir / "fixture_final.json"
    final.parent.mkdir(exist_ok=True, parents=True)
    final.write_text(json.dumps(report))
    listing = call(
        "findings.list",
        path_prefix="src\\mod/",
        severity="HIGH",
        category="ownership",
        query="handle",
        limit=2,
    )
    assert listing["total"] == 6 and listing["filtered_total"] == 4 and listing["has_more"]
    assert listing["facets"]["severity"] == {"high": 4}
    assert not call("findings.list", path_prefix="src/mod", page=2, limit=2)["has_more"]
    for bad in ({"page": 0}, {"limit": 101}, {"view": "bad"}, {"path_prefix": "../"}):
        with pytest.raises(ValueError):
            call("findings.list", **bad)
    card = listing["findings"][0]
    assert card["file"] == "src/mod/0.java" and card["title"] == "Finding 0" and card["line"] == 2
    scope = {"issue_id": card["issue_id"], "report_id": listing["report_id"]}
    detail = call("findings.detail", **scope)
    assert "int field;" in detail["markdown"] and detail["review"]["validation_status"] == "needs_review"
    state = detail["disposition"]
    assert state["success"], state
    command = dict(
        **scope,
        base_revision=state["revision"],
        base_context_revision=state["context_revision"],
        action="followup",
        reason="Owner will inspect",
    )
    saved = call("findings.disposition", **command)
    assert saved["success"] and saved["revision"] == 1
    assert call("findings.disposition", **command)["revision"] == 1
    stale = call("findings.disposition", **{**command, "reason": "new note"})
    assert not stale["success"]
    entry = {**scope, "validation_status": "false_positive", "user_rebuttal": "Closed by caller"}
    for bad_items in (
        [],
        [entry] * 51,
        [{**entry, "report_id": "other"}],
        [entry, {**entry, "issue_id": "missing"}],
    ):
        with pytest.raises(ValueError):
            call("findings.feedback", items=bad_items)
    saved = call("findings.feedback", items=[entry])
    assert saved["review_memory"]["recorded"] and saved["review_memory"]["records"] == 1
    assert saved["db_persisted"] and saved["items"][0]["validation_source"] == "human"
    assert saved["items"][0]["validation_status"] == "rejected"
    assert json.loads(final.read_bytes())["issues"][0]["validation_source"] == "human"
    assert (
        ctx._report_feedback_service.load_report()["issues"][0]["validation_status"] == "rejected"
    )
    another = {
        **entry,
        "issue_id": listing["findings"][1]["issue_id"],
        "validation_status": "confirmed",
    }
    assert (
        call("findings.feedback", items=[another])["items"][0]["validation_status"] == "validated"
    )
    baseline = ctx._report_feedback_service.user_config_store.get_finding_baseline("key-0")
    assert json.loads(baseline["issue_json"])["validation_source"] == "human"
    assert (
        call("findings.list", function="method0", validation_status="false_positive")[
            "filtered_total"
        ]
        == 1
    )
    with pytest.raises(ValueError):
        call("findings.detail", **{**scope, "report_id": "old"})


def test_business_answers_use_the_web_versions(assistant):
    call, library, pid, _ = assistant
    ctx = library.context(pid)
    assumption = {
        "id": "release",
        "statement": "Caller releases this handle",
        "fact_kind": "event:business_release_requirement",
        "scope": {"build_context_id": "dbg", "entry_usr": "entry", "object_ref": "object"},
        "basis": {"dependency_hash": "current", "observation_kind": "release"},
    }
    issue = {
        "id": "owned",
        "category": "ownership",
        "protocol_assessment": {"assumptions": [assumption]},
    }
    ctx._report_feedback_service.save_report({"issues": [issue]})
    page = call("findings.list")
    scope = {"issue_id": page["findings"][0]["issue_id"], "report_id": page["report_id"]}
    business = call("findings.detail", **scope)["business_review"]
    question = business["questions"][0]
    args = {
        **scope,
        "context_revision": business["context_revision"],
        "answers": [
            {
                "id": question["id"],
                "answer": "yes",
                "expected_revision": 0,
                "source_note": "Caller contract",
            }
        ],
    }
    saved = call("findings.business_review", **args)
    updated = saved["business_review"]["questions"][0]
    assert updated["answer"] == "yes" and updated["expected_revision"] == 1
    with pytest.raises(ValueError):
        call("findings.business_review", **{**args, "context_revision": "stale"})
    args["answers"][0]["answer"] = "no"
    with pytest.raises(ValueError):
        call("findings.business_review", **args)
    assert call("findings.detail", **scope)["business_review"]["questions"][0] == updated


def test_legacy_job_store_migrates_full_job(tmp_path):
    import sqlite3

    _, engine, _ = real_service(tmp_path)
    job = engine.start(request_id="legacy", scan_depth=None).payload["job"]
    store = engine._locate_store()
    with sqlite3.connect(store.db_path) as db:
        db.execute("ALTER TABLE jobs DROP COLUMN scan_options_json")
    assert engine.detail(job["job_id"]).payload["job"]["scan_mode"] == "full"
    store.initialize()
    assert (
        engine.start(request_id="legacy", scan_depth=None).payload["job"]["job_id"] == job["job_id"]
    )
    with sqlite3.connect(store.db_path) as db:
        assert db.execute("SELECT scan_options_json FROM jobs").fetchone() == ("{}",)


def test_lan_serve_prints_working_connection_settings(monkeypatch, capsys):
    from zscope.cli import serve
    import click

    received = {}

    class Listener:
        def __init__(self, addr, provider, **opts):
            received.update(opts)
            self.server_address = (addr[0], 43210)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def serve_forever(self):
            pass

    monkeypatch.setattr(serve, "AssistantServer", Listener)
    serve.run("0.0.0.0", 0, "/mcp", "", ())
    printed = capsys.readouterr().out
    settings = json.loads(printed[printed.index("{") :])["mcpServers"]["zscope"]
    assert settings["url"].endswith(":43210/mcp") and "0.0.0.0" not in settings["url"]
    assert settings["headers"]["Authorization"] == "Bearer " + received["auth_token"]
    assert received["auth_token"]
    with pytest.raises(click.UsageError):
        serve.run("0.0.0.0", 0, "/mcp", "UNSET_TEST_TOKEN", ())
    serve.run("0.0.0.0", 0, "/mcp", "", ("127.0.0.1",))
    assert not received["auth_token"] and received["client_allowlist"] == ("127.0.0.1",)
    capsys.readouterr()
    # Explicit static token works for both LAN and loopback without echoing the secret.
    serve.run("0.0.0.0", 0, "/mcp", "", (), auth_token="fixed-secret-123")
    explicit_out = capsys.readouterr().out
    assert received["auth_token"] == "fixed-secret-123"
    assert "fixed-secret-123" not in explicit_out
    assert "Temporary WebUI password" not in explicit_out
    explicit_settings = json.loads(explicit_out[explicit_out.index("{") :])["mcpServers"]["zscope"]
    assert explicit_settings["headers"]["Authorization"] == "Bearer <configured-token>"
    with pytest.raises(click.UsageError):
        serve.run("0.0.0.0", 0, "/mcp", "SOME_ENV", (), auth_token="fixed-secret-123")
    with pytest.raises(click.UsageError):
        serve.run("127.0.0.1", 0, "/mcp", "", (), auth_token="   ")


def test_indexing_phase_progress_and_scan_status_log_tail(assistant, tmp_path, monkeypatch):
    from zscope.orchestration.jobs.scheduler_hook import (
        JobWindowHook,
        bind_active_job_hook,
        report_job_phase,
        report_job_progress,
    )

    call, _library, _pid, engine = assistant
    monkeypatch.setattr(McpJobsAdapter, "_engine", lambda self: engine)
    started = call("scan.run", request_id="progress-tail")
    assert started["success"], started
    job = started["data"]["job"]
    store = engine._locate_store()
    run_dir = tmp_path / ".zscope" / "jobs" / job["job_id"] / job["run_id"]
    run_dir.mkdir(parents=True, exist_ok=True)
    log_path = run_dir / "scanner.log"
    log_path.write_text("line-0000\n" + ("x" * 200 + "\n") * 30 + "final-index-line\n", encoding="utf-8")
    current = store.get_job(job["job_id"])
    assert current is not None
    store.update_job(
        job["job_id"],
        expected_revision=int(current["revision"]),
        updates={
            "artifacts_json": [
                {"kind": "scanner_log", "path": str(log_path), "status": "available"}
            ]
        },
    )

    hook = JobWindowHook(
        store.db_path,
        job_id=job["job_id"],
        run_id=job["run_id"],
        owner_token=str(current["owner_token"]),
        run_dir=run_dir,
    )
    stale_hook = JobWindowHook(
        store.db_path,
        job_id=job["job_id"],
        run_id="run_stale",
        owner_token=str(current["owner_token"]),
        run_dir=run_dir,
    )
    with bind_active_job_hook(hook):
        report_job_phase(
            "indexing_clang", message="extracting 10 C/C++ translation unit(s)", total=10, unit="tus"
        )
        # Throttled intermediate progress should wait unless forced or completed.
        report_job_progress(completed=3, total=10, active=2, unit="tus", min_interval=60.0)
        assert store.get_job(job["job_id"])["progress_json"]["completed"] == 0
        report_job_progress(completed=4, total=10, active=2, unit="tus", min_interval=0.0)
        assert store.get_job(job["job_id"])["progress_json"] == {
            "completed": 4,
            "total": 10,
            "active": 2,
            "deferred": None,
            "unit": "tus",
        }
        report_job_progress(completed=10, total=10, active=0, unit="tus", min_interval=60.0)
        assert store.get_job(job["job_id"])["progress_json"]["completed"] == 10
        report_job_phase("indexing_svf_wpa", message="running SVF ander on 2 bitcode group(s)")
        assert store.get_job(job["job_id"])["progress_json"]["completed"] is None

    with bind_active_job_hook(stale_hook):
        report_job_phase("hijacked", total=1, unit="tus")
    assert store.get_job(job["job_id"])["phase"] == "indexing_svf_wpa"

    events = call("scan.events", job_id=job["job_id"])["data"]["events"]
    phases = [e["data"]["phase"] for e in events if e["kind"] == "phase_changed"]
    assert phases == ["indexing_clang", "indexing_svf_wpa"]

    status = call("scan.status", job_id=job["job_id"], log_tail_bytes=256)
    assert status["success"]
    assert status["data"]["job"]["phase"] == "indexing_svf_wpa"
    assert status["log_tail"].endswith("final-index-line\n")
    assert "line-0000" not in status["log_tail"]
    assert status["log_size_bytes"] == log_path.stat().st_size

    no_tail = call("scan.status", job_id=job["job_id"], log_tail_bytes=0)
    assert "log_tail" not in no_tail
    with pytest.raises(ValueError, match="log_tail_bytes"):
        call("scan.status", job_id=job["job_id"], log_tail_bytes=99999)

    outside = tmp_path / "scanner.log"
    outside.write_text("outside-secret\n", encoding="utf-8")
    row = store.get_job(job["job_id"])
    assert row is not None
    store.update_job(
        job["job_id"],
        expected_revision=int(row["revision"]),
        updates={
            "artifacts_json": [
                {"kind": "scanner_log", "path": str(outside), "status": "available"}
            ]
        },
    )
    assert "log_tail" not in call("scan.status", job_id=job["job_id"])


def test_workspace_read_files_per_path_errors_and_tool_descriptions(assistant, tmp_path):
    call, library, *_ = assistant
    (tmp_path / "src").mkdir(exist_ok=True)
    (tmp_path / "src" / "ok.h").write_text("int ok(void);\n", encoding="utf-8")

    result = call("workspace.read_files", paths=["src/ok.h", "src/missing.h", "src"])
    by_path = {row["path"]: row for row in result["files"]}
    assert by_path["src/ok.h"]["exists"] is True
    assert by_path["src/ok.h"]["text"] == "int ok(void);\n"
    assert by_path["src/missing.h"]["exists"] is False
    assert by_path["src/missing.h"]["text"] is None
    assert "not found" in by_path["src/missing.h"]["error"].lower()
    assert by_path["src"]["exists"] is True
    assert by_path["src"]["is_dir"] is True
    assert by_path["src"]["text"] is None

    with pytest.raises(ValueError, match="leaves the selected project"):
        call("workspace.read_files", paths=["src/ok.h", "../outside.txt"])

    provider = AssistantProvider(library)
    try:
        tools = {item["name"]: item["description"] for item in provider.list_tools()}
    finally:
        provider.close()
    assert ".yaml" in tools["zscope.projects.browse"]
    assert "per-path" in tools["zscope.workspace.read_files"]
    assert "build.diagnostics" in tools["zscope.build.preflight"]
    assert "python3 -c" in tools["zscope.build.run_compile_db"]
