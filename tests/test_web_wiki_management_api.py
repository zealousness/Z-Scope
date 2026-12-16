"""Management endpoints use the project header even when IDs are replayed in another tab."""

import base64
import io
import os
import subprocess
import time
from threading import Barrier, Event, Lock

import pytest
import yaml
from docx import Document

from test_web_projects import create, http, library
from test_wiki_ingestion_multiformat import _pdf
from test_wiki_revision_store import _provider_result, write_large_wiki_corpus
from zscope.wiki.compiler import WikiCompiler, build_ingest_plan
from zscope.wiki.lint import lint_revision
from zscope.wiki.store.revision_store import WikiStore


def test_upload_preview_rebuild_search_and_isolation(http, library, tmp_path):
    a, b = [create(library, tmp_path / key)["project_id"] for key in ("alpha", "beta")]
    path = tmp_path / "alpha" / "zscope.yaml"
    doc = yaml.safe_load(path.read_text())
    assert doc["project"]["wiki"]["mode"] == doc["project"]["review_memory"]["mode"] == "active"
    del doc["project"]["wiki"]
    path.write_text(yaml.safe_dump(doc))
    assert http("/api/wiki/overview", project=a)[1]["mode"] == "off"
    assert http("/api/wiki/enable?project=" + a, method="POST", payload={})[0] == 409
    assert http("/api/wiki/overview", project="unregistered")[0] == 409
    assert http("/api/wiki/enable", method="POST", project=a, payload={})[0] == 200
    doc = yaml.safe_load(path.read_text())
    assert doc["project"]["wiki"] == {"mode": "active", "auto_maintain": True}
    # Exercise compilation without contacting a provider.
    doc["project"]["wiki"]["compiler_enabled"] = False
    path.write_text(yaml.safe_dump(doc))
    _pdf(tmp_path)
    word = Document()
    word.add_heading("Clockwork", level=1)
    word.add_paragraph("Clockwork coordinates the documented scheduling policy.")
    output = io.BytesIO()
    word.save(output)
    files = [
        {"filename": name, "content_base64": base64.b64encode(raw).decode()}
        for name, raw in [
            ("manual.pdf", (tmp_path / "manual.pdf").read_bytes()),
            ("clock.docx", output.getvalue()),
        ]
    ]
    (path.parent / "README.md").write_text("# Repository\n\nClockwork system overview.\n")
    code, result = http(
        "/api/wiki/imports/upload", project=a, method="POST", payload={"files": files}
    )
    assert code == 200, result
    pdf, word_row = result["receipts"]
    assert pdf["skipped_scanned_pages"] == [2, 3] and pdf["warnings"]
    assert word_row["conversion_status"] == "ok"
    endpoint = "/api/wiki/imports/" + pdf["import_id"]
    assert "<!-- page: 1 -->" in http(endpoint + "/preview", project=a)[1]["markdown"]
    assert (
        "# Clockwork"
        in http("/api/wiki/imports/" + word_row["import_id"] + "/preview", project=a)[1]["markdown"]
    )
    overview = http("/api/wiki/overview", project=a)[1]
    repo = next(r for r in overview["documents"] if r["relative_path"] == "README.md")
    assert (
        "Clockwork"
        in http("/api/wiki/documents/" + repo["source_id"] + "/preview", project=a)[1]["markdown"]
    )
    assert http("/api/wiki/overview", project=b)[1]["imports"] == []
    assert http(endpoint + "/preview", project=b)[0] == 404
    assert http(endpoint, project=b, method="PATCH", payload={"enabled": False})[0] == 404
    assert http(endpoint, project=b, method="DELETE")[0] == 404
    assert http(endpoint + "/preview", project=a)[0] == 200
    assert (
        http(endpoint, project=a, method="PATCH", payload={"enabled": False})[1]["enabled"] is False
    )
    assert (
        http(endpoint, project=a, method="PATCH", payload={"enabled": True})[1]["enabled"] is True
    )
    assert (
        http(
            "/api/wiki/imports/upload",
            project=a,
            method="POST",
            payload={"files": [dict(files[0], filename="../manual.pdf")]},
        )[0]
        == 400
    )
    assert http("/api/wiki/rebuild", project=a, method="POST", payload={})[0] == 202
    task = wait_for_compile(http, a)
    assert task["status"] == "completed", task
    assert (
        http("/api/wiki/overview", project=a)[1]["status"]["active"]["revision_id"]
        == task["revision_id"]
    )
    assert http("/api/wiki/rebuild", project=b)[1]["status"] == "idle"
    assert http("/api/wiki/rebuild", project=a, method="POST", payload={})[0] == 202
    again = wait_for_compile(http, a)
    assert again["outcome"] == "unchanged" and again["revision_id"] == task["revision_id"]
    assert http("/api/wiki/constraints", project=a)[1]["constraints"] == []
    for project, expected in [(a, True), (b, False)]:
        results = http(
            "/api/wiki/search", method="POST", project=project, payload={"query": "Clockwork"}
        )[1]["results"]
        assert any(r["source_name"] == "clock.docx" for r in results) is expected
    pdf_hits = http("/api/wiki/search", project=a, method="POST", payload={"query": "nonblank"})[1][
        "results"
    ]
    assert any(r["source_name"] == "manual.pdf" and r["page_range"] == [1, 1] for r in pdf_hits)
    assert http(endpoint, project=a, method="DELETE")[0] == 200
    assert http(endpoint + "/preview", project=a)[0] == 404
    assert http(endpoint, project=a, method="DELETE")[0] == 404
    assert http("/api/wiki/imports/invalid-id", project=a, method="DELETE")[0] == 400
    library.close()


@pytest.mark.parametrize(
    "section,options",
    [("wiki", {"auto_maintain": True}), ("review_memory", {"extraction": "auto_extract"})],
)
def test_enable_null_section_and_reject_non_mapping(http, library, tmp_path, section, options):
    root = tmp_path / "legacy"
    project = create(library, root)["project_id"]
    path = root / "zscope.yaml"
    document = yaml.safe_load(path.read_text())
    document["project"][section] = None
    path.write_text(yaml.safe_dump(document))
    endpoint = f"/api/{section}"
    assert http(endpoint + "/overview", project=project)[1]["mode"] == "off"
    code, result = http(endpoint + "/enable", project=project, method="POST", payload={})
    assert code == 200, result
    if section == "review_memory":
        assert result["worker_running"] is True
    document["project"][section] = {"mode": "active", **options}
    assert yaml.safe_load(path.read_text()) == document
    assert http(endpoint + "/overview", project=project)[1]["mode"] == "active"

    document["project"][section] = []
    invalid = yaml.safe_dump(document)
    path.write_text(invalid)
    code, result = http(endpoint + "/enable", project=project, method="POST", payload={})
    assert code == 400 and f"project.{section}" in result["error"]
    assert path.read_text() == invalid
    library.close()


def wait_for_compile(http, project):
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        code, task = http("/api/wiki/rebuild", project=project)
        assert code == 200
        if task["status"] != "running":
            return task
        time.sleep(0.05)
    pytest.fail("Wiki rebuild did not finish")


@pytest.mark.parametrize("workers", [1, 2, None])
def test_rebuild_respects_compiler_concurrency_and_output_limit(
    http, library, tmp_path, monkeypatch, workers
):
    from test_wiki_llm_compiler import FakeLLM

    root = tmp_path / "workers"
    project = create(library, root)["project_id"]
    path = root / "zscope.yaml"
    document = yaml.safe_load(path.read_text())
    document["project"]["wiki"].update(
        compiler_enabled=True, compiler_max_tokens=64, project_brief_enabled=True
    )
    document.pop("execution", None)
    document["concurrency"] = {} if workers is None else {"wiki_compiler_workers": workers}
    path.write_text(yaml.safe_dump(document))
    for i in range(4):
        (root / f"guide{i}.md").write_text(f"# Policy {i}\n\nDocument the queue contract.\n")
    expected = workers or 4
    barrier, lock = Barrier(expected, timeout=5), Lock()
    active = peak = 0
    requests = []
    brief_requests = []

    class Model(FakeLLM):
        def chat_completion(self, **kwargs):
            brief_requests.append(kwargs["max_tokens"])
            return {"choices": [{"message": {"content": '{"entries":[]}'}}]}

        def run_conversation_with_tools(self, messages, **kwargs):
            nonlocal active, peak
            with lock:
                requests.append(kwargs["max_tokens"])
                active += 1
                peak = max(peak, active)
            try:
                barrier.wait()
                return super().run_conversation_with_tools(messages, **kwargs)
            finally:
                with lock:
                    active -= 1

        def close(self):
            pass

    monkeypatch.setattr("zscope.web.wiki_service.LLMClient.from_profile", lambda *_: Model())
    assert http("/api/wiki/rebuild", project=project, method="POST", payload={})[0] == 202
    task = wait_for_compile(http, project)
    assert task["status"] == "completed", task
    assert task["compiler_limits"]["wiki_compiler_workers"] == peak == expected
    assert requests == [64] * 4
    assert brief_requests == [64]
    library.close()


@pytest.mark.parametrize(
    "profile_window,override,expected",
    [(192000, None, "completed"), (32768, 192000, "completed"), (None, None, "chunk_planning"),
     (192000, 32768, "chunk_planning"), (192000, None, "extraction")],
)
def test_rebuild_plans_with_selected_model_window(
    http, library, tmp_path, monkeypatch, profile_window, override, expected
):
    from test_wiki_llm_compiler import FakeLLM

    root = tmp_path / "window"
    project = create(library, root)["project_id"]
    path = root / "zscope.yaml"
    document = yaml.safe_load(path.read_text())
    document["project"]["wiki"].update(compiler_enabled=True, project_brief_enabled=False)
    path.write_text(yaml.safe_dump(document))
    (root / "README.md").write_text("# Policy\n\n" + "Queue must wait. " * 100)
    calls = []

    class Model(FakeLLM):
        context_window = profile_window
        model_context_windows = {"fake-wiki-model": override} if override else {}
        max_tokens = 32768

        def run_conversation_with_tools(self, messages, **kwargs):
            calls.append(kwargs)
            if expected == "extraction":
                raise ValueError("private model details")
            return super().run_conversation_with_tools(messages, **kwargs)

        def close(self):
            pass

    monkeypatch.setattr("zscope.web.wiki_service.LLMClient.from_profile", lambda *_: Model())
    assert http("/api/wiki/rebuild", project=project, method="POST", payload={})[0] == 202
    task = wait_for_compile(http, project)
    assert task["compiler_limits"]["context_window"] == (override or profile_window or 32768)
    assert task["compiler_limits"]["max_tokens"] == 32768
    if expected == "chunk_planning":
        assert not calls and task["status"] == "failed" and task["stage"] == expected
        failure = task["failure"]
        assert failure["relative_path"] == "README.md" and "README.md" in task["error"]
        assert failure["estimated_tokens"] > failure["input_budget_tokens"] == 0
    else:
        assert len(calls) == 1 and "max_tokens" not in calls[0]
        if expected == "extraction":
            assert task["status"] == "failed" and task["stage"] == expected
            assert "private model details" not in str(task)
        else:
            assert task["status"] == expected, task
    library.close()


@pytest.mark.skipif(not os.environ.get("ZSCOPE_UI_PLAYWRIGHT_MODULE"), reason="Requires local Playwright")
def test_wiki_search_loads_next_page_in_browser(http, library, tmp_path):
    root = tmp_path / "wiki-pages"
    project = create(library, root)["project_id"]
    (root / "README.md").write_text(
        "\n".join(f"## Contract {i}\n\nMeetingbook entry {i}.\n" for i in range(31))
    )
    script = """
    const assert = require('node:assert/strict');
    const {chromium} = require(process.env.ZSCOPE_UI_PLAYWRIGHT_MODULE);
    (async () => {
      const browser = await chromium.launch({executablePath:process.env.ZSCOPE_UI_CHROMIUM});
      try {
        const page = await browser.newPage();
        page.setDefaultTimeout(10000);
        await page.goto(process.argv[1]);
        await page.getByRole('navigation',{name:'主导航'}).getByRole('button',{name:/项目知识库/}).click();
        const query = page.getByRole('textbox',{name:'检索词'});
        await query.fill('Meetingbook');
        await query.press('Enter');
        await page.getByText('已显示 25 / 31 条命中').waitFor();
        const more = page.getByRole('button',{name:'加载更多',exact:true});
        await more.click();
        await page.getByText('已显示 31 / 31 条命中').waitFor();
        assert.equal(new Set(await page.locator('.wiki-hit').allTextContents()).size, 31);
        assert.equal(await more.isVisible(), false);
        await query.fill('other');
        assert.equal(await page.locator('.wiki-hit').count(), 0);
      } finally { await browser.close(); }
    })().catch(error => { console.error(error); process.exitCode=1; });
    """
    try:
        result = subprocess.run(
            ["node", "-e", script, f"http://127.0.0.1:{http.port}/?project={project}"],
            text=True, capture_output=True, timeout=50,
        )
        assert result.returncode == 0, result.stderr
    finally:
        library.close()


def test_rebuild_publishes_large_wiki_corpus(http, library, tmp_path):
    root = tmp_path / "large-wiki"
    project = create(library, root)["project_id"]
    write_large_wiki_corpus(root)
    config_path = root / "zscope.yaml"
    document = yaml.safe_load(config_path.read_text())
    document["project"]["wiki"]["compiler_enabled"] = False
    config_path.write_text(yaml.safe_dump(document))
    try:
        assert http("/api/wiki/rebuild", project=project, method="POST", payload={})[0] == 202
        result = wait_for_compile(http, project)
        assert result["status"] == "completed", result
        assert result["outcome"] == "background_only"
        state = root / document["project"]["wiki"].get("state_dir", ".zscope_knowledge/wiki")
        with WikiStore(state, read_only=True) as store:
            assert store.active_revision()["revision_id"] == result["revision_id"]
            assert len(store.revision_manifest()["accepted"]) == 64
            assert lint_revision(store).passed
    finally:
        library.close()


def test_dashboard_reuses_only_verified_source_metadata(library, tmp_path, monkeypatch):
    from unittest.mock import Mock
    from zscope.wiki import control

    root = tmp_path / "large"
    project = create(library, root)["project_id"]
    wiki = library.context(project).wiki
    path = root / "README.md"
    path.write_text("# Docs\nA first example.\n")
    build = Mock(wraps=control.build_source_manifest)
    monkeypatch.setattr(control, "build_source_manifest", build)
    try:
        original = wiki._sources()[0]
        assert wiki.handle("GET", ["dashboard"], {})["document_count"] == 1
        assert wiki.handle("POST", ["search"], {"query": "first"})["total"] == 1
        build.assert_called_once()
        stamp = path.stat()
        path.write_text("# Docs\nA later example.\n")
        os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        assert wiki.handle("POST", ["search"], {"query": "later"})["total"] == 1
        assert wiki._sources()[0].source_manifest_digest != original.source_manifest_digest
        assert build.call_count == 2
        wiki.wiki.document_exclude = ["README.md"]
        assert not wiki._sources()[0].accepted
        assert build.call_count == 3
    finally:
        library.close()


def test_wiki_badge_counts_only_current_top_level_conflicts_without_json_extension(tmp_path):
    from zscope.web.wiki_service import _conflict_count

    with WikiStore(tmp_path) as store:
        store.connection.create_function("json_extract", 2, None)
        store.connection.executemany(
            "INSERT INTO constraints (revision_id, constraint_id, constraint_json) VALUES (?, ?, ?)",
            [
                ("old", "one", '{"status":"conflicted"}'),
                ("current", "one", '{"status": "conflicted"}'),
                ("current", "two", '{"status":"active","previous":{"status":"conflicted"}}'),
                ("current", "three", '{"statement":"conflicted"}'),
            ],
        )
        assert _conflict_count(store, "current") == 1
        assert _conflict_count(store, "empty") == 0


def test_wiki_conflicts_show_published_groups_and_sources_even_when_stale(
    http, library, tmp_path, monkeypatch
):
    root = tmp_path / "conflicts"
    project = create(library, root)["project_id"]
    (root / "docs").mkdir()
    # Same subject and kind, but separate conflict groups per module and one uncontested rule.
    limits = {"alpha": [10, 20, 30], "beta": [40, 50], "gamma": [60]}
    statements = {}
    for module, values in limits.items():
        for value in values:
            path = f"docs/{value}.md"
            statements[path] = f"Inputs must be at most {value}."
            (root / path).write_text(
                f"# Contract\n\nFor `parse_byte` in module:{module}, {statements[path]}\n"
            )

    def provider(workset):
        path = workset["source_ref_catalog"][0]["relative_path"]
        result = _provider_result(workset, "api:parse_byte")
        result["constraint_proposals"][0]["statement"] = statements[path]
        return result

    def get(route):
        code, body = http("/api/wiki/" + route, project=project)
        assert code == 200, body
        return body

    try:
        empty = get("conflicts")
        assert empty["count"] == get("badges")["conflicts"] == 0
        assert empty["groups"] == [] and empty["sources"] == {}
        assert get("overview")["sources_current"] is None

        wiki = library.context(project).wiki
        manifest = wiki._manifest()
        with WikiStore(wiki.state) as store:
            published = store.compile_and_apply(
                root, manifest, build_ingest_plan(manifest), WikiCompiler(provider)
            )
        assert get("overview")["sources_current"] is True
        from unittest.mock import Mock
        from zscope.wiki import control

        discover = Mock(wraps=control.discover_markdown)
        monkeypatch.setattr(control, "discover_markdown", discover)
        monkeypatch.setattr(
            control.SourceIndex, "rebuild", lambda *a, **kw: pytest.fail("full index")
        )
        dashboard = get("dashboard")
        assert dashboard["sources_current"] is True
        assert len(dashboard["constraints"]) == 6
        assert dashboard["document_count"] == 6
        discover.assert_called_once()
        assert discover.call_args.kwargs["include_unsupported"] is False
        data = get("conflicts")
        assert data["revision_id"] == published.revision_id and data["updated_at"]
        with monkeypatch.context() as patch:
            patch.setattr(
                "zscope.web.wiki_service._conflict_rows",
                lambda *args: pytest.fail("sidebar loaded individual constraints"),
            )
            assert data["count"] == get("badges")["conflicts"] == 5
        assert len(data["groups"]) == 2
        groups = []
        ids = set()
        for group in data["groups"]:
            assert group["subject"] and group["kind"] == "input_range"
            paths = set()
            for item in group["items"]:
                ids.add(item["constraint_id"])
                [ref] = item["source_refs"]
                source = data["sources"][ref]
                path = source["relative_path"]
                paths.add(path)
                assert item["statement"] == statements[path]
                assert item["statement"] in source["excerpt"]
                assert source["heading_path"] == ["Contract"]
                assert (source["start_line"], source["end_line"]) == (1, 3)
            groups.append(paths)
        assert len(ids) == data["count"]
        assert {"docs/10.md", "docs/20.md", "docs/30.md"} in groups
        assert {"docs/40.md", "docs/50.md"} in groups

        (root / "docs/10.md").write_text("# Revised contract\n")
        monkeypatch.setattr(
            control.SourceIndex, "pin_search_sections", lambda *a, **kw: pytest.fail("stale index")
        )
        stale_dashboard = get("dashboard")
        assert stale_dashboard["sources_current"] is False
        assert stale_dashboard["constraints"] == [] and stale_dashboard["project_brief"] is None
        assert get("overview")["sources_current"] is False
        assert get("constraints")["constraints"] == []
        stale = get("conflicts")
        assert stale["count"] == get("badges")["conflicts"] == data["count"]
        assert stale["groups"] == data["groups"] and stale["sources"] == data["sources"]
    finally:
        library.close()


def test_offline_brief_pins_and_tampered_preview(http, library, tmp_path, monkeypatch):
    for name in ("Z_SCOPE_LLM_BASE_URL", "Z_SCOPE_LLM_MODEL", "Z_SCOPE_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    root = tmp_path / "offline"
    root.mkdir()
    a = library.create({"directory": str(root), "language": "java"})["project"]["project_id"]
    (root / "README.md").write_text("# Clockwork\n\nThis system documents Clockwork scheduling.\n")
    assert (
        http("/api/wiki/brief", method="PUT", project=a, payload={"human_overrides": ["人工约定"]})[
            0
        ]
        == 200
    )
    assert wait_for_compile(http, a)["status"] == "completed"
    brief = http("/api/wiki/brief", project=a)[1]
    assert brief["project_brief"]["human_overrides"] == brief["human_overrides"] == ["人工约定"]
    path = root / "zscope.yaml"
    document = yaml.safe_load(path.read_text())
    for compiler, card in [(False, True), (True, False), (True, True)]:
        document["project"]["wiki"].update(compiler_enabled=compiler, project_brief_enabled=card)
        path.write_text(yaml.safe_dump(document))
        code, current = http("/api/wiki/brief", project=a)
        assert code == 200
        assert current["project_brief"] == (brief["project_brief"] if compiler and card else None)
        assert current["human_overrides"] == ["人工约定"]
    assert (
        http("/api/wiki/brief", method="PUT", project=a, payload={"human_overrides": ["x" * 201]})[
            0
        ]
        == 400
    )
    row = http(
        "/api/wiki/imports/upload",
        project=a,
        method="POST",
        payload={"files": [{"filename": "notes.txt", "content_base64": "Q2xvY2t3b3Jr"}]},
    )[1]["receipts"][0]
    target = root / ".zscope_knowledge/imports" / row["normalized_relpath"]
    target.write_text("replacement")
    code, result = http("/api/wiki/imports/" + row["import_id"] + "/preview", project=a)
    assert code == 400 and "replacement" not in str(result)
    library.close()


def test_configured_compiler_rebuilds_only_changed_sources(http, library, tmp_path, monkeypatch):
    from test_wiki_llm_compiler import FakeLLM

    a = create(library, tmp_path / "compiler")["project_id"]
    docs = tmp_path / "compiler" / "docs"
    docs.mkdir()
    (docs / "architecture.md").write_text(
        "# Architecture\n\nWorkers must hold the scheduler lock.\n"
    )
    # Multi-target projects can manage project-wide knowledge before choosing a scan target.
    config_path = docs.parent / "zscope.yaml"
    document = yaml.safe_load(config_path.read_text())
    document["project"]["targets"].append({"id": "other", "compile_commands": "other.json"})
    document["project"]["wiki"]["compiler_enabled"] = False
    config_path.write_text(yaml.safe_dump(document))
    assert http("/api/wiki/rebuild", project=a, method="POST", payload={})[0] == 202
    assert wait_for_compile(http, a)["status"] == "completed"
    document["project"]["wiki"]["compiler_enabled"] = True
    config_path.write_text(yaml.safe_dump(document))
    profiles = []
    started, resume = Event(), Event()

    class Model(FakeLLM):
        def close(self):
            pass

    def client(config, name):
        profiles.append(name)
        started.set()
        if not resume.wait(10):
            raise RuntimeError("test compiler timed out")
        return Model()

    monkeypatch.setattr("zscope.web.wiki_service.LLMClient.from_profile", client)
    url = "/api/wiki/rebuild"
    for expected_calls in (1, 1, 2):
        if expected_calls == 2:
            (docs / "architecture.md").write_text(
                "# Architecture\n\nWorkers must hold the revised queue lock.\n"
            )
        assert http(url, project=a, method="POST", payload={})[0] == 202
        if not resume.is_set():
            try:
                assert started.wait(5)
                assert (
                    http(
                        "/api/wiki/brief",
                        method="PUT",
                        project=a,
                        payload={"human_overrides": ["忙时钉选"]},
                    )[0]
                    == 409
                )
                current = http(url, project=a)[1]
                assert (
                    http(url, project=a, method="POST", payload={})[1]["task_id"]
                    == current["task_id"]
                )
            finally:
                resume.set()
        result = wait_for_compile(http, a)
        assert result["status"] == "completed", result
        assert profiles == ["default"] * expected_calls
    assert (
        http("/api/wiki/overview", project=a)[1]["status"]["revision"]["compiler"]["kind"] == "llm"
    )
    library.close()
