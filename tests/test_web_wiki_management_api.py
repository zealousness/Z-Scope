"""Management endpoints use the project header even when IDs are replayed in another tab."""

import base64
import io
import time
from threading import Event

import pytest
import yaml
from docx import Document

from test_web_projects import create, http, library
from test_wiki_ingestion_multiformat import _pdf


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
