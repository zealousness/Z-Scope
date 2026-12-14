"""Phase 5 exercises the public Assistant tools against isolated Linux projects."""

import json
import threading
import time
from http.client import HTTPConnection
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from test_review_memory_promotion import suggestion
from test_review_memory_quality import AuditModel, feedback
from test_web_projects import create, http, library
from test_wiki_ingestion_multiformat import _pdf
from test_wiki_llm_compiler import FakeLLM
from zscope.cli.init import render_project_config
from zscope.cli.serve import AssistantServer
from zscope.config.v3 import parse_user_config_v3_document
from zscope.mcp.assistant import AssistantProvider
from zscope.reporting.views import build_report_views


@pytest.fixture
def assistant(library, tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    provider = AssistantProvider(library)

    class Compiler(FakeLLM):
        def close(self):
            pass

    monkeypatch.setattr("zscope.web.wiki_service.LLMClient.from_profile", lambda *_: Compiler())
    monkeypatch.setattr("zscope.cli.review_memory._llm_client", lambda *_: AuditModel("actionable"))
    try:
        yield provider
    finally:
        provider.close()


def call(provider, project, tool, **args):
    return provider.call_tool("zscope." + tool, {"project_id": project, **args})


def wait_for_rebuild(provider, project):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        task = call(provider, project, "wiki.rebuild_status")
        if task["status"] != "running":
            assert task["status"] == "completed", task
            return task
        time.sleep(0.03)
    pytest.fail("Wiki maintenance did not finish")


def test_strict_discovery_and_project_binding(assistant):
    tools = {t["name"]: t["inputSchema"] for t in assistant.list_tools()}
    knowledge = [k for k in tools if k.startswith(("zscope.wiki.", "zscope.review_memory."))]
    assert len(knowledge) == 18
    for name in knowledge:
        schema = tools[name]
        assert "project_id" in schema["required"] and schema["additionalProperties"] is False
        with pytest.raises(ValueError):
            assistant.call_tool(name, {})
        with pytest.raises(ValueError):
            assistant.call_tool(name, {"project_id": "missing", "project_root": "/"})
    for name in ("wiki.enable", "review_memory.overview"):
        with pytest.raises(ValueError):
            call(assistant, "unregistered", name)


def test_listener_auth_and_delegation(assistant, library, tmp_path):
    pid = create(library, tmp_path / "project")["project_id"]
    with AssistantServer(
        ("127.0.0.1", 0),
        assistant,
        endpoint="/assistant",
        auth_token="test-token",
        client_allowlist=("127.0.0.1",),
    ) as server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()

        def request(method, path, data, auth=True):
            conn = HTTPConnection("127.0.0.1", server.server_port, timeout=10)
            headers = {"Content-Type": "application/json", "X-ZScope-Project": pid}
            if auth:
                headers["Authorization"] = "Bearer test-token"
            try:
                conn.request(method, path, json.dumps(data), headers=headers)
                response = conn.getresponse()
                return response.status, response.read()
            finally:
                conn.close()

        try:
            rpc = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "zscope.wiki.import_markdown",
                    "arguments": {
                        "project_id": pid,
                        "filename": "note.md",
                        "markdown": "# Session notes\nQueue contract.",
                    },
                },
            }
            code, raw = request("POST", "/assistant", rpc)
            assert code == 200
            row = json.loads(raw)["result"]["structuredContent"]
            path = "/api/wiki/imports/" + row["import_id"]
            for method, url, body in (
                ("PATCH", path, {"enabled": False}),
                ("PUT", "/api/wiki/brief", {"human_overrides": ["已核对的范围"]}),
            ):
                assert request(method, "/assistant?token=unused", body)[0] == 405
                assert request(method, url, body, auth=False)[0] == 401
                server.client_allowlist = ("192.0.2.1",)
                assert request(method, url, body)[0] == 403
                server.client_allowlist = ("127.0.0.1",)
                assert request(method, url, body)[0] == 200
            wait_for_rebuild(assistant, pid)
            assert not call(assistant, pid, "wiki.overview")["imports"][0]["enabled"]
            assert call(assistant, pid, "wiki.brief")["human_overrides"] == ["已核对的范围"]
        finally:
            server.shutdown()
            thread.join()


@pytest.mark.parametrize("count", [24, 25, 26, 31])
def test_wiki_search_pages_match_web_and_mcp(assistant, http, library, tmp_path, count):
    root = tmp_path / "pages"
    pid = create(library, root)["project_id"]
    docs = root / "docs"
    docs.mkdir()
    for i in range(count):
        (docs / f"policy{i}.md").write_text(f"# Policy {i}\n\nMeetingbook details.\n")
    tool = next(t for t in assistant.list_tools() if t["name"] == "zscope.wiki.search")
    assert "next_offset" in tool["description"]
    props = tool["inputSchema"]["properties"]
    assert props["limit"]["default"] == 25 and props["query"]["maxLength"] == 500
    args = {"query": "abcxyz " * 24 + "Meetingbook"}
    first = call(assistant, pid, "wiki.search", **args)
    assert first["total"] == count
    assert first["returned"] == len(first["results"]) == min(count, 25)
    assert first["truncated"] == first["has_more"] == (count > 25)
    assert first["next_offset"] == (25 if count > 25 else None)
    hits = first["results"].copy()
    if first["truncated"]:
        args["offset"] = first["next_offset"]
        code, page = http("/api/wiki/search", project=pid, method="POST", payload=args)
        assert code == 200 and page == call(assistant, pid, "wiki.search", **args)
        assert page["next_offset"] is None and not page["truncated"]
        hits.extend(page["results"])
    assert len({item["ref_id"] for item in hits}) == len(hits) == count
    assert hits == call(assistant, pid, "wiki.search", query="Meetingbook", limit=100)["results"]


@pytest.mark.parametrize("bad", [{"limit": 0}, {"limit": 101}, {"offset": -1}, {"offset": False}])
def test_wiki_search_rejects_invalid_pages(assistant, http, library, tmp_path, bad):
    pid = create(library, tmp_path / "invalid-page")["project_id"]
    args = {"query": "book", **bad}
    with pytest.raises(ValueError):
        call(assistant, pid, "wiki.search", **args)
    assert http("/api/wiki/search", project=pid, method="POST", payload=args)[0] == 400


def test_wiki_lifecycle_isolated_receipts_and_search(assistant, library, tmp_path):
    a, b = [create(library, tmp_path / name)["project_id"] for name in ("a", "b")]
    root = tmp_path / "a"
    path = root / "zscope.yaml"
    config = yaml.safe_load(path.read_text())
    del config["project"]["wiki"]
    path.write_text(yaml.safe_dump(config))
    assert call(assistant, a, "wiki.overview")["mode"] == "off"
    with pytest.raises(ValueError):
        call(assistant, a, "wiki.import_markdown", filename="n.md", markdown="hello")
    assert call(assistant, a, "wiki.enable")["mode"] == "active"
    config = yaml.safe_load(path.read_text())
    config["project"]["wiki"]["compiler_enabled"] = True
    path.write_text(yaml.safe_dump(config))
    _pdf(root)
    (root / "guide.txt").write_text("Quartz scheduling documentation.")
    rows = call(
        assistant,
        a,
        "wiki.import_files",
        paths=["manual.pdf", "guide.txt"],
        doc_kind="api_manual",
        scope_paths=["src/io/**"],
    )["receipts"]
    assert rows[0]["skipped_scanned_pages"] == [2, 3] and "未配置多模态" in rows[0]["warnings"][0]
    assert rows[1]["enabled"]
    row = call(
        assistant,
        a,
        "wiki.import_markdown",
        filename="约定.markdown",
        markdown="# Quartz\n\nQuartz 调度器在单线程中运行。",
        doc_kind="architecture",
        scope_paths=["src/core/**"],
    )
    assert row["success"]
    selected = call(
        assistant,
        a,
        "wiki.search",
        query="Quartz",
        doc_kind="architecture",
        module_hint="src/core/task.c",
    )["results"]
    assert {item["source_name"] for item in selected} == {"约定.markdown"}
    for doc_kind, module in (("api_manual", "src/core/task.c"), ("architecture", "src/net/task.c")):
        assert not call(
            assistant, a, "wiki.search", query="Quartz", doc_kind=doc_kind, module_hint=module
        )["results"]
    assert not call(assistant, b, "wiki.search", query="Quartz")["results"]
    for tool, args in (("wiki.update_import", {"enabled": False}), ("wiki.remove_import", {})):
        with pytest.raises(KeyError):
            call(assistant, b, tool, import_id=row["import_id"], **args)
    call(assistant, a, "wiki.set_brief_overrides", human_overrides=["调度串行"])
    wait_for_rebuild(assistant, a)
    assert call(assistant, a, "wiki.brief")["project_brief"]["human_overrides"] == ["调度串行"]
    assert not call(assistant, b, "wiki.brief")["human_overrides"]
    assert call(assistant, a, "wiki.rebuild")["task_id"]
    wait_for_rebuild(assistant, a)
    update = call(
        assistant,
        a,
        "wiki.update_import",
        import_id=row["import_id"],
        enabled=False,
        title="旧约定",
    )
    assert not update["enabled"] and update["title"] == "旧约定"
    assert call(assistant, a, "wiki.remove_import", import_id=row["import_id"])["removed"]
    assert row["import_id"] not in {
        r["import_id"] for r in call(assistant, a, "wiki.overview")["imports"]
    }
    assert not call(assistant, b, "wiki.overview")["imports"]


def test_path_import_uses_selected_vision_profile_and_page_budget(
    assistant, library, tmp_path, monkeypatch
):
    root = tmp_path / "scans"
    pid = create(library, root)["project_id"]
    path = root / "zscope.yaml"
    document = yaml.safe_load(path.read_text())
    document["llms"]["reader"] = dict(document["llms"]["default"], supports_vision=True)
    document["project"]["wiki"].update(vision_llm_ref="reader", vision_max_pages_per_doc=1)
    path.write_text(yaml.safe_dump(document))
    _pdf(root)
    events = []

    def completion(**request):
        assert request["messages"][0]["content"][1]["type"] == "image_url"
        events.append("transcribed")
        return {"choices": [{"message": {"content": "Queue diagram"}}]}

    def client(config, name):
        events.append(name)
        return SimpleNamespace(chat_completion=completion, close=lambda: events.append("closed"))

    monkeypatch.setattr("zscope.web.wiki_service.LLMClient.from_profile", client)
    monkeypatch.setattr(
        "zscope.wiki.ingestion.converters._render_page", lambda *_: b"image fixture"
    )
    assert call(assistant, pid, "wiki.overview")["vision_ready"]
    (row,) = call(assistant, pid, "wiki.import_files", paths=["manual.pdf"])["receipts"]
    assert events == ["reader", "transcribed", "closed"]
    assert row["vision_transcribed_pages"] == [2] and row["skipped_scanned_pages"] == [3]


def test_import_rejects_outside_files_secrets_and_oversize(assistant, library, tmp_path):
    root = tmp_path / "p"
    pid = create(library, root)["project_id"]
    config = yaml.safe_load((root / "zscope.yaml").read_text())
    config["project"]["wiki"]["max_file_bytes"] = 512
    (root / "zscope.yaml").write_text(yaml.safe_dump(config))
    outside = tmp_path / "private.md"
    secret = "sensitive-fixture-927"
    outside.write_text("api_key: " + secret)
    (root / "link.md").symlink_to(outside)
    (root / "big.md").write_bytes(b"x" * 513)
    for path in ("../private.md", str(outside), "link.md", "big.md", "C:\\docs\\note.md"):
        with pytest.raises(ValueError) as exc:
            call(assistant, pid, "wiki.import_files", paths=[path])
        assert secret not in str(exc.value)
    (root / "safe.md").write_text("# Safe manual")
    with pytest.raises(ValueError):
        call(assistant, pid, "wiki.import_files", paths=["safe.md", "link.md"])
    assert not call(assistant, pid, "wiki.overview")["imports"]
    for name, body in (
        ("../outside.md", "x"),
        ("C:\\note.md", "x"),
        ("guide.txt", "x"),
        ("big.md", "汉" * 180),
    ):
        with pytest.raises(ValueError):
            call(assistant, pid, "wiki.import_markdown", filename=name, markdown=body)
    failed = call(
        assistant, pid, "wiki.import_markdown", filename="notes.md", markdown=outside.read_text()
    )
    assert (
        not failed["success"] and not failed["enabled"] and failed["conversion_status"] == "failed"
    )
    assert secret not in json.dumps(failed) and not list(
        (root / ".zscope_knowledge/imports/raw").rglob("notes.md")
    )
    for index, text in enumerate(
        (
            '{"api_key": "' + secret + '"}',
            "-----BEGIN PRIVATE KEY-----",
            "sk-" + "syntheticfixtureonly",
        )
    ):
        row = call(
            assistant, pid, "wiki.import_markdown", filename=f"secret{index}.md", markdown=text
        )
        assert not row["success"] and text not in json.dumps(row)
    assert not call(assistant, pid, "wiki.search", query=secret)["results"]


def test_review_feedback_clarify_and_restore_by_build(assistant, library, tmp_path):
    a, b = [create(library, tmp_path / n)["project_id"] for n in ("a", "b")]
    path = tmp_path / "a/zscope.yaml"
    doc = yaml.safe_load(path.read_text())
    del doc["project"]["review_memory"]
    path.write_text(yaml.safe_dump(doc))
    assert call(assistant, a, "review_memory.overview")["mode"] == "off"
    assert call(assistant, a, "review_memory.enable")["worker_running"]
    ctx = library.context(a)
    items = [
        dict(feedback(""), build_context_id=x, validation_status="needs_review") for x in ("a", "b")
    ]
    ctx._report_feedback_service.save_report(
        {"issues": items, "report_views": build_report_views(items, [], canonical_projection=True)}
    )
    listing = call(assistant, a, "findings.list", view="default")
    first, second = listing["findings"]
    assert (
        first["issue_id"] != second["issue_id"]
        and first["build_context_id"] != second["build_context_id"]
    )
    update = {
        "issue_id": first["issue_id"],
        "report_id": listing["report_id"],
        "validation_status": "rejected",
        "user_rebuttal": "误报",
    }
    for fields in ({"build_context_id": ""}, {"build_context_id": "other"}, {"build_context_id": "b"}):
        with pytest.raises(ValueError):
            call(assistant, a, "findings.feedback", items=[dict(update, **fields)])
    pair = [
        dict(update, build_context_id="a", validation_status="validated", user_rebuttal="构建 A"),
        dict(
            update, issue_id=second["issue_id"], build_context_id="b", validation_status="needs_review", user_rebuttal="构建 B"
        ),
    ]
    with pytest.raises(ValueError):
        call(assistant, a, "findings.feedback", items=[pair[0], pair[0]])
    result = call(assistant, a, "findings.feedback", items=pair)
    assert [(i["build_context_id"], i["user_rebuttal"]) for i in result["items"]] == [
        ("a", "构建 A"),
        ("b", "构建 B"),
    ]
    assert {
        i["build_context_id"]: i["validation_status"]
        for i in call(assistant, a, "findings.list", view="default")["findings"]
    } == {
        "a": "validated",
        "b": "needs_review",
    }
    saved = call(assistant, a, "findings.feedback", items=[dict(update, build_context_id="a")])
    receipt = saved["review_memory"]
    assert (
        receipt["extraction_status"] == "local_only"
        and saved["items"][0]["build_context_id"] == "a"
    )
    statuses = {
        r["build_context_id"]: r["validation_status"]
        for r in call(assistant, a, "findings.list", view="default")["findings"]
    }
    assert statuses == {"a": "rejected", "b": "needs_review"}
    rid = receipt["review_id"]
    assert [
        r["review_id"]
        for r in call(assistant, a, "review_memory.records", status="local_only")["records"]
    ] == [rid]
    assert not call(assistant, a, "review_memory.records", status="conflict_warning")["records"]
    assert not call(assistant, b, "review_memory.records")["records"]
    reason = "copy_checked() 在拷贝前验证 len 小于缓冲区上限。"
    with pytest.raises(KeyError):
        call(assistant, b, "review_memory.clarify", review_id=rid, rebuttal=reason)
    clarified = call(assistant, a, "review_memory.clarify", review_id=rid, rebuttal=reason)
    assert clarified["saved"] and clarified["job"]["review_ids"] == [clarified["review_id"]]
    folded = [
        dict(
            i,
            candidate_disposition="suppressed_by_human_baseline",
            suppression_metadata={
                "level": "same_site_baseline",
                "origin_review_ids": [rid] if i["build_context_id"] == "a" else [],
            },
        )
        for i in items
    ]
    ctx._report_feedback_service.save_report(
        {"issues": [], "report_views": build_report_views([], [], suppressed=folded)}
    )
    listing = call(assistant, a, "findings.list", view="suppressed")
    card = listing["findings"][0]
    assert (
        card["origin_rebuttals"] == ["误报"]
        and card["candidate_disposition"] == "suppressed_by_human_baseline"
    )
    assert card["suppression_metadata"]["level"] == "same_site_baseline"
    binding = {
        "report_id": listing["report_id"],
        "issue_id": card["issue_id"],
        "build_context_id": "a",
    }
    with pytest.raises(ValueError):
        call(assistant, b, "review_memory.overturn", **binding)
    with pytest.raises(KeyError):
        call(assistant, a, "review_memory.overturn", **dict(binding, build_context_id=""))
    assert call(assistant, a, "review_memory.overturn", **binding)["overturned"]
    assert [
        r["build_context_id"]
        for r in call(assistant, a, "findings.list", view="suppressed")["findings"]
    ] == ["b"]
    assert [r["build_context_id"] for r in call(assistant, a, "findings.list")["findings"]] == ["a"]


@pytest.mark.parametrize(
    "language,target",
    [("java", "wiki_constraint"), ("c_cpp", "project_semantics"), ("java", "project_semantics")],
)
def test_promotions_use_stored_project_suggestion(assistant, library, tmp_path, language, target):
    root = tmp_path / "project"
    root.mkdir()
    pid = (
        create(library, root)["project_id"]
        if language == "c_cpp"
        else library.create({"directory": str(root), "language": language})["project"]["project_id"]
    )
    other = create(library, tmp_path / "other")["project_id"]
    ctx = library.context(pid)
    pattern = suggestion(
        ctx.review_memory.store,
        target,
        {"statement": "Queue transfers ownership.", "function": "f", "status": "confirmed"},
    )
    (listed,) = call(assistant, pid, "review_memory.patterns")["patterns"]
    args = dict(
        pattern_id=pattern["pattern_id"],
        target=target,
        suggestion_version=listed["suggestion_version"],
    )
    with pytest.raises(KeyError):
        call(assistant, other, "review_memory.promote", **args)
    if target == "project_semantics" and language == "java":
        with pytest.raises(ValueError, match="C/C\\+\\+"):
            call(assistant, pid, "review_memory.promote", **args)
        assert not ctx.review_memory.store.promotions()
    else:
        result = call(assistant, pid, "review_memory.promote", **args)
        if target == "wiki_constraint":
            assert result["source"] in ctx.wiki.registry.preview(result["import_id"])
            wait_for_rebuild(assistant, pid)
        else:
            assert result["status"] == "pending"
            (row,) = ctx._semantics_service.read()[1]["interfaces"]
            assert row["status"] == "pending" and row["variants"] == []
        assert call(assistant, pid, "review_memory.promote", **args)["already_promoted"]


@pytest.mark.parametrize("language", ["c_cpp", "java"])
def test_reference_yaml_uses_initializer_knowledge_defaults(tmp_path, language):
    template = Path(__file__).resolve().parents[1] / f"zscope.{language}.yaml"
    document = yaml.safe_load(template.read_text(encoding="utf-8"))
    path = tmp_path / "zscope.yaml"

    def options(text):
        return parse_user_config_v3_document(path, text).project.options

    actual = options(document)
    defaults = options(yaml.safe_load(render_project_config(tmp_path, language=language)))
    assert actual.wiki == defaults.wiki and actual.review_memory == defaults.review_memory
    assert actual.wiki.mode == actual.review_memory.mode == "active"
