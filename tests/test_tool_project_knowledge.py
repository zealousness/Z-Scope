from concurrent.futures import ThreadPoolExecutor

from zscope.tools.project_knowledge import KnowledgeTool, READ, SEARCH
from zscope.wiki.ingestion.registry import ImportRegistry
from zscope.wiki.service import ProjectKnowledgeService
from zscope.wiki.source_index import SourceIndex


def test_filtered_search_and_bounded_reads(tmp_path):
    body = "A ticket belongs to the worker.\n" * 180
    (tmp_path / "guide.txt").write_text(
        "# Workers\n" + body + "\n## Handoff\nWorker accepts a ticket."
    )
    reg = ImportRegistry(tmp_path)
    row = reg.import_file("guide.txt", doc_kind="architecture", scope_paths=["src/**"])
    with SourceIndex() as index:
        index.rebuild(tmp_path)
        svc = ProjectKnowledgeService(source_index=index, mode="active")
        search, read = KnowledgeTool(svc, SEARCH), KnowledgeTool(svc, READ)
        with ThreadPoolExecutor(2) as pool:
            results = list(
                pool.map(
                    search.execute,
                    [
                        {
                            "query": "worker",
                            "module_hint": "src/main.c",
                            "doc_kind": "architecture",
                            "limit": 1,
                        }
                    ]
                    * 2,
                )
            )
        assert results[0] == results[1]
        first = results[0]
        assert first["status"] == "ok" and first["page"]["has_more"]
        item = first["data"]["items"][0]
        assert item["source_name"] == "guide.txt" and item["match_reasons"] and item["line_range"]
        second = search.execute({"query": "worker", "offset": 1, "limit": 1})
        assert second["data"]["items"][0]["ref_id"] != item["ref_id"]
        assert (
            search.execute({"query": "worker", "doc_kind": "api_manual"})["status"] == "not_found"
        )
        assert (
            search.execute({"query": "worker", "module_hint": "elsewhere"})["status"] == "not_found"
        )
        assert search.execute({"query": " "})["status"] == "invalid_request"
        assert search.execute({"query": "worker", "limit": 16})["status"] == "invalid_request"
        reg.remove(row["import_id"])
        ref = item["ref_id"]
        page = read.execute({"ref_id": ref, "max_chars": 12})
        assert page["data"]["next_char_offset"] == 12
        rest = read.execute({"ref_id": ref, "char_offset": 12})
        assert index.knowledge_section(ref)["text"].startswith(
            page["data"]["text"] + rest["data"]["text"]
        )
        for args in (
            {"ref_id": "../README.md"},
            {"ref_id": ref, "path": "../main.c"},
            {"ref_id": ref, "max_chars": 4001},
            {"ref_id": ref, "char_offset": -1},
        ):
            assert read.execute(args)["status"] == "invalid_request"
        assert read.execute({"ref_id": "docref_" + "0" * 32})["status"] == "not_found"
        assert KnowledgeTool(None, READ).execute({"ref_id": ref})["status"] == "unavailable"
        shadow = ProjectKnowledgeService(source_index=index, mode="shadow")
        assert KnowledgeTool(shadow, SEARCH).execute({"query": "worker"})["status"] == "unavailable"


def test_mcp_and_deep_read_same_document(tmp_path):
    from test_mcp_policy import _provider
    from zscope.tools.policy import ToolPolicy
    from zscope.orchestration.hierarchical_discovery import ContractDiscoveryAgent

    (tmp_path / "README.md").write_text("# Overview\nShared counters belong to workers.")
    provider = _provider(tmp_path, ToolPolicy(allowed_tools={"zscope.wiki.read_section"}))
    provider.config.project.wiki.mode = "active"
    with SourceIndex() as index:
        index.rebuild(tmp_path, project_id=provider.config.project.project_id)
        service = ProjectKnowledgeService(source_index=index, mode="active")
        deep = ContractDiscoveryAgent(
            None, {}, [], [], lambda: None, 120, project_knowledge_service=service
        )
        refs = deep._tool_executor("search_project_knowledge", {"query": "counters"})
        ref = refs["data"]["items"][0]["ref_id"]
        params = {"ref_id": ref, "max_chars": 20}
        local = deep._tool_executor("read_knowledge_section", params)
        assert not deep.visible
        assert local["page"]["has_more"]
        assert provider.call_tool("zscope.wiki.read_section", params) == local
        provider.config.project.wiki.mode = "off"
        assert provider.call_tool("zscope.wiki.read_section", params)["status"] == "unavailable"


def test_deep_summary_receives_brief_and_rebinds_cache(tmp_path, monkeypatch):
    from test_hierarchical_discovery import function, summary, EMPTY_LIFECYCLE
    from zscope.framework.base import AgentResponse
    from zscope.orchestration.hierarchical_discovery import (
        ContractDiscoveryAgent,
        HierarchicalDiscovery,
        build_hierarchy,
    )
    from zscope.wiki.source_manifest import build_source_manifest
    from zscope.wiki.store.revision_store import WikiStore

    tree = build_hierarchy([function()], [], EMPTY_LIFECYCLE)
    seen = []

    def run(agent, request):
        seen.append(request["project_brief"]["system_overview"]["text"])
        return AgentResponse(success=True, data=summary(request["unit"]), metadata={})

    monkeypatch.setattr(ContractDiscoveryAgent, "run", run)
    root = tmp_path / "project"
    root.mkdir()
    for overview in ["Workers own tickets.", "The scheduler owns tickets."]:
        (root / "README.md").write_text("# System\n" + overview)
        manifest = build_source_manifest(root)
        with (
            SourceIndex() as index,
            WikiStore(root / ".zscope_knowledge/wiki", project_brief_enabled=True) as store,
        ):
            index.rebuild(root, manifest)
            store.build_skeleton(root, manifest)
            svc = ProjectKnowledgeService(source_index=index, wiki_store=store, mode="active")
            worker = HierarchicalDiscovery(
                client=object(),
                cache_dir=tmp_path / "cache",
                require_current=lambda: None,
                project_knowledge_service=svc,
            )
            worker.run(tree, EMPTY_LIFECYCLE, compose=False)
    assert seen == ["Workers own tickets.", "The scheduler owns tickets."]
