import json
from types import SimpleNamespace

import pytest

from zscope.config.config import WikiConfig
from zscope.core.analysis.analyzer import Analyzer
from zscope.core.validation.evidence import build_validator_evidence_slice_v3
from zscope.wiki.compiler.compiler import WikiCompiler
from zscope.wiki.compiler.project_brief import SECTIONS, compile_brief, validate_brief
from zscope.wiki.compiler.workset import build_ingest_workset
from zscope.wiki.lint import lint_revision
from zscope.wiki.service import ProjectKnowledgeService, validate_project_knowledge
from zscope.wiki.source_index import SourceIndex
from zscope.wiki.source_manifest import build_source_manifest
from zscope.wiki.store.revision_store import WikiStore


def test_brief_bound_to_revision_and_validator(tmp_path):
    source = tmp_path / "README.md"
    source.write_text(
        "# System\nQueues carry tickets.\n\n## Concurrency\nOnly the worker drains the queue.\n"
    )
    manifest = build_source_manifest(tmp_path)
    state = tmp_path / ".zscope_knowledge/wiki"
    with WikiStore(state, project_brief_enabled=True) as store, SourceIndex() as index:
        index.rebuild(tmp_path, manifest)
        first = store.build_skeleton(tmp_path, manifest)
        svc = ProjectKnowledgeService(source_index=index, wiki_store=store, mode="active")
        card = svc.get_project_brief()
        assert card["system_overview"]["text"] == "Queues carry tickets."
        assert card["concurrency_model"][0]["text"].startswith("Only the worker")
        assert card["estimated_tokens"] <= 1000
        for entry in [card["system_overview"]] + [e for field in SECTIONS for e in card[field]]:
            assert entry["source_refs"] and all(
                index.knowledge_section(ref) for ref in entry["source_refs"]
            )
        context = validate_project_knowledge(svc.resolve_for_candidate({"function": "unrelated"}))
        evidence = build_validator_evidence_slice_v3({}, {"project_knowledge": context}, "")
        assert (
            evidence["project_knowledge"]["project_brief"]["system_overview"]
            == card["system_overview"]
        )
        assert "docref_" not in json.dumps(evidence.get("evidence_ref_catalog", {}))
        test_path = state / "revisions" / first.revision_id / "project_brief.json"
        assert json.loads(test_path.read_text()) == card
        assert store.build_skeleton(tmp_path, manifest).revision_id == first.revision_id
        assert json.loads(test_path.read_text()) == card
        assert (
            json.loads(
                store.connection.execute(
                    "SELECT brief_json FROM project_briefs WHERE revision_id=?",
                    (first.revision_id,),
                ).fetchone()[0]
            )
            == card
        )
        svc.save_human_overrides(["保留本项目的审核背景"])
        with pytest.raises(ValueError):
            svc.save_human_overrides(["甲" * 201])
        source.write_text("# System\nTickets now travel in batches.\n")
        second_manifest = build_source_manifest(tmp_path)
        store.build_skeleton(tmp_path, second_manifest)
        with SourceIndex() as second_index:
            second_index.rebuild(tmp_path, second_manifest)
            new = ProjectKnowledgeService(
                source_index=second_index, wiki_store=store, mode="active"
            ).get_project_brief()
            assert new["human_overrides"] == ["保留本项目的审核背景"]
            assert new["wiki_revision_id"] != card["wiki_revision_id"]
            assert (
                not new["concurrency_model"]
                and new["source_manifest_digest"] == second_manifest.source_manifest_digest
            )
        assert svc.get_project_brief() == card
        test_path.write_text("{}")
        assert not lint_revision(store, first.revision_id).passed


@pytest.mark.parametrize("enabled,document", [(False, True), (True, False)])
def test_brief_gate(tmp_path, enabled, document):
    if document:
        (tmp_path / "README.md").write_text("# Guide\nRules apply.")
    manifest = build_source_manifest(tmp_path)
    with (
        WikiStore(tmp_path / ".zscope_knowledge/wiki", project_brief_enabled=enabled) as store,
        SourceIndex() as index,
    ):
        index.rebuild(tmp_path, manifest)
        result = store.build_skeleton(tmp_path, manifest)
        assert not (store.revisions_root / result.revision_id / "project_brief.json").exists()
        assert (
            ProjectKnowledgeService(source_index=index, wiki_store=store).get_project_brief()
            is None
        )


def test_brief_model_cannot_invent_references_or_override_pins():
    ref = "docref_" + "a" * 32

    def chat_completion(messages, **kwargs):
        assert ref in json.loads(messages[1]["content"])
        entries = [
            {"field": "system_overview", "text": "A ticket queue.", "source_refs": [ref]},
            {"field": "trust_boundaries", "text": "Invented.", "source_refs": ["docref_unknown"]},
            {"field": "human_overrides", "text": "Invented.", "source_refs": [ref]},
        ]
        return {"choices": [{"message": {"content": json.dumps({"entries": entries})}}]}

    result = compile_brief(
        "wikirev_test",
        "sha256:" + "f" * 64,
        [
            {
                "ref_id": ref,
                "heading_path": ["Queue"],
                "excerpt": "Workers drain tickets.",
                "resolvable": True,
            }
        ],
        ["Keep this."],
        "2026-12-07T00:00:00Z",
        client=SimpleNamespace(chat_completion=chat_completion),
    )
    assert result["system_overview"] == {"text": "A ticket queue.", "source_refs": [ref]}
    assert result["trust_boundaries"] == [] and result["human_overrides"] == ["Keep this."]


def test_chinese_budget_keeps_six_sections_and_twelve_pins(tmp_path):
    sections = {
        "system_overview": ("项目概述", "系统负责接收和分派队列任务，工作线程按顺序处理每个请求。"),
        "trust_boundaries": (
            "信任边界",
            "入口负责验证调用方身份，后台工作线程只接收经过验证的任务。",
        ),
        "concurrency_model": (
            "并发模型",
            "每条队列只有一个工作线程负责消费，写入任务前需要持有队列锁。",
        ),
        "lifecycle_conventions": (
            "生命周期",
            "任务完成后由创建方回收资源，关闭队列之前必须等待消费者退出。",
        ),
        "deployment_assumptions": (
            "部署约束",
            "部署时每个实例使用独立的状态目录，重启后继续读取上次的状态。",
        ),
        "key_terms": ("术语", "任务票据代表一次已接收的请求，队列负责记录票据的处理顺序。"),
    }
    (tmp_path / "README.md").write_text(
        "\n".join(f"## {heading}\n{text}\n" for heading, text in sections.values())
    )
    pins = [(f"审核记录{i}，" + "请核对本项目的生命周期约定。" * 18)[:200] for i in range(12)]
    manifest = build_source_manifest(tmp_path)
    with (
        WikiStore(tmp_path / ".zscope_knowledge/wiki", project_brief_enabled=True) as store,
        SourceIndex() as index,
    ):
        store.save_human_overrides(pins)
        with pytest.raises(ValueError):
            store.save_human_overrides(pins + ["超出数量"])
        index.rebuild(tmp_path, manifest)
        revision = store.build_skeleton(tmp_path, manifest)
        svc = ProjectKnowledgeService(source_index=index, wiki_store=store, mode="active")
        card = svc.get_project_brief()
        for field, (_, text) in sections.items():
            entry = card[field] if field == "system_overview" else card[field][0]
            assert entry["text"] == text
            assert all(index.knowledge_section(ref) for ref in entry["source_refs"])
        assert card["human_overrides"] == pins
        encoded = json.dumps(card, ensure_ascii=False, separators=(",", ":"))
        assert (len(encoded) + 3) // 4 <= card["estimated_tokens"] <= 1000
        path = store.revisions_root / revision.revision_id / "project_brief.json"
        assert 8192 < path.stat().st_size <= 16384
        assert json.loads(path.read_text()) == card
        assert lint_revision(store, revision.revision_id).passed
        # Whitespace does not alter JSON equality. Check the byte limits in both stores.
        padding = " " * (16385 - path.stat().st_size)
        with store.connection:
            store.connection.execute(
                "UPDATE project_briefs SET brief_json=? WHERE revision_id=?",
                (path.read_text() + padding, revision.revision_id),
            )
        assert not lint_revision(store, revision.revision_id).passed
        with store.connection:
            store.connection.execute(
                "UPDATE project_briefs SET brief_json=? WHERE revision_id=?",
                (path.read_text(), revision.revision_id),
            )
        with path.open("a") as output:
            output.write(" " * 16384)
        assert not lint_revision(store, revision.revision_id).passed


def _compile_model_response(response, pins=()):
    ref = "docref_" + "a" * 32
    return compile_brief(
        "wikirev_test",
        "sha256:" + "f" * 64,
        [
            {
                "ref_id": ref,
                "heading_path": ["Glossary"],
                "excerpt": "原文术语。",
                "resolvable": True,
            }
        ],
        list(pins),
        "2026-12-07T00:00:00Z",
        client=SimpleNamespace(
            chat_completion=lambda **kw: {"choices": [{"message": {"content": response}}]}
        ),
    )


def test_fenced_model_entries_allow_distinct_list_items():
    ref = "docref_" + "a" * 32
    entries = [
        {"field": field, "text": text, "source_refs": [ref]}
        for field, texts in {
            "system_overview": ["总体描述。", "另一个概述。"],
            "trust_boundaries": [
                "入口核验。",
                "入口核验。",
                "隔离存储。",
                "校验消息。",
                "验证来源。",
                "超出上限。",
            ],
            "concurrency_model": ["单线程读。", "多线程写。"],
            "lifecycle_conventions": ["创建者持有。", "销毁前排空。"],
            "deployment_assumptions": ["部署在本地。", "每个实例独立。"],
        }.items()
        for text in texts
    ]
    response = "```json\n" + json.dumps({"entries": entries}, ensure_ascii=False) + "\n```"
    card = _compile_model_response(response)
    assert card["system_overview"]["text"] == "总体描述。"
    assert [e["text"] for e in card["trust_boundaries"]] == [
        "入口核验。",
        "隔离存储。",
        "校验消息。",
        "验证来源。",
    ]
    assert all(
        len(card[field]) == 2
        for field in ("concurrency_model", "lifecycle_conventions", "deployment_assumptions")
    )
    assert not card[
        "key_terms"
    ]  # The model omitted the glossary despite its source being available.


@pytest.mark.parametrize(
    "response",
    [
        "```json\n{invalid}\n```",
        '{"entries":[{"field":"trust_boundaries","text":"无来源","source_refs":["unknown"]}]}',
    ],
)
def test_model_without_valid_entries_uses_source_fallback(response):
    card = _compile_model_response(response)
    assert card["key_terms"][0]["text"] == "原文术语。"
    assert card["trust_boundaries"] == []


def test_entries_over_token_budget_are_omitted():
    entries = [
        {
            "field": field,
            "text": f"条目{i}" + "背景资料" * 44,
            "source_refs": ["docref_" + "a" * 32],
        }
        for field in SECTIONS
        for i in range(4)
    ]
    card = _compile_model_response(json.dumps({"entries": entries}))
    assert 0 < sum(len(card[field]) for field in SECTIONS) < len(entries)
    assert card["estimated_tokens"] <= 1000


def test_legacy_byte_estimate_requires_exact_match_and_valid_references():
    card = _compile_model_response("{}")
    ref = card["key_terms"][0]["source_refs"][0]
    pin = card["wiki_revision_id"], card["source_manifest_digest"]
    refs = {ref: {"resolvable": True}}
    legacy_bytes = len(
        json.dumps(
            {**card, "estimated_tokens": 1000}, ensure_ascii=False, separators=(",", ":")
        ).encode("utf-8")
    )
    legacy = {**card, "estimated_tokens": legacy_bytes}
    assert validate_brief(legacy, *pin, refs, allow_legacy_budget=True) == card
    assert legacy["estimated_tokens"] == legacy_bytes
    with pytest.raises(ValueError, match="budget"):
        validate_brief(
            {**legacy, "estimated_tokens": legacy_bytes - 1}, *pin, refs, allow_legacy_budget=True
        )
    with pytest.raises(ValueError, match="unresolvable"):
        validate_brief(legacy, *pin, {}, allow_legacy_budget=True)


def test_pin_only_changeset_preserves_model_entries_and_revision_identity(tmp_path):
    source = tmp_path / "README.md"
    source.write_text("# Queue\n原始文档首行。")
    manifest = build_source_manifest(tmp_path)
    calls = []

    def chat_completion(messages, **_):
        calls.append(messages)
        ref = next(iter(json.loads(messages[1]["content"])))
        entries = [{"field": "system_overview", "text": "由模型归纳的背景。", "source_refs": [ref]}]
        entries.extend(
            {"field": field, "text": f"约定{i}，" + "背景资料" * 44, "source_refs": [ref]}
            for field in ("concurrency_model", "lifecycle_conventions")
            for i in range(4)
        )
        return {"choices": [{"message": {"content": json.dumps({"entries": entries})}}]}

    with (
        WikiStore(tmp_path / ".zscope_knowledge/wiki", project_brief_enabled=True) as store,
        SourceIndex() as index,
    ):
        index.rebuild(tmp_path, manifest)
        store.brief_client = SimpleNamespace(chat_completion=chat_completion)
        compiler = WikiCompiler()
        skeleton = store.build_skeleton(tmp_path, manifest).revision_id
        initial = build_ingest_workset(manifest, source_index=index, base_revision_id=skeleton)
        parent = store.compile_and_apply(tmp_path, manifest, initial, compiler).revision_id

        def read_card(revision_id):
            return json.loads(
                (store.revisions_root / revision_id / "project_brief.json").read_text()
            )

        original = read_card(parent)
        assert original["system_overview"]["text"] == "由模型归纳的背景。"
        workset = build_ingest_workset(
            manifest, source_index=index, base_revision_id=parent, initial=False
        )
        changeset = compiler.compile(workset)
        children = []
        for pin in ("人工约定甲", "人工约定乙"):
            store.save_human_overrides([pin])
            child = store.apply_changeset(tmp_path, manifest, workset, changeset).revision_id
            card = read_card(child)
            for field in ("system_overview", *SECTIONS, "source_manifest_digest"):
                assert card[field] == original[field]
            assert card["human_overrides"] == [pin] and card["wiki_revision_id"] == child
            assert card["updated_at"] == store.revision_metadata(child)["created_at"]
            assert lint_revision(store, child).passed
            children.append(child)
            store.rollback(parent)
        assert children[0] != children[1]
        assert read_card(children[0])["human_overrides"] == ["人工约定甲"]
        assert read_card(parent) == original and len(calls) == 1

        store.save_human_overrides(["人工约定" * 50] * 12)
        with pytest.raises(ValueError, match="预算"):
            store.apply_changeset(tmp_path, manifest, workset, changeset)
        assert store.active_revision()["revision_id"] == parent
        assert read_card(parent) == original
        store.save_human_overrides([])

        # Even an empty workset must not carry forward a reference that no longer resolves.
        source.write_text("# Replacement\n新的文档首行。")
        replacement = build_source_manifest(tmp_path)
        index.rebuild(tmp_path, replacement)
        workset = build_ingest_workset(
            replacement, source_index=index, base_revision_id=parent, initial=False
        )
        child = store.compile_and_apply(tmp_path, replacement, workset, compiler).revision_id
        updated = read_card(child)
        assert updated["system_overview"]["text"] == "新的文档首行。"
        assert (
            updated["system_overview"]["source_refs"] != original["system_overview"]["source_refs"]
        )
        assert len(calls) == 1


def test_pin_only_maintenance_of_model_brief_without_constraints(tmp_path):
    source = tmp_path / "README.md"
    source.write_text("# 概述\n工作线程读取本地文档。")
    config = SimpleNamespace(
        project=SimpleNamespace(
            project_root=tmp_path, wiki=WikiConfig(mode="active", auto_maintain=True)
        )
    )

    def no_constraints(messages, terminal_tool_handler, **kwargs):
        result = terminal_tool_handler({"constraint_proposals": []})
        return {"terminal_tool_valid": result["valid"], "terminal_tool_payload": result["payload"]}

    def summarize(messages, **kwargs):
        ref = next(iter(json.loads(messages[-1]["content"])))
        entry = {
            "field": "system_overview",
            "text": "系统在本地完成文档读取。",
            "source_refs": [ref],
        }
        return {"choices": [{"message": {"content": json.dumps({"entries": [entry]})}}]}

    client = SimpleNamespace(run_conversation_with_tools=no_constraints, chat_completion=summarize)
    first = Analyzer.build_project_knowledge_service(config, {"wiki_compiler": client})
    try:
        original = first.get_project_brief()
        assert original["system_overview"]["text"] == "系统在本地完成文档读取。"
        assert (
            first.wiki_store.connection.execute("SELECT count(*) FROM constraints").fetchone()[0]
            == 0
        )
        first.save_human_overrides(["保留审批记录。"])
    finally:
        Analyzer.close_project_knowledge_service(first)

    maintained = Analyzer.build_project_knowledge_service(config, {})
    try:
        card = maintained.get_project_brief()
        assert card["system_overview"] == original["system_overview"]
        assert card["wiki_revision_id"] != original["wiki_revision_id"]
        assert card["human_overrides"] == ["保留审批记录。"]
    finally:
        Analyzer.close_project_knowledge_service(maintained)

    source.write_text("# 更新后\n工作线程接收远程文档。")
    changed = Analyzer.build_project_knowledge_service(config, {})
    try:
        assert changed.get_project_brief()["system_overview"]["text"] == "工作线程接收远程文档。"
    finally:
        Analyzer.close_project_knowledge_service(changed)


def test_wiki_config_direct_accepts_relative_imports_and_positive_pages():
    config = WikiConfig(imports_dir="docs/imports", vision_max_pages_per_doc=1)
    assert config.imports_dir == "docs/imports" and config.vision_max_pages_per_doc == 1


@pytest.mark.parametrize(
    "path", [None, "", ".", "/outside", "docs/../outside", r"C:\outside", r"..\outside"]
)
def test_wiki_config_direct_rejects_invalid_imports_dir(path):
    with pytest.raises(ValueError, match="imports_dir"):
        WikiConfig(imports_dir=path)


@pytest.mark.parametrize("pages", [0, -1, True, 1.5])
def test_wiki_config_direct_rejects_invalid_vision_limit(pages):
    with pytest.raises(ValueError, match="vision_max_pages_per_doc"):
        WikiConfig(vision_max_pages_per_doc=pages)
