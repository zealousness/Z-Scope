from __future__ import annotations

import json
from pathlib import Path

import pytest

from zscope.wiki.source_manifest import build_source_manifest
from zscope.wiki.compiler import (
    ChangeSetValidationError,
    WikiCompiler,
    build_document_workset,
    build_ingest_plan,
    build_ingest_workset,
    validate_batch_changeset,
)
from zscope.wiki.events import replay_audit_events
from zscope.wiki.ingestion.registry import ImportRegistry
from zscope.wiki.lint import LintResult, lint_revision
from zscope.wiki.maintenance import compare_manifests
from zscope.wiki.source_index import SourceIndex
from zscope.wiki.store.revision_store import HEADINGS, WikiChangeSetApplyError, WikiStore
from zscope.wiki.service import ProjectKnowledgeService, validate_project_knowledge

FIXTURE = Path(__file__).parent / "fixtures" / "wiki_project"


def write_large_wiki_corpus(root: Path) -> None:
    docs = root / "docs"
    docs.mkdir()
    for i in range(64):
        symbols = " ".join(f"`api_{i}_{j}`" for j in range(24))
        (docs / f"guide-{i:02d}.md").write_text(
            f"# Guide {i}\n\nThe module:src/net contract covers {symbols}.\n", encoding="utf-8"
        )


def _provider_result(workset, subject, *, kind="api"):
    source_id = (workset["added_source_ids"] or workset["changed_source_ids"])[0]
    ref_id = workset["allowed_source_refs"][0]
    return {
        "schema_version": "zscope.wiki-changeset.v1",
        "workset_id": workset["workset_id"],
        "base_revision_id": workset["base_revision_id"],
        "outcome": "changed",
        "source_results": [{
            "source_ref": source_id,
            "extraction_status": "constraints_found",
            "source_refs_used": [ref_id],
            "reason": "documented contract",
        }],
        "constraint_proposals": [{
            "schema_version": "zscope.project-constraint-proposal.v1",
            "subject_id": subject,
            "subject_kind": kind,
            "kind": "input_range",
            "statement": "Inputs must be between 0 and 255.",
            "normativity": "required",
            "source_refs": [ref_id],
        }],
        "summary": "fixture",
    }


@pytest.mark.parametrize("api", ["publish", "plan", "workset"])
def test_wiki_wall_budget_spans_documents_and_preserves_parent(tmp_path, monkeypatch, api):
    from zscope.common import cancellation
    from zscope.wiki.compiler import CompilerChunkTimeout

    docs = tmp_path / "project" / "docs"
    docs.mkdir(parents=True)
    for name in ("a", "b", "c"):
        (docs / f"{name}.md").write_text(f"# {name}\n\n`api_example` accepts zero.\n")
    manifest = build_source_manifest(docs.parent, project_id="fixture")
    assert len(manifest.accepted) == 3
    calls = []
    clock = [100.0]

    def provider(child):
        calls.append(child["added_source_ids"][0])
        clock[0] += 0.6
        return _provider_result(child, "api:api_example")

    with SourceIndex() as index, WikiStore(tmp_path / "wiki") as store:
        index.rebuild(docs.parent, manifest=manifest)
        store.source_index = index
        parent = store.build_skeleton(docs.parent, manifest)
        before = store.active_path.read_bytes()
        plan = build_ingest_plan(manifest, base_revision_id=parent.revision_id, max_wall_seconds=1)
        workset = build_ingest_workset(manifest, source_index=index, max_wall_seconds=1)
        compiler = WikiCompiler(provider)
        monkeypatch.setattr(cancellation.time, "monotonic", lambda: clock[0])
        session = cancellation.CancellationToken(timeout_seconds=60)
        with cancellation.bind_cancellation_token(session):
            with pytest.raises(CompilerChunkTimeout, match="max_wall_seconds"):
                if api == "publish":
                    store.compile_and_apply(docs.parent, manifest, plan, compiler)
                elif api == "plan":
                    compiler.compile_plan(plan, source_index=index)
                else:
                    compiler.compile(workset)
            assert cancellation.current_cancellation_token() is session
            assert not session.is_cancelled()
        assert len(calls) == 2
        assert store.active_path.read_bytes() == before


@pytest.mark.parametrize("sections", [1, 40], ids=["single", "parallel"])
def test_ingest_plan_preserves_cancellation_and_does_not_publish(
    tmp_path, sections
):
    from zscope.common.cancellation import (
        CancellationError, CancellationToken, bind_cancellation_token, current_cancellation_token,
    )
    from zscope.wiki.compiler.chunker import build_document_chunk_worksets

    project = tmp_path / "project"
    docs = project / "docs"
    docs.mkdir(parents=True)
    (docs / "guide.md").write_text(
        "".join(f"## Part {i}\n\n`api_example` must accept zero. " + ("Details. " * 500) + "\n\n"
                for i in range(sections)),
        encoding="utf-8",
    )
    manifest = build_source_manifest(project, project_id="fixture")
    token = CancellationToken()
    observed = []

    def provider(workset):
        observed.append(current_cancellation_token())
        token.cancel("stop_wiki")
        return _provider_result(workset, "api:api_example")

    with SourceIndex() as index, WikiStore(tmp_path / "wiki") as store:
        index.rebuild(project, manifest=manifest)
        store.source_index = index
        initial = store.build_skeleton(project, manifest)
        before = store.active_path.read_bytes()
        plan = build_ingest_plan(manifest, base_revision_id=initial.revision_id)
        source_id = plan.added_source_ids[0]
        chunks = build_document_chunk_worksets(plan, source_index=index, source_id=source_id)
        assert (len(chunks) == 1) == (sections == 1)
        with bind_cancellation_token(token), pytest.raises(CancellationError, match="stop_wiki"):
            store.compile_and_apply(project, manifest, plan, WikiCompiler(provider))
        assert observed and all(value is token for value in observed)
        assert store.active_path.read_bytes() == before
        assert not list(store.staging_root.iterdir())


@pytest.mark.parametrize("use_model", [False, True], ids=["offline", "model"])
def test_plan_publishes_large_corpus_as_one_revision(tmp_path, use_model):
    root = tmp_path / "project"
    root.mkdir()
    write_large_wiki_corpus(root)
    ImportRegistry(root).import_bytes(
        "manual.md", b"# Manual\n\nThe module:src/net contract applies here.\n",
        scope_paths=["src/net/**"],
    )
    manifest = build_source_manifest(root, project_id="fixture")
    assert len(manifest.accepted) == 65
    calls = []

    def provider(workset):
        calls.append(workset)
        return _provider_result(workset, "project:fixture", kind="project")

    with SourceIndex() as index, WikiStore(tmp_path / "wiki") as store:
        index.rebuild(root, manifest=manifest)
        with pytest.raises(ValueError, match="maxItems|too long"):
            build_ingest_workset(manifest, source_index=index)
        plan = build_ingest_plan(manifest)
        if use_model:
            store.source_index = index
        result = store.compile_and_apply(root, manifest, plan, WikiCompiler(provider if use_model else None))
        assert result.outcome == ("changed" if use_model else "background_only")
        assert store.active_revision()["revision_id"] == result.revision_id
        assert [path.name for path in store.revisions_root.iterdir()] == [result.revision_id]
        assert lint_revision(store).passed
        events = replay_audit_events(store.audit_events_path).events
        assert [event["revision_id"] for event in events if event["event_type"] == "publish"] == [result.revision_id]
        if use_model:
            assert len(calls) == len(manifest.accepted)
            assert len(set().union(*(set(call["allowed_subject_ids"]) for call in calls))) > 4096
            for call in calls:
                [source] = call["added_source_ids"]
                assert {section["source_id"] for section in call["source_sections"]} == {source}
            [constraint] = json.loads(
                (store.revisions_root / result.revision_id / "constraints.json").read_text()
            )
            assert len(constraint["source_refs"]) == len(manifest.accepted)
            assert constraint["scope"]["module_ids"] == ["module:src/net"]
            assert constraint["scope"]["path_globs"] == ["src/net/**"]
        else:
            assert calls == [] and result.constraints_created == 0


@pytest.mark.parametrize("tamper", ["foreign_subject", "mixed_subject", "foreign_result_ref"])
def test_batch_validation_rejects_cross_document_provenance(tmp_path, tamper):
    root = tmp_path / "project"
    docs = root / "docs"
    docs.mkdir(parents=True)
    (docs / "a.md").write_text("# A\n\n`alpha` must accept zero.\n", encoding="utf-8")
    (docs / "b.md").write_text("# B\n\n`beta` must accept zero.\n", encoding="utf-8")
    manifest = build_source_manifest(root, project_id="fixture")
    a, b = (source.source_id for source in manifest.accepted)
    with SourceIndex() as index, WikiStore(tmp_path / "wiki") as store:
        index.rebuild(root, manifest=manifest)
        parent = store.build_skeleton(root, manifest)
        before = store.active_path.read_bytes()
        plan = build_ingest_plan(manifest, base_revision_id=parent.revision_id)
        worksets = {
            source: build_document_workset(plan, source_index=index, source_id=source)
            for source in (a, b)
        }
        changeset = WikiCompiler(
            lambda child: _provider_result(child, "api:alpha" if a in child["added_source_ids"] else "api:beta")
        ).compile_plan(plan, source_index=index)
        a_ref, b_ref = (worksets[source]["allowed_source_refs"][0] for source in (a, b))
        proposal = next(p for p in changeset["constraint_proposals"] if p["subject_id"] == "api:alpha")
        if tamper == "foreign_subject":
            proposal["source_refs"] = [b_ref]
        elif tamper == "mixed_subject":
            proposal["source_refs"] = [a_ref, b_ref]
        else:
            result = next(item for item in changeset["source_results"] if item["source_ref"] == a)
            result["source_refs_used"].append(b_ref)
        message = "source_refs_used" if tamper == "foreign_result_ref" else "subject escapes"
        with pytest.raises(ChangeSetValidationError, match=message):
            validate_batch_changeset(
                changeset, plan, ref_to_source={a_ref: a, b_ref: b},
                allowed_subjects_for_source=lambda source: worksets[source]["allowed_subject_ids"],
            )
        with pytest.raises(WikiChangeSetApplyError, match=message):
            store.apply_changeset(root, manifest, plan, changeset)
        assert store.active_path.read_bytes() == before
        assert list(store.staging_root.iterdir()) == []


def test_plan_quarantines_failed_batch_before_projecting_current_refs(tmp_path, monkeypatch):
    manifest = build_source_manifest(FIXTURE, project_id="fixture")
    with SourceIndex() as index, WikiStore(tmp_path / "wiki") as store:
        index.rebuild(FIXTURE, manifest=manifest)
        store.source_index = index
        parent = store.build_skeleton(FIXTURE, manifest)
        plan = build_ingest_plan(manifest, base_revision_id=parent.revision_id)
        failed_source = plan.added_source_ids[0]
        calls = []

        def provider(workset):
            [source] = workset["added_source_ids"]
            calls.append(source)
            if source == failed_source:
                raise RuntimeError("model did not finish")
            return _provider_result(workset, "project:fixture", kind="project")

        def unexpected_projection(*args):
            pytest.fail("quarantine must not build the revision ref catalog")

        monkeypatch.setattr(store, "_source_ref", unexpected_projection)
        before = store.active_path.read_bytes()
        result = store.compile_and_apply(FIXTURE, manifest, plan, WikiCompiler(provider))
        assert set(calls) == set(plan.added_source_ids) and len(calls) > 1
        assert result.outcome == "extraction_failed" and result.constraints_created == 0
        assert store.active_path.read_bytes() == before
        assert list(store.staging_root.iterdir()) == []
        events = store.audit_events_path.read_text(encoding="utf-8").splitlines()
        assert json.loads(events[-1])["status"] == "quarantined"
        assert json.loads(events[-1])["workset_id"] == plan.workset_id


def test_plan_refresh_and_mixed_delta_preserve_stale_propagation(tmp_path):
    root = tmp_path / "project"
    docs = root / "docs"
    docs.mkdir(parents=True)
    for name in ("remove", "change", "keep"):
        (docs / f"{name}.md").write_text(f"# Contract\n\n`api_{name}` must accept zero.\n")
    initial_manifest = build_source_manifest(root, project_id="fixture")
    calls = []

    def provider(workset):
        path = workset["source_ref_catalog"][0]["relative_path"]
        calls.append(path)
        return _provider_result(workset, f"api:api_{Path(path).stem}")

    compiler = WikiCompiler(provider)
    with WikiStore(tmp_path / "wiki") as store:
        initial = build_ingest_plan(initial_manifest)
        seeded = store.compile_and_apply(root, initial_manifest, initial, compiler)
        assert seeded.constraints_created == 3
        calls.clear()

        # An excluded Markdown file changes the manifest without a source delta.
        (root / "AGENTS.md").write_text("# Repository instructions\n")
        refresh_manifest = build_source_manifest(root, project_id="fixture")
        assert refresh_manifest.source_manifest_digest != initial_manifest.source_manifest_digest
        noop = build_ingest_plan(refresh_manifest, base_revision_id=seeded.revision_id, initial=False)
        assert not (noop.added_source_ids or noop.changed_source_ids or noop.removed_source_ids)
        refreshed = store.compile_and_apply(root, refresh_manifest, noop, compiler)
        assert refreshed.revision_id != seeded.revision_id
        assert store.active_revision()["source_manifest_digest"] == refresh_manifest.source_manifest_digest
        assert calls == []

        (docs / "remove.md").unlink()
        (docs / "change.md").write_text("# Contract\n\n`api_change` must accept a zero value.\n")
        (docs / "add.md").write_text("# Contract\n\n`api_add` must accept zero.\n")
        manifest = build_source_manifest(root, project_id="fixture")
        delta = compare_manifests(refresh_manifest, manifest)
        assert len(delta.added_source_ids) == len(delta.changed_source_ids) == len(delta.removed_source_ids) == 1
        mixed = build_ingest_plan(
            manifest, base_revision_id=refreshed.revision_id, initial=False,
            added_source_ids=delta.added_source_ids, changed_source_ids=delta.changed_source_ids,
            removed_source_ids=delta.removed_source_ids,
        )
        result = store.compile_and_apply(root, manifest, mixed, compiler)
        assert sorted(calls) == ["docs/add.md", "docs/change.md"]
        directory = store.revisions_root / result.revision_id
        constraints = json.loads((directory / "constraints.json").read_text())
        assert {c["subject"]["canonical_id"]: c["status"] for c in constraints} == {
            "api:api_remove": "stale", "api:api_change": "active",
            "api:api_keep": "active", "api:api_add": "active",
        }
        refs = json.loads((directory / "refs.json").read_text())
        removed = [ref for ref in refs if ref["source_id"] in delta.removed_source_ids]
        assert removed and all(not ref["resolvable"] for ref in removed)
        assert lint_revision(store).passed


def _linked_page(page_id: str, target_id: str, ref_id: str) -> str:
    values = {
        "摘要": f"中文页面 {page_id}。[[{target_id}|相关页面]]",
        "适用范围和模块边界": "适用于当前项目。",
        "已声明约束": "本次只维护背景页面。",
        "限定条件、例外和常见误报模式": "背景说明不是漏洞证明。",
        "冲突与未决问题": "暂无。",
        "来源索引": f"- [{ref_id}] README.md",
    }
    return "\n".join(f"## {heading}\n\n{values[heading]}\n" for heading in HEADINGS)


def test_deterministic_skeleton_publishes_refs_without_generated_pages(tmp_path: Path) -> None:
    manifest = build_source_manifest(
        FIXTURE, project_id="fixture", created_at="2026-01-01T00:00:00Z"
    )
    state = tmp_path / ".zscope_knowledge" / "wiki"
    with WikiStore(state) as store:
        result = store.build_skeleton(FIXTURE, manifest)
        assert result.outcome == "background_only"
        assert result.constraints_created == 0
        assert result.page_count == 0
        assert result.document_ref_count > 0
        active = store.active_revision()
        assert active and active["revision_id"] == result.revision_id
        revision = json.loads(
            (state / "revisions" / result.revision_id / "revision.json").read_text()
        )
        assert revision["compiler"]["kind"] == "deterministic"
        assert revision["lint"] == {"status": "passed", "errors": 0, "warnings": 0}
        pages = list((state / "revisions" / result.revision_id / "pages").rglob("*.md"))
        assert pages == []
        assert (state / "revisions" / result.revision_id / "index.md").is_file()
        refs = json.loads((state / "revisions" / result.revision_id / "refs.json").read_text())
        assert refs and all(ref["ref_id"].startswith("docref_") for ref in refs)
        log_text = (state / "log.md").read_text(encoding="utf-8")
        assert "event=1 type=publish status=succeeded" in log_text
        assert f"revision={result.revision_id}" in log_text
        events = [
            json.loads(line)
            for line in (state / "audit-events.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        assert events[0]["schema_version"] == "zscope.wiki-event.v1"
        assert events[0]["event_type"] == "publish"
        assert events[0]["previous_event_digest"] is None


@pytest.mark.parametrize("use_plan", [False, True], ids=["workset", "plan"])
def test_removed_only_update_publishes_stale_projection_without_llm_content(
    tmp_path: Path, use_plan: bool,
) -> None:
    before_root = tmp_path / "before"
    after_root = tmp_path / "after"
    import shutil

    shutil.copytree(FIXTURE, before_root)
    shutil.copytree(before_root, after_root)
    before = build_source_manifest(
        before_root, project_id="fixture", created_at="2026-01-01T00:00:00Z"
    )
    removed_source_id = next(
        item.source_id
        for item in before.accepted
        if item.relative_path == "docs/api-limits-legacy.md"
    )
    (after_root / "docs/api-limits-legacy.md").unlink()
    after = build_source_manifest(
        after_root, project_id="fixture", created_at="2026-01-01T00:00:00Z"
    )
    assert removed_source_id not in {item.source_id for item in after.accepted}

    with (
        SourceIndex(tmp_path / "before.db") as old_index,
        SourceIndex(tmp_path / "after.db") as new_index,
        WikiStore(tmp_path / "wiki") as store,
    ):
        old_index.rebuild(before_root, manifest=before)
        first = store.build_skeleton(before_root, before)
        removed_ref_id = store.connection.execute(
            "SELECT ref_id FROM document_refs WHERE revision_id=? AND source_id=? LIMIT 1",
            (first.revision_id, removed_source_id),
        ).fetchone()["ref_id"]

        # Seed one active documented constraint so the removal path proves
        # deterministic stale propagation without using the LLM.
        seed_workset = build_ingest_workset(
            before,
            source_index=old_index,
            base_revision_id=first.revision_id,
            changed_source_ids=[removed_source_id],
        )
        seed_constraint = {
            "schema_version": "zscope.wiki-changeset.v1",
            "workset_id": seed_workset["workset_id"],
            "base_revision_id": first.revision_id,
            "outcome": "changed",
            "source_results": [
                {
                    "source_ref": removed_source_id,
                    "extraction_status": "constraints_found",
                    "source_refs_used": [removed_ref_id],
                    "reason": "seed",
                }
            ],
            "constraint_proposals": [
                {
                    "schema_version": "zscope.project-constraint-proposal.v1",
                    "subject_id": "api:parse_byte",
                    "subject_kind": "api",
                    "kind": "input_range",
                    "statement": "parse_byte accepts 0..255",
                    "normativity": "required",
                    "source_refs": [removed_ref_id],
                }
            ],
            "summary": "seed",
        }
        seeded = store.apply_changeset(before_root, before, seed_workset, seed_constraint)

        new_index.rebuild(after_root, manifest=after)
        delta = dict(base_revision_id=seeded.revision_id, removed_source_ids=[removed_source_id])
        if use_plan:
            workset = build_ingest_plan(after, **delta)
            store.source_index = new_index
        else:
            workset = build_ingest_workset(after, source_index=new_index, **delta)
        calls = []

        def provider(_workset):
            calls.append(True)
            raise AssertionError("removed-only update must not invoke the LLM")

        result = store.compile_and_apply(
            after_root,
            after,
            workset,
            WikiCompiler(provider),
        )

        assert calls == []
        assert result.revision_id != seeded.revision_id
        assert result.outcome == "background_only"
        assert store.active_revision()["revision_id"] == result.revision_id
        assert store.active_revision()["source_manifest_digest"] == after.source_manifest_digest
        assert result.constraints_created == 0
        ref = store.connection.execute(
            "SELECT ref_json FROM document_refs WHERE revision_id=? AND ref_id=?",
            (result.revision_id, removed_ref_id),
        ).fetchone()
        assert ref is not None
        assert json.loads(ref["ref_json"])["resolvable"] is False
        constraint = store.connection.execute(
            "SELECT constraint_id, constraint_json FROM constraints WHERE revision_id=?",
            (result.revision_id,),
        ).fetchone()
        assert constraint is not None
        assert constraint["constraint_id"].startswith("constraint_")
        assert json.loads(constraint["constraint_json"])["status"] == "stale"
        assert store.connection.execute(
            "SELECT COUNT(*) AS count FROM pages WHERE revision_id=?",
            (result.revision_id,),
        ).fetchone()["count"] == 0


def test_rollback_switches_active_pointer_without_rebuilding(tmp_path: Path) -> None:
    manifest = build_source_manifest(
        FIXTURE, project_id="fixture", created_at="2026-01-01T00:00:00Z"
    )
    state = tmp_path / "wiki"
    with WikiStore(state) as store:
        first = store.build_skeleton(FIXTURE, manifest, revision_id="wikirev_first")
        second = store.build_skeleton(FIXTURE, manifest, revision_id="wikirev_second")
        assert store.active_revision()["revision_id"] == second.revision_id
        restored = store.rollback(first.revision_id)
        assert restored["revision_id"] == first.revision_id
        assert (state / "revisions" / first.revision_id).is_dir()
        events = [
            json.loads(line)
            for line in (state / "audit-events.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        assert events[-1]["event_type"] == "rollback"
        assert events[-1]["previous_event_digest"] == events[-2]["event_digest"]
        replay = replay_audit_events(state / "audit-events.jsonl")
        assert replay.passed
        assert replay.active_revision_id == first.revision_id
        (state / "log.md").write_text("tampered\n", encoding="utf-8")
        rebuilt = store.rebuild_log_from_events()
        assert rebuilt["active_revision_id"] == first.revision_id
        assert "type=rollback status=rolled_back" in (state / "log.md").read_text(encoding="utf-8")


def test_validated_changeset_is_merged_into_new_revision(tmp_path: Path) -> None:
    manifest = build_source_manifest(
        FIXTURE, project_id="fixture", created_at="2026-01-01T00:00:00Z"
    )
    state = tmp_path / "wiki"
    with SourceIndex(tmp_path / "source.db") as index, WikiStore(state) as store:
        index.rebuild(FIXTURE, manifest=manifest)
        first = store.build_skeleton(FIXTURE, manifest)
        source_id = manifest.accepted[0].source_id
        ref_id = store.connection.execute(
            "SELECT ref_id FROM document_refs WHERE revision_id=? AND source_id=? "
            "ORDER BY ref_id LIMIT 1",
            (first.revision_id, source_id),
        ).fetchone()["ref_id"]
        workset = build_ingest_workset(
            manifest,
            source_index=index,
            base_revision_id=first.revision_id,
            changed_source_ids=[source_id],
        )
        changeset = {
            "schema_version": "zscope.wiki-changeset.v1",
            "workset_id": workset["workset_id"],
            "base_revision_id": first.revision_id,
            "outcome": "changed",
            "source_results": [
                {
                    "source_ref": source_id,
                    "extraction_status": "constraints_found",
                    "source_refs_used": [ref_id],
                    "reason": "provider",
                }
            ],
            "constraint_proposals": [
                    {
                        "schema_version": "zscope.project-constraint-proposal.v1",
                        "subject_id": "api:parse_byte",
                        "subject_kind": "api",
                    "kind": "input_range",
                    "statement": "parse_byte accepts 0..255",
                    "normativity": "required",
                    "source_refs": [ref_id],
                }
            ],
            "summary": "provider result",
        }
        result = store.apply_changeset(FIXTURE, manifest, workset, changeset)
        assert result.outcome == "changed"
        assert result.constraint_count == 1
        assert store.active_revision()["revision_id"] == result.revision_id
        rows = store.connection.execute(
            "SELECT constraint_id, constraint_json FROM constraints WHERE revision_id=?",
            (result.revision_id,),
        ).fetchall()
        assert len(rows) == 1
        materialized = json.loads(rows[0]["constraint_json"])
        assert rows[0]["constraint_id"].startswith("constraint_")
        assert materialized["status"] == "active"
        assert materialized["authority"] == "documented_contract"
        assert "normalized_value" not in materialized
        assert "page_refs" not in materialized
        service = ProjectKnowledgeService(
            source_index=index,
            wiki_store=store,
            source_manifest_digest=manifest.source_manifest_digest,
            mode="active",
        )
        context = service.resolve_for_candidate(
            {
                "project_id": "fixture",
                "subject_id": "parse_byte",
                "fact_kind": "value_range",
                "relative_file": "src/parser.c",
            }
        )
        assert context["resolution_mode"] == "wiki"
        assert context["constraints"][0]["constraint_id"] == rows[0]["constraint_id"]
        assert validate_project_knowledge(context)["context_digest"].startswith("sha256:")


def test_constraint_only_changeset_does_not_publish_pages(tmp_path: Path) -> None:
    manifest = build_source_manifest(
        FIXTURE, project_id="fixture", created_at="2026-01-01T00:00:00Z"
    )
    state = tmp_path / "wiki"
    with SourceIndex(tmp_path / "source.db") as index, WikiStore(state) as store:
        index.rebuild(FIXTURE, manifest=manifest)
        first = store.build_skeleton(FIXTURE, manifest)
        source_id = manifest.accepted[0].source_id
        workset = build_ingest_workset(
            manifest,
            source_index=index,
            base_revision_id=first.revision_id,
            changed_source_ids=[source_id],
        )
        ref_id = workset["allowed_source_refs"][0]
        changeset = {
            "schema_version": "zscope.wiki-changeset.v1",
            "workset_id": workset["workset_id"],
            "base_revision_id": first.revision_id,
            "outcome": "changed",
            "source_results": [
                {
                    "source_ref": source_id,
                    "extraction_status": "constraints_found",
                    "source_refs_used": [ref_id],
                    "reason": "one documented constraint",
                }
            ],
            "constraint_proposals": [
                    {
                        "schema_version": "zscope.project-constraint-proposal.v1",
                        "subject_id": "api:parse_byte",
                        "subject_kind": "api",
                    "kind": "input_range",
                    "statement": "parse_byte accepts 0..255",
                    "normativity": "required",
                    "source_refs": [ref_id],
                }
            ],
            "summary": "one documented constraint",
        }
        result = store.compile_and_apply(
            FIXTURE,
            manifest,
            workset,
            WikiCompiler(lambda _workset: changeset),
        )

        assert result.constraint_count == 1
        published = store.connection.execute(
            "SELECT COUNT(*) AS count FROM pages WHERE revision_id=?",
            (result.revision_id,),
        ).fetchone()
        assert published["count"] == 0
        assert 'schema_version: "zscope.wiki-index.v1"' in (
            store.revisions_root / result.revision_id / "index.md"
        ).read_text(encoding="utf-8")


def test_failed_changeset_keeps_previous_active_revision(tmp_path: Path) -> None:
    manifest = build_source_manifest(
        FIXTURE, project_id="fixture", created_at="2026-01-01T00:00:00Z"
    )
    with WikiStore(tmp_path / "wiki") as store:
        first = store.build_skeleton(FIXTURE, manifest)
        failed = {
            "schema_version": "zscope.wiki-changeset.v1",
            "workset_id": "workset_failed",
            "base_revision_id": first.revision_id,
            "outcome": "extraction_failed",
            "source_results": [
                {
                    "source_ref": "docsrc_none",
                    "extraction_status": "extraction_failed",
                    "source_refs_used": [],
                    "reason": "provider unavailable",
                }
            ],
            "constraint_proposals": [],
            "summary": "failed",
        }
        # The workset identity is checked before publishing; a failed provider
        # therefore cannot move the active pointer or create a revision.
        import pytest
        from zscope.wiki.store.revision_store import WikiChangeSetApplyError

        with pytest.raises(WikiChangeSetApplyError):
            store.apply_changeset(
                FIXTURE,
                manifest,
                {
                    "workset_id": "workset_other",
                    "base_revision_id": first.revision_id,
                    "target_page_ids": [],
                    "allowed_source_refs": [],
                },
                failed,
            )
        assert store.active_revision()["revision_id"] == first.revision_id


def test_new_page_slug_is_safe_when_page_id_contains_underscores(tmp_path: Path) -> None:
    manifest = build_source_manifest(
        FIXTURE,
        project_id="fixture",
        created_at="2026-01-01T00:00:00Z",
    )
    with SourceIndex(tmp_path / "source.db") as index, WikiStore(tmp_path / "wiki") as store:
        index.rebuild(FIXTURE, manifest=manifest)
        first = store.build_skeleton(FIXTURE, manifest)
        source_id = manifest.accepted[0].source_id
        ref_id = store.connection.execute(
            "SELECT ref_id FROM document_refs WHERE revision_id=? AND source_id=? "
            "ORDER BY ref_id LIMIT 1",
            (first.revision_id, source_id),
        ).fetchone()["ref_id"]
        workset = build_ingest_workset(
            manifest,
            source_index=index,
            base_revision_id=first.revision_id,
            changed_source_ids=[source_id],
            target_page_ids=["page_project"],
        )
        changeset = {
            "schema_version": "zscope.wiki-changeset.v1",
            "workset_id": workset["workset_id"],
            "base_revision_id": first.revision_id,
            "outcome": "background_only",
            "source_results": [
                {
                    "source_ref": source_id,
                    "extraction_status": "no_constraints_found",
                    "source_refs_used": [ref_id],
                    "reason": "background updated",
                }
            ],
            "constraint_proposals": [],
            "summary": "background only",
        }

        result = store.apply_changeset(FIXTURE, manifest, workset, changeset)
        assert store.connection.execute(
            "SELECT COUNT(*) AS count FROM pages WHERE revision_id=?",
            (result.revision_id,),
        ).fetchone()["count"] == 0
        assert lint_revision(store, result.revision_id).passed


def test_program_summary_does_not_change_revision_identity(tmp_path: Path) -> None:
    manifest = build_source_manifest(
        FIXTURE, project_id="fixture", created_at="2026-01-01T00:00:00Z"
    )
    with SourceIndex(tmp_path / "source.db") as index:
        index.rebuild(FIXTURE, manifest=manifest)
        with WikiStore(tmp_path / "wiki-a") as store_a, WikiStore(tmp_path / "wiki-b") as store_b:
            first_a = store_a.build_skeleton(FIXTURE, manifest)
            first_b = store_b.build_skeleton(FIXTURE, manifest)
            assert first_a.revision_id == first_b.revision_id
            source_id = manifest.accepted[0].source_id
            workset = build_ingest_workset(
                manifest,
                source_index=index,
                base_revision_id=first_a.revision_id,
                changed_source_ids=[source_id],
            )
            ref_id = workset["allowed_source_refs"][0]

            def changeset(summary: str) -> dict:
                return {
                    "schema_version": "zscope.wiki-changeset.v1",
                    "workset_id": workset["workset_id"],
                    "base_revision_id": first_a.revision_id,
                    "outcome": "changed",
                    "source_results": [
                        {
                            "source_ref": source_id,
                            "extraction_status": "constraints_found",
                            "source_refs_used": [ref_id],
                            "reason": "provider",
                        }
                    ],
                    "constraint_proposals": [
                        {
                            "schema_version": "zscope.project-constraint-proposal.v1",
                            "subject_id": "api:parse_byte",
                            "subject_kind": "api",
                            "kind": "input_range",
                            "statement": "parse_byte accepts 0..255",
                            "normativity": "required",
                            "source_refs": [ref_id],
                        }
                    ],
                    "summary": summary,
                }

            result_a = store_a.apply_changeset(
                FIXTURE, manifest, workset, changeset("first deterministic summary")
            )
            result_b = store_b.apply_changeset(
                FIXTURE, manifest, workset, changeset("different wording")
            )
            assert result_a.revision_id == result_b.revision_id


def test_candidate_lint_failure_keeps_previous_active_revision(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = build_source_manifest(
        FIXTURE,
        project_id="fixture",
        created_at="2026-01-01T00:00:00Z",
    )
    with SourceIndex(tmp_path / "source.db") as index, WikiStore(tmp_path / "wiki") as store:
        index.rebuild(FIXTURE, manifest=manifest)
        first = store.build_skeleton(FIXTURE, manifest)
        source_id = manifest.accepted[0].source_id
        workset = build_ingest_workset(
            manifest,
            source_index=index,
            base_revision_id=first.revision_id,
            changed_source_ids=[source_id],
        )
        changeset = WikiCompiler().compile(workset)
        monkeypatch.setattr(
            "zscope.wiki.lint.lint_revision",
            lambda _store, _revision_id=None: LintResult(
                "failed",
                ("injected_candidate_failure",),
                (),
            ),
        )

        with pytest.raises(Exception, match="candidate revision lint failed"):
            store.apply_changeset(FIXTURE, manifest, workset, changeset)

        assert store.active_revision()["revision_id"] == first.revision_id
        failed_revisions = [
            path for path in store.revisions_root.iterdir() if path.name != first.revision_id
        ]
        assert len(failed_revisions) == 1
        failed = json.loads((failed_revisions[0] / "revision.json").read_text(encoding="utf-8"))
        assert failed["active"] is False
        assert failed["lint"]["status"] == "failed"
        replay = replay_audit_events(store.audit_events_path)
        assert replay.passed
        assert replay.active_revision_id == first.revision_id
        assert "status=failed" in store.log_path.read_text(encoding="utf-8")


def test_active_pointer_failpoint_keeps_old_pointer_and_marks_new_revision_failed(
    tmp_path: Path, monkeypatch
) -> None:
    manifest = build_source_manifest(
        FIXTURE, project_id="fixture", created_at="2026-01-01T00:00:00Z"
    )
    with WikiStore(tmp_path / "wiki") as store:
        first = store.build_skeleton(FIXTURE, manifest)
        original = store._publish_active

        def fail_once(*args, **kwargs):
            raise OSError("injected active pointer failure")

        monkeypatch.setattr(store, "_publish_active", fail_once)
        with pytest.raises(Exception, match="active pointer publish failed"):
            store.build_skeleton(FIXTURE, manifest, revision_id="wikirev_failpoint")
        assert store.active_revision()["revision_id"] == first.revision_id
        failed = json.loads(
            (tmp_path / "wiki" / "revisions" / "wikirev_failpoint" / "revision.json").read_text(
                encoding="utf-8"
            )
        )
        assert failed["active"] is False
        assert failed["lint"]["status"] == "failed"
        monkeypatch.setattr(store, "_publish_active", original)


def test_store_rejects_untrusted_revision_ids_before_path_access(tmp_path: Path) -> None:
    manifest = build_source_manifest(
        FIXTURE,
        project_id="fixture",
        created_at="2026-01-01T00:00:00Z",
    )
    state = tmp_path / "wiki"
    with WikiStore(state) as store:
        with pytest.raises(ValueError, match="revision id"):
            store.build_skeleton(
                FIXTURE,
                manifest,
                revision_id="../../outside",
            )
        with pytest.raises(ValueError, match="revision id"):
            store.rollback("../../outside")

    assert not (tmp_path / "outside.tmp").exists()


def test_store_enforces_max_constraints_as_revision_total(tmp_path: Path) -> None:
    manifest = build_source_manifest(
        FIXTURE, project_id="fixture", created_at="2026-01-01T00:00:00Z"
    )
    with SourceIndex(tmp_path / "source.db") as index, WikiStore(tmp_path / "wiki") as store:
        index.rebuild(FIXTURE, manifest=manifest)
        first = store.build_skeleton(FIXTURE, manifest)
        source_id = manifest.accepted[0].source_id
        workset = build_ingest_workset(
            manifest,
            source_index=index,
            base_revision_id=first.revision_id,
            changed_source_ids=[source_id],
            max_constraints=1,
        )
        ref_id = workset["allowed_source_refs"][0]
        proposals = [
            {
                "schema_version": "zscope.project-constraint-proposal.v1",
                "subject_id": "api:parse_byte",
                "subject_kind": "api",
                "kind": kind,
                "statement": statement,
                "normativity": "required",
                "source_refs": [ref_id],
            }
            for kind, statement in (
                ("input_range", "parse_byte accepts 0..255"),
                ("size_contract", "parse_byte output is bounded"),
            )
        ]
        changeset = {
            "schema_version": "zscope.wiki-changeset.v1",
            "workset_id": workset["workset_id"],
            "base_revision_id": first.revision_id,
            "outcome": "changed",
            "source_results": [
                {
                    "source_ref": source_id,
                    "extraction_status": "constraints_found",
                    "source_refs_used": [ref_id],
                    "reason": "test",
                }
            ],
            "constraint_proposals": proposals,
            "summary": "test",
        }
        with pytest.raises(Exception, match="max_constraints"):
            store.apply_changeset(FIXTURE, manifest, workset, changeset)
