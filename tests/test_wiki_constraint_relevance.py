"""L2 allowlists and ranked, revision-pinned Validator retrieval."""

from zscope.wiki.compiler.workset import build_ingest_workset, split_workset_by_document
from zscope.wiki.service import ProjectKnowledgeService, validate_project_knowledge
from zscope.wiki.source_index import SourceIndex
from zscope.wiki.source_manifest import build_source_manifest


def test_typed_subjects_must_appear_in_the_compiled_document(tmp_path):
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "contracts.md").write_text(
        "# Queue interface\n\nmodule:src/net topic:packet-life type:net::Packet "
        "config:queue.depth project:alpha. The caller must invoke `reserve()`.\n"
        "Invalid path module:../outside and an ordinary word Undeclared.\n"
    )
    (tmp_path / "README.md").write_text("# About\n\ntype:Other is documented only here.\n")
    manifest = build_source_manifest(tmp_path, project_id="fixture")
    with SourceIndex(tmp_path / "source.db") as index:
        index.rebuild(tmp_path, manifest=manifest)
        children = split_workset_by_document(build_ingest_workset(manifest, source_index=index))
    doc = next(
        c for c in children if any("reserve()" in s["excerpt"] for s in c["source_sections"])
    )
    allowed = set(doc["allowed_subject_ids"])
    assert {
        "module:src/net",
        "topic:packet-life",
        "type:net::Packet",
        "config:queue.depth",
        "project:alpha",
        "project:fixture",
        "api:reserve",
    } <= allowed
    assert not {"type:Other", "type:Undeclared", "module:../outside"} & allowed


def test_rank_combines_location_type_and_family_without_losing_scope_or_caps(tmp_path):
    (tmp_path / "README.md").write_text("# Overview\n\nThis project describes queue handling.\n")
    manifest = build_source_manifest(tmp_path, project_id="fixture")
    with SourceIndex(tmp_path / "source.db") as index:
        index.rebuild(tmp_path, manifest=manifest)
        svc = ProjectKnowledgeService(
            source_index=index,
            source_manifest_digest=manifest.source_manifest_digest,
            mode="active",
            compiler_available=True,
        )
        svc._pinned_revision_id = "wikirev_rank"
        ref = "docref_queue"
        svc._pinned_refs = {ref: {"resolvable": True}}

        def item(suffix, subject, kind, **extras):
            return {
                "constraint_id": "constraint_" + suffix,
                "subject": {
                    "kind": {"config": "configuration", "path": "symbol"}.get(
                        subject.partition(":")[0], subject.partition(":")[0]
                    ),
                    "canonical_id": subject,
                },
                "kind": kind,
                "authority": "documented_contract",
                "statement": "The documented assumption applies.",
                "normativity": "required",
                "status": "active",
                "source_refs": [ref],
                **extras,
            }

        constraints = [
            item("type", "type:Packet", "caller_precondition"),
            item("leaf", "module:src/net/rx", "size_contract"),
            item("parent", "module:src/net", "size_contract"),
            item("topic", "topic:wire-size", "input_range"),
            item("wrongmod", "module:src/network", "input_range"),
            item("wrongtopic", "topic:scheduler", "ownership_transfer"),
            item("stale", "type:Packet", "input_range", status="stale"),
            item("broken", "type:Packet", "size_contract", source_refs=["docref_missing"]),
            item("cross", "type:Packet", "size_contract", scope={"project_id": "other"}),
            item("wrongpath", "type:Packet", "size_contract", scope={"path_globs": ["tests/**"]}),
        ]
        svc._pinned_constraints = tuple(reversed(constraints))
        query = {
            "relative_file": "src/net/rx/read.c",
            "function": "read_frame",
            "struct_name": "Packet",
            "category": "buffer_overflow",
            "fact_kind": "input_format",
            "project_id": "fixture",
        }
        context = validate_project_knowledge(svc.resolve_for_candidate(query))
        assert [c["constraint_id"] for c in context["constraints"]] == [
            "constraint_type",
            "constraint_leaf",
            "constraint_parent",
            "constraint_topic",
        ]
        from_snippet = dict(query, struct_name=None, code_snippet="struct Packet *p = incoming;")
        assert (
            svc.resolve_for_candidate(from_snippet)["constraints"][0]["constraint_id"]
            == "constraint_type"
        )
        assert context["selection"]["ranking_version"] == "documented-constraint-rank.v3"
        svc._pinned_constraints = (
            item(
                "api",
                "api:read_frame",
                "caller_precondition",
                scope={"module_ids": ["module:decoder"]},
            ),
            item("cfg", "config:queue.depth", "input_range"),
            item("path", "path:src/net/rx/read.c", "input_range"),
        )
        result = svc.resolve_for_candidate(dict(query, subject_id="config:queue.depth"))
        assert {row["constraint_id"] for row in result["constraints"]} == {
            "constraint_api",
            "constraint_cfg",
            "constraint_path",
        }
        outside = svc.resolve_for_candidate(
            dict(query, module_id="other", relative_file="src/other.c")
        )
        assert outside["constraints"] == []
        svc._pinned_constraints = (item("legacy", "type:Packet", "size_contract"),)
        svc._pinned_refs[ref]["scope_paths"] = ["drivers/**"]
        assert not svc.resolve_for_candidate(query)["constraints"]
        assert svc.resolve_for_candidate(dict(query, relative_file="drivers/rx.c"))["constraints"]
        del svc._pinned_refs[ref]["scope_paths"]
        svc._pinned_constraints = tuple(
            item(str(i), "topic:wire-size", "size_contract", statement="x" * 160) for i in range(30)
        )
        default = svc.resolve_for_candidate(query)
        assert (
            len(default["constraints"]) == 20
            and default["selection"]["omitted_constraint_count"] == 10
        )
        assert default["selection"]["max_tokens"] == 4096
        bounded = svc.resolve_for_candidate(query, max_tokens=256)
        assert (
            0 < len(bounded["constraints"]) < 20 and bounded["selection"]["estimated_tokens"] <= 256
        )
