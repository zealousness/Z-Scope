"""Human promotions cross project services without transferring proof or confirmation."""

import pytest

from test_review_memory_suppression_levels import _pattern
from test_web_projects import create, http, library
from test_web_wiki_management_api import wait_for_compile
from test_wiki_llm_compiler import FakeLLM
from zscope.config.project_semantics import compiled_project_contracts


def suggestion(store, target, draft, **changes):
    pattern = dict(
        _pattern(),
        rebuttal_quality="actionable",
        promotion_suggestion={
            "target": target,
            "reason": "Queue ownership is transferred after enqueue.",
            "draft_payload": draft,
        },
    )
    return store.save_proposal({**pattern, **changes})


def test_reviewed_wiki_document_and_card_with_provenance(http, library, tmp_path, monkeypatch):
    root = tmp_path / "project"
    project = create(library, root)["project_id"]
    other = create(library, tmp_path / "other")["project_id"]
    ctx = library.context(project)
    statement = "The producer transfers ownership on a successful enqueue."
    subject = "type:QueueItem"

    class Compiler(FakeLLM):
        def close(self):
            pass

        @staticmethod
        def _payload(doc):
            ref = next(s["ref_id"] for s in doc["sections"] if subject in s["text"])
            return {
                "constraint_proposals": [
                    {
                        "subject_kind": "type",
                        "subject_id": subject,
                        "statement": statement,
                        "kind": "ownership_transfer",
                        "normativity": "required",
                        "source_refs": [ref],
                    }
                ]
            }

    monkeypatch.setattr("zscope.web.wiki_service.LLMClient.from_profile", lambda *args: Compiler())
    p = suggestion(
        ctx.review_memory.store,
        "wiki_constraint",
        {
            "statement": statement,
            "subject_id": subject,
            "scope_paths": ["src/queue/**"],
        },
    )
    url = "/api/review_memory/patterns/" + p["pattern_id"] + "/promote"
    body = {"target": "wiki_constraint"}
    assert http(url, method="POST", payload=body)[0] == 409
    assert http(url, project=other, method="POST", payload=body)[0] == 404
    assert (
        http(url, project=project, method="POST", payload=dict(body, suggestion_version="old"))[0]
        == 400
    )
    assert (
        http(url, project=project, method="POST", payload={"target": "project_semantics"})[0] == 400
    )
    version = http("/api/review_memory/patterns", project=project)[1]["patterns"][0][
        "suggestion_version"
    ]
    code, receipt = http(
        url, project=project, method="POST", payload=dict(body, suggestion_version=version)
    )
    assert code == 200, receipt
    repeated = http(url, project=project, method="POST", payload=body)[1]
    assert repeated["already_promoted"] and repeated["import_id"] == receipt["import_id"]
    assert wait_for_compile(http, project)["status"] == "completed"
    preview = http(f"/api/wiki/imports/{receipt['import_id']}/preview", project=project)[1][
        "markdown"
    ]
    assert receipt["source"] == "promoted_from_review_memory:" + p["pattern_id"]
    assert all(text in preview for text in (receipt["source"], statement, *p["counter_conditions"]))
    (constraint,) = http("/api/wiki/constraints", project=project)[1]["constraints"]
    assert constraint["subject"]["canonical_id"] == subject
    assert constraint["source_refs"] and constraint["authority"] == "documented_contract"
    assert constraint["scope"]["path_globs"] == ["src/queue/**"]
    code, pinned = http(
        url, project=project, method="POST", payload=dict(body, destination="project_brief")
    )
    assert code == 200, pinned
    assert wait_for_compile(http, project)["status"] == "completed"
    card = http("/api/wiki/brief", project=project)[1]["project_brief"]
    assert any(
        all(
            part in pin
            for part in (receipt["source"], statement, "src/queue/**", *p["counter_conditions"])
        )
        for pin in card["human_overrides"]
    )
    assert len(ctx.wiki.registry.records()) == 1
    promotions = http("/api/review_memory/patterns", project=project)[1]["patterns"][0][
        "promotions"
    ]
    assert set(promotions) == {"wiki_constraint", "project_brief"}
    assert ctx.review_memory.store.export_json()["promotions"][p["pattern_id"]] == promotions
    assert ctx.review_memory.store.verify_audit_integrity()["valid"]
    library.close()


def test_promoted_primitive_is_only_a_pending_candidate(http, library, tmp_path):
    project = create(library, tmp_path / "native")["project_id"]
    ctx = library.context(project)
    p = suggestion(
        ctx.review_memory.store,
        "project_semantics",
        {
            "selector": {"name": "f", "file": "unit.c", "usr": "untrusted"},
            "status": "confirmed",
            "basis": "external_model",
            "variants": [{"build_context_id": "foreign"}],
            "effects": [
                {
                    "domain": "resource",
                    "role": "allocator",
                    "carrier": {"root": "return", "phase": "post"},
                }
            ],
            "cases": [{"when": {"op": "true"}, "effect": "applies"}],
        },
    )
    url = "/api/review_memory/patterns/" + p["pattern_id"] + "/promote"
    body = {"target": "project_semantics"}
    assert (
        http(url, project=project, method="POST", payload=dict(body, status="confirmed"))[0] == 400
    )
    code, result = http(url, project=project, method="POST", payload=body)
    assert code == 200, result
    assert result["status"] == "pending"
    assert http(url, project=project, method="POST", payload=body)[1]["already_promoted"]
    _, document = ctx._semantics_service.read()
    (candidate,) = document["interfaces"]
    assert candidate["status"] == "pending" and candidate["basis"] == "expected_contract"
    assert (
        candidate["selector"] == {"kind": "function", "name": "f", "file": "unit.c"}
        and candidate["variants"] == []
    )
    assert candidate["effects"][0]["role"] == "allocator" and candidate["cases"]
    assert candidate["promoted_from_review_memory"] == p["pattern_id"]
    assert not compiled_project_contracts(document, build_context_id="foreign")
    library.close()


def test_native_candidate_cannot_claim_an_outside_file(http, library, tmp_path):
    project = create(library, tmp_path / "native")["project_id"]
    ctx = library.context(project)
    pattern = suggestion(
        ctx.review_memory.store,
        "project_semantics",
        {"selector": {"name": "f", "file": "../foreign/unit.c"}},
    )
    code, _ = http(
        "/api/review_memory/patterns/" + pattern["pattern_id"] + "/promote",
        project=project,
        method="POST",
        payload={"target": "project_semantics"},
    )
    assert code == 400 and not ctx.review_memory.store.promotions()
    library.close()


def test_java_rejects_native_promotion(http, library, tmp_path):
    project = library.create({"directory": str(tmp_path), "language": "java"})["project"][
        "project_id"
    ]
    ctx = library.context(project)
    p = suggestion(ctx.review_memory.store, "project_semantics", {"function": "f"})
    code, result = http(
        "/api/review_memory/patterns/" + p["pattern_id"] + "/promote",
        project=project,
        method="POST",
        payload={"target": "project_semantics"},
    )
    assert code == 400 and "C/C++" in result["error"]
    assert (
        not ctx.review_memory.store.promotions()
        and not (tmp_path / "zscope.semantics.yaml").exists()
    )
    library.close()


@pytest.mark.parametrize(
    "status,quality", [("disabled", "actionable"), ("conflict_warning", "contradicts_code")]
)
def test_ineligible_pattern_does_not_write(http, library, tmp_path, status, quality):
    project = create(library, tmp_path / "native")["project_id"]
    ctx = library.context(project)
    p = suggestion(
        ctx.review_memory.store,
        "wiki_constraint",
        {"statement": "example"},
        status=status,
        rebuttal_quality=quality,
    )
    code, _ = http(
        "/api/review_memory/patterns/" + p["pattern_id"] + "/promote",
        project=project,
        method="POST",
        payload={"target": "wiki_constraint"},
    )
    assert (
        code == 400 and not ctx.wiki.registry.records() and not ctx.review_memory.store.promotions()
    )
    library.close()
