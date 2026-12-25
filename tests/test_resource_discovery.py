"""Resource API discovery. Real compiler inputs and an offline proposal client."""

import json
import os
from copy import deepcopy

import pytest

from test_semantics_workflow import base, candidate, project, synthetic_receipt
from test_handle_protocols import APIS, HEADER
from test_single_slot_pool import context

from zscope.config.config import ConfigLoader
from zscope.config.project_semantics import ProjectSemanticsStore
from zscope.config.semantics_workflow import (
    REVIEW_POLICY,
    decisions_digest,
    evidence_payload,
    require_workflow,
    workflow_status,
)
from zscope.orchestration.primitive_discovery import (
    _human_discovery_receipt,
    _write_discovery_evidence,
    discover_project_primitives,
)
from zscope.orchestration.primitive_resources import split_for_review


@pytest.mark.parametrize("decision", ["confirmed", "rejected"])
def test_only_dispute_needs_review_and_bound_decisions_are_preserved(
    project, monkeypatch, decision
):
    item = candidate(project.root)
    other = {**item, "status": "confirmed", "evidence_digest": "previous"}
    manual, optional, disputed = split_for_review([item], [other], set(), [])
    assert manual == [item] and not optional and disputed[0]["other"] == other
    synthetic_receipt(project, monkeypatch, manual)
    path, document = project.read()
    raw = evidence_payload(project.root, document["discovery_receipt"]["evidence_ref"])["receipt"]
    raw["review_policy"] = raw["workflow"]["review_policy"] = REVIEW_POLICY
    raw["review_conflicts"] = disputed
    raw["resource_summary"] = {"functions": 2, "disputed": 1}
    raw["evidence_ref"] = _write_discovery_evidence(
        project.root, receipt=raw, interfaces=manual, dispatchers=[], pointer_bindings=[]
    )
    item["evidence_ref"] = raw["evidence_ref"] + "#" + item["id"]
    receipt = _human_discovery_receipt(raw)
    store = ProjectSemanticsStore(path)
    store.merge_discovery(interfaces=manual, receipt=receipt)
    assert not project.status()["ready"]
    code, detail = project.get("/api/semantics/entry", "id=project:allocate")
    assert code == 200 and detail["evidence"]["contrary_evidence"] == other
    code, status = project.post(
        "/api/semantics/review",
        {
            **base(project),
            "items": [
                {
                    "collection": "interfaces",
                    "id": item["id"],
                    "decision": decision,
                    "row_version": detail["row_version"],
                    "reason": "Checked implementation",
                }
            ],
        },
    )
    assert code == 200 and status["ready"] and status["resource_summary"]["disputed"] == 0
    assert "human_review" not in status["receipt"]
    assert store.merge_discovery(interfaces=manual, receipt=receipt)["preserved"] == 1
    saved = store.read()
    assert saved["interfaces"][0]["status"] == decision
    assert saved["discovery_receipt"]["discovery_decisions_digest"] == decisions_digest(saved)
    saved["interfaces"][0]["review_note"] = "unbound edit"
    assert not workflow_status(saved, project.root, project.config_path)["ready"]
    saved["discovery_receipt"]["resource_summary"]["functions"] += 1
    assert not workflow_status(saved, project.root, project.config_path)["discovery_current"]
    changed = {**item, "evidence_digest": "changed"}
    assert store.merge_discovery(interfaces=[changed], receipt=receipt)["stale"] == 1
    assert not project.status()["ready"]


def test_unverified_advice_never_promotes_without_native_proof(tmp_path):
    (tmp_path / "unit.c").write_text("void f(void){}")
    item = candidate(tmp_path)
    item.update(proposal_origin="llm_source_composition", confidence=1)
    assert split_for_review([item], [], set(), []) == ([], [item], [])
    native = deepcopy(item)
    native["effects"][0]["role"] = "deallocator"
    native.pop("proposal_origin")
    assert split_for_review([item], [], set(), [native])[2][0]["other"] == native
    native["variants"][0]["build_context_id"] = "other-build"
    assert not split_for_review([item], [], set(), [native])[2]


@pytest.mark.parametrize("mutation", ["record", "build", "usr", "missing", "incomplete"])
def test_no_automatic_pair_for_unrelated_or_partial_instances(mutation):
    from zscope.semantics.resource_discovery import paired_resources

    inputs = {}
    for role in ("allocator", "deallocator"):
        impl = context(role)
        facts = impl["program_facts"]
        body = facts["functions"][0]
        body["callable"] = {"has_attributes": False}
        body["parameters"][0]["name"] = "pool"
        if role == "deallocator":
            body["parameters"].append({"name": "node", "index": 1})
        inputs[body["owner"]["usr"]] = impl
    build = facts["build_context_id"]
    assert len(paired_resources(inputs, build)) == 2
    if mutation == "record":
        body["parameters"][0]["pointee_record_usr"] = "different-record"
    elif mutation == "build":
        facts["build_context_id"] = "other"
    elif mutation == "usr":
        body["owner"]["usr"] = "different-implementation"
    elif mutation == "missing":
        inputs.pop(body["owner"]["usr"])
    else:
        body["complete"] = False
    assert not paired_resources(inputs, build)


def test_opaque_callbacks_require_both_shapes_in_one_build():
    from zscope.orchestration.primitive_resources import boundary_reasons

    summaries = {}
    for build, name, kind, param in [
        ("a", "lib_malloc", "pointer", "n"),
        ("a", "lib_free", "void", "p"),
        ("b", "lib_free", "void", "p"),
    ]:
        summaries[build, name] = {
            "name": name,
            "return_kind": kind,
            "parameters": [param],
            "signature": "void *(int)" if kind == "pointer" else "void (void *)",
            "calls": [
                {
                    "field": "hooks." + name,
                    "name": name,
                    "arguments": [param],
                    "results": [],
                    "usr": "c:@S@Hooks@FI@" + name,
                }
            ],
            "returns": ["hooks.lib_malloc(n)"] if kind == "pointer" else [],
            "assignments": [],
            "resource_hint": "",
            "usage_pairs": [],
        }
    empty = {key: [] for key in summaries}
    assert boundary_reasons(summaries, empty, empty) == {
        ("a", "lib_malloc"): "paired_callbacks",
        ("a", "lib_free"): "paired_callbacks",
    }


class Model:
    models = ["local"]
    calls = 0

    def chat_completion(self, messages, **kwargs):
        self.calls += 1
        target = json.loads(messages[1]["content"])["targets"][0]
        assert (
            target["name"] == "reserve" and target["selection_reason"] == "pool_address_and_state"
        )
        answer = {
            "contracts": [],
            "reason": "Array slot is occupied on success.",
            "resource_proposal": {
                "operation": "borrow",
                "domain": "a",
                "carrier": "return",
                "condition": "free slot",
                "statement": "return &a->blocks[i];",
            },
        }
        return {"choices": [{"message": {"content": json.dumps(answer)}}]}


@pytest.mark.skipif(
    not os.getenv("Z_SCOPE_TEST_CLANG_INDEXER"), reason="Requires matching Linux tool"
)
def test_compiled_resources_publication_cache_and_optional_details(project):
    from zscope.retrieval.code_index import CodeIndex

    source = project.root / "unit.c"
    source.write_text(
        "#include <stdlib.h>\n"
        "typedef struct Node { unsigned generation; } Node;\n"
        "typedef struct Pool {Node slot; unsigned live,duplicate_returns;} Pool;\n"
        + "\n".join(context(role)["code"] for role in ("allocator", "deallocator"))
        + "\n"
        + HEADER
        + APIS.split("int h_close_late")[0]
        + """
        typedef struct Link {struct Link *next;} Link;
        typedef struct Bag {Link *head;} Bag;
        Link *pop(Bag *bag){Link *item=bag->head;if(item){bag->head=item->next;}return item;}
        void push(Bag*bag,Link*item){item->next=bag->head;bag->head=item;}
        Node *again(Pool *p){return pool_take(p);}
        Node *forward(Pool *p){return again(p);}
        void session(Pool *p){
            Node *v=pool_take(p);
            pool_give(p,v);
        }
        int pool_available(Pool *p){return !p->live;}
        void local_only(void){void *temp=malloc(2);free(temp);}
        void job(void){local_only();}
        typedef struct Arena {int used[16]; int blocks[16];} Arena;
        int *reserve(Arena *a,int i){if(a->used[i])return NULL;a->used[i]=1;return &a->blocks[i];}
        """
    )
    project.post("/api/semantics/declare", {**base(project), "declaration": "none_known"})
    config = ConfigLoader.load(str(project.config_path), read_only=True)
    config.indexing.backend = "clang"
    config.indexing.clang_frontend = "batch"
    config.indexing.clang_indexer_path = os.environ["Z_SCOPE_TEST_CLANG_INDEXER"]
    index = CodeIndex(
        project.root,
        config.project.compile_commands_path,
        source_root=project.root,
        indexing_config=config.indexing,
        wait_for_cpg=True,
        defer_svf=True,
    )
    model = Model()
    try:
        first = discover_project_primitives(config, index, llm_client=model)["receipt"]
        assert first["resource_summary"]["adopted"] == 6
        assert first["resource_summary"]["wrappers"] == 2
        assert first["resource_summary"]["families"] == 3
        summary = {s["name"]: s for s in first["behaviour_summaries"]}
        assert summary["reserve"]["changed_parameters"] == [0]
        assert summary["pool_take"]["usage_pairs"][0]["peer"] == "c:@F@pool_give"
        assert len(first["behaviour_summaries"]) == first["analyzed_function_instances"]
        assert first["contract_proposals"]["errors"] == []
        assert first["resource_summary"]["llm_processed"] == 1
        assert project.status()["automatic_ready"] and not project.read()[1]["interfaces"]
        require_workflow(config)
        second = discover_project_primitives(config, index, llm_client=model)["receipt"]
        assert model.calls == second["resource_summary"]["cache_hits"] == 1
        assert second["resource_summary"]["requests"] == 0
    finally:
        index.close()
    code, groups = project.get("/api/semantics/entries", "state=resources")
    assert code == 200 and groups["total"] == 3
    entries = {e["name"]: e for g in groups["rows"] for e in g["interfaces"]}
    assert entries["pool_take"]["pairs"] == ["pool_give"]
    assert entries["pool_give"]["operation"] == "return_to_pool"
    assert entries["pool_available"]["origin"] == "informational"
    assert entries["forward"]["domain"] == entries["pool_take"]["domain"]
    assert entries["h_close"]["protocol"]["close_failure"] == "preserves"
    assert entries["pop"]["pairs"] == ["push"]
    code, clues = project.get("/api/semantics/entries", "state=optional&q=reserve")
    assert code == 200 and clues["total"] == 1
    assert clues["rows"][0]["suggestion"]["statement"] == "return &a->blocks[i];"
    assert "behaviour_summaries" not in project.status()["receipt"]
    source.write_text(source.read_text().replace("p->live", "p->duplicate_returns"))
    assert not project.status()["ready"]
    assert project.get("/api/semantics/entries", "state=resources")[0] != 200


def test_split_for_review_prunes_auto_adopted_partner_ids_from_manual_pairs():
    from zscope.orchestration.primitive_resources import split_for_review

    auto_key = ("b1", "c:@F@helper_free")
    manual_row = {
        "id": "project:function:exec_op:aaaa",
        "primitive": False,
        "selector": {"kind": "function", "name": "exec_op"},
        "variants": [{"build_context_id": "b1", "usr": "c:@F@exec_op"}],
        "evidence_digest": "d-new",
        "pairs": [
            "builtin:pthread_mutex_unlock",
            "project:function:exec_op:aaaa",
            "project:function:helper_free:bbbb",
            "project:function:prior_confirmed:cccc",
        ],
    }
    auto_row = {
        "id": "project:function:helper_free:bbbb",
        "primitive": False,
        "selector": {"kind": "function", "name": "helper_free"},
        "variants": [{"build_context_id": "b1", "usr": "c:@F@helper_free"}],
        "evidence_digest": "d-auto",
        "pairs": [],
    }
    previous = [
        {"id": "project:function:exec_op:aaaa", "status": "confirmed", "evidence_digest": "d-old"},
        {"id": "project:function:prior_confirmed:cccc", "status": "confirmed", "evidence_digest": "d-c"},
    ]
    manual, optional, conflicts = split_for_review(
        [manual_row, auto_row], previous, {auto_key}, []
    )
    assert [r["id"] for r in manual] == ["project:function:exec_op:aaaa"]
    assert optional == []
    assert len(conflicts) == 1
    assert manual[0]["pairs"] == [
        "builtin:pthread_mutex_unlock",
        "project:function:exec_op:aaaa",
        "project:function:prior_confirmed:cccc",
    ]
