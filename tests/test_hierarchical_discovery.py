from copy import deepcopy
from types import SimpleNamespace
from typing import Any

import pytest

from zscope.framework.base import AgentResponse
from zscope.orchestration.candidates import CandidateLedger, CandidateRegistrar
from zscope.orchestration.hierarchical_discovery import (
    ContractDiscoveryAgent,
    HierarchicalDiscovery,
    build_hierarchy,
    inherited_obligations,
    rule_proposals,
    validate_lifecycle,
    validate_summary,
)
from zscope.rules.validation_obligations import binding_for_issue


def function(name="a", build="build-a", calls=()):
    return {
        "id": f"FN_{name}_{build}",
        "level": "function",
        "function": name,
        "usr": f"c:@F@{name}",
        "build_context_id": build,
        "file": f"/{name}.c",
        "start_line": 1,
        "end_line": 5,
        "source": "1: int a() {\n2: return 1;\n3: }",
        "manifest": {"source_digest": name + build},
        "facts": {
            "functions": [
                {
                    "owner": {"usr": f"c:@F@{name}"},
                    "events": [{"callee": {"usr": f"c:@F@{c}"}} for c in calls],
                }
            ]
        },
    }


def summary(unit, *, hypothesis=False):
    ref = unit["id"] + ":2"
    return {
        "preconditions": [],
        "postconditions": [],
        "actual_effects": [],
        "state_transitions": [],
        "obligations": [],
        "unknowns": [],
        "hypotheses": (
            [
                {
                    "defect_class": "resource_leak",
                    "description": "失败分支遗漏清理",
                    "violated_condition": "失败返回前应释放本次分配",
                    "source_ref": ref,
                    "sink_ref": ref,
                    "counter_explanation": "可能经由返回值转移所有权",
                    "assumptions": [],
                    "required_facts": ["ownership_transfer", "cleanup_coverage"],
                    "positive_example": "allocate; fail; return",
                    "negative_example": "allocate; fail; release; return",
                    "applicability": "当前分配成功且失败路径可达",
                    "exclusions": "所有权已转移",
                    "proposal_kind": "new_rule",
                    "object": "resource",
                    "generation": "allocation@2",
                }
            ]
            if hypothesis
            else []
        ),
    }


EMPTY_LIFECYCLE: dict[str, list[Any]] = {"boundaries": [], "lifetimes": []}


def test_same_usr_variant_is_never_wildcard_and_cross_tu_requires_link():
    a, b, other = function(calls=["b"]), function("b", "build-b"), function("b", "variant-b")
    hierarchy = build_hierarchy([a, b, other], [], EMPTY_LIFECYCLE)
    assert hierarchy["edges"] == []
    hierarchy = build_hierarchy(
        [a, b, other], [{"target_id": "app", "members": ["build-a", "build-b"]}], EMPTY_LIFECYCLE
    )
    assert hierarchy["edges"] == [[a["id"], b["id"]]]
    ambiguous = build_hierarchy(
        [a, b, other], [{"members": ["build-a", "build-b", "variant-b"]}], EMPTY_LIFECYCLE
    )
    assert ambiguous["edges"] == []
    assert ambiguous["gaps"]


def test_parent_boundary_cannot_create_link_authority():
    a, b = function(), function("b", "build-b")
    config = {
        "lifetimes": [],
        "boundaries": [
            {"id": "service", "level": "module", "members": [a["id"], b["id"]], "confirmed": True}
        ],
    }
    hierarchy = build_hierarchy([a, b], [], config)
    assert any(g["reason"] == "missing_real_link_record" for g in hierarchy["gaps"])
    assert not any(u["boundary_confirmed"] for u in hierarchy["units"])


def test_references_must_be_read_and_in_native_function():
    unit = function()
    value = summary(unit, hypothesis=True)
    inventory = {unit["id"]: unit}
    assert not validate_summary(value, inventory, set())
    assert validate_summary(value, inventory, set(inventory))
    value["hypotheses"][0]["sink_ref"] = unit["id"] + ":99"
    assert not validate_summary(value, inventory, set(inventory))


@pytest.mark.parametrize("kind", ["release", "unlock", "completion", "state"])
def test_debts_preserve_identity_and_require_real_transfer_edge(kind):
    a, b = function(), function("b")
    child = summary(b)
    child["obligations"] = [
        {
            "kind": kind,
            "object": "out.resource",
            "generation": "allocation@2",
            "owner": b["id"],
            "condition": "return == 0",
            "boundary": "caller teardown",
            "status": "transferred",
            "transfer_to": a["id"],
            "refs": [b["id"] + ":2"],
            "assumptions": [],
        }
    ]
    unresolved = inherited_obligations({b["id"]: child}, [])
    assert unresolved[0]["status"] == "unknown"
    propagated = inherited_obligations({b["id"]: child}, [[a["id"], b["id"]]])
    assert propagated[0]["status"] == "transferred"
    assert propagated[0]["transfer_chain"] == [b["id"], a["id"]]
    assert propagated[0]["generation"] == "allocation@2"
    assert propagated[0]["authority"] == "semantic_hypothesis"


def test_process_retention_never_becomes_discharge():
    a = function()
    child = summary(a)
    child["obligations"] = [
        {
            "kind": "release",
            "object": "global.cache",
            "generation": "allocation@2",
            "owner": a["id"],
            "condition": "allocation succeeded",
            "boundary": "process exit",
            "status": "retained",
            "transfer_to": "",
            "refs": [a["id"] + ":2"],
            "assumptions": [],
        }
    ]
    assert inherited_obligations({a["id"]: child}, [])[0]["status"] == "retained"
    config = deepcopy(EMPTY_LIFECYCLE)
    config["lifetimes"] = [
        {
            "id": "cache",
            "build_context_id": "build-a",
            "object": "global.cache",
            "lifetime": "process",
            "reason": "bounded singleton",
            "confirmed": True,
        }
    ]
    assert validate_lifecycle(config) == config
    config["lifetimes"][0]["build_context_id"] = ""
    with pytest.raises(ValueError):
        validate_lifecycle(config)


def test_ruleless_hypothesis_survives_real_candidate_registration(tmp_path):
    a = function()
    hypothesis = summary(a, hypothesis=True)["hypotheses"][0]
    candidate = HierarchicalDiscovery.candidate(hypothesis, {a["id"]: a}, a, "current")
    ledger = CandidateLedger(project_id="project", project_root=str(tmp_path), revision="rev")
    CandidateRegistrar(ledger, run_id="run").register_issues(
        [candidate],
        source="hierarchical_discovery",
        default_entry_identity="entry",
        force_unconfirmed=True,
    )
    assert len(ledger.records()) == 1
    binding = binding_for_issue(candidate)
    assert binding is not None and binding.origin == "llm_contract_hypothesis"
    assert binding.rule_id == ""
    candidate["rule"] = "unknown_rule"
    assert binding_for_issue(candidate) is None


def test_cold_hot_resume_and_declaration_change(monkeypatch, tmp_path):
    a, b = function(calls=["b"]), function("b")
    hierarchy = build_hierarchy([a, b], [], EMPTY_LIFECYCLE)
    calls = []

    def run(agent, data):
        calls.append(data["unit"]["level"])
        agent.visible.update(agent.members)
        return AgentResponse(success=True, data=summary(a), metadata={"cumulative_total_tokens": 7})

    monkeypatch.setattr(ContractDiscoveryAgent, "run", run)
    discovery = HierarchicalDiscovery(
        client=SimpleNamespace(), cache_dir=tmp_path, require_current=lambda: None
    )
    cold = discovery.run(hierarchy, EMPTY_LIFECYCLE)
    assert set(calls) == {"function", "feature", "module"}
    hot = discovery.run(hierarchy, EMPTY_LIFECYCLE)
    assert cold["summaries"] == hot["summaries"]
    assert hot["model_calls"] == 0 and hot["cache_hits"] == cold["model_calls"]
    changed = deepcopy(EMPTY_LIFECYCLE)
    changed["lifetimes"] = [{"id": "cache", "confirmed": False}]
    assert discovery.run(hierarchy, changed)["model_calls"] == cold["model_calls"]


def test_currentness_failure_does_not_publish_model_result(monkeypatch, tmp_path):
    a = function()
    count = [0]

    def current():
        count[0] += 1
        if count[0] > 1:
            raise ValueError("changed native inputs")

    monkeypatch.setattr(
        ContractDiscoveryAgent,
        "run",
        lambda self, data: AgentResponse(success=True, data=summary(a), metadata={}),
    )
    discovery = HierarchicalDiscovery(
        client=SimpleNamespace(), cache_dir=tmp_path, require_current=current
    )
    with pytest.raises(ValueError, match="changed native"):
        discovery.run(build_hierarchy([a], [], EMPTY_LIFECYCLE), EMPTY_LIFECYCLE)
    assert not list(tmp_path.glob("*.json"))


def test_proposal_is_draft_until_matching_candidate_confirmed():
    a = function()
    candidate = HierarchicalDiscovery.candidate(
        summary(a, hypothesis=True)["hypotheses"][0], {a["id"]: a}, a, "input"
    )
    candidate["candidate_uid"] = "c1"
    assert rule_proposals([candidate], [])[0]["status"] == "draft"
    proposal = rule_proposals(
        [candidate], [{"candidate_uid": "c1", "candidate_disposition": "confirmed"}]
    )[0]
    assert proposal["status"] == "ready_for_review" and proposal["auto_enable"] is False


def test_operational_funnel_separates_static_recovery_from_deep_novelty():
    from zscope.orchestration.hierarchical_discovery import mode_outcomes

    rows = [
        {
            "validation_cluster_uid": "static",
            "candidate_disposition": "confirmed",
            "validator_v3_entered": True,
            "autonomous_validation_cost": {"tokens": 40, "elapsed_seconds": 2},
        },
        {"validation_cluster_uid": "new", "candidate_disposition": "confirmed"},
        {"validation_cluster_uid": "cheap", "candidate_disposition": "rejected_with_proof"},
    ]
    result = mode_outcomes(
        rows,
        {
            "candidates": [
                {"validation_cluster_uid": "new", "deep_contribution": "additional_candidate"}
            ]
        },
    )
    assert result["static_candidates"] == 2
    assert result["cheap_rejected"] == 1
    assert result["cheap_unresolved"] == result["autonomous_confirmed"] == 1
    assert result["deep_additional_confirmed"] == 1
    assert result["autonomous_tokens"] == 40
    assert result["quality_measurement"] == "requires_independent_benchmark_scoring"


def test_withdrawn_proposal_is_retained_as_stale(tmp_path):
    from zscope.orchestration.hierarchical_discovery import save_rule_proposals

    path = tmp_path / "proposals.json"
    old = {
        "id": "RP_old",
        "schema_version": "zscope.rule-proposal.v1",
        "status": "ready_for_review",
    }
    save_rule_proposals(path, [old])
    retained = save_rule_proposals(path, [])
    assert retained[0]["status"] == "stale"
    assert retained[0]["auto_enable"] is False


def test_incremental_leaf_reuse_and_composition_ablation(monkeypatch, tmp_path):
    a, b = function(calls=["b"]), function("b")
    calls = []

    def run(agent, data):
        calls.append(data["unit"]["id"])
        agent.visible.update(agent.members)
        return AgentResponse(success=True, data=summary(a), metadata={})

    monkeypatch.setattr(ContractDiscoveryAgent, "run", run)
    discovery = HierarchicalDiscovery(
        client=SimpleNamespace(), cache_dir=tmp_path, require_current=lambda: None
    )
    discovery.run(build_hierarchy([a, b], [], EMPTY_LIFECYCLE), EMPTY_LIFECYCLE)
    a["source"] += "\n/* changed */"
    calls.clear()
    incremental = discovery.run(build_hierarchy([a, b], [], EMPTY_LIFECYCLE), EMPTY_LIFECYCLE)
    assert a["id"] in calls and b["id"] not in calls
    assert incremental["cache_hits"] >= 1
    calls.clear()
    ablated = discovery.run(
        build_hierarchy([a, b], [], EMPTY_LIFECYCLE), EMPTY_LIFECYCLE, compose=False
    )
    assert set(calls) == {a["id"], b["id"]}
    assert ablated["ablation"]["compose"] is False


def reusable_function(name="a", build="receipt-old", command="command-main", calls=()):
    """A current native unit: stable command, content-bound build receipt."""
    unit = function(name, build, calls)
    unit["command_id"] = command
    unit["facts"].update(
        complete=True,
        build_context_id=build,
        function_identity={"build_context_id": build, "usr": unit["usr"], "key": build},
        build_context={
            "build_context_id": build,
            "command_id": command,
            "dependencies_complete": True,
            "dependencies": {"/main.c": "bytes-" + build},
            "status": "indexed",
            "target": {"pointer_bits": 64},
        },
    )
    from zscope.orchestration.hierarchical_discovery import digest

    unit["manifest"].update(
        build_context_id=build, fact_digest="facts-" + build, source_digest=digest(unit["source"])
    )
    return unit


def install_view_agent(monkeypatch, calls, *, hypothesis=True):
    def run(agent, data):
        calls.append(deepcopy(data))
        agent.visible.update(agent.members)
        leaf = agent.inventory[sorted(agent.members)[0]]
        value = summary(leaf, hypothesis=hypothesis)
        value["obligations"] = [
            {
                "kind": "release",
                "object": "resource",
                "generation": "allocation@2",
                "owner": leaf["id"],
                "condition": "on failure",
                "boundary": "return",
                "status": "open",
                "transfer_to": "",
                "refs": [leaf["id"] + ":2"],
                "assumptions": [],
            }
        ]
        return AgentResponse(success=True, data=value, metadata={"cumulative_total_tokens": 7})

    monkeypatch.setattr(ContractDiscoveryAgent, "run", run)


def test_cross_build_reuses_identical_actual_view_and_rebinds_candidates(monkeypatch, tmp_path):
    calls = []
    install_view_agent(monkeypatch, calls)
    discovery = HierarchicalDiscovery(
        client=SimpleNamespace(), cache_dir=tmp_path, require_current=lambda: None
    )
    old = reusable_function()
    cold = discovery.run(build_hierarchy([old], [], EMPTY_LIFECYCLE), EMPTY_LIFECYCLE)
    new = reusable_function(build="receipt-new")
    hot = discovery.run(build_hierarchy([new], [], EMPTY_LIFECYCLE), EMPTY_LIFECYCLE)
    assert hot["model_calls"] == 0
    assert hot["reuse"]["cross_build_hits"] == cold["model_calls"]
    assert hot["reuse"]["hits"] == hot["cache_hits"]
    assert set(hot["summaries"]) == {
        new["id"],
        *[u["id"] for u in build_hierarchy([new], [], EMPTY_LIFECYCLE)["units"]],
    }
    debt = hot["summaries"][new["id"]]["obligations"][0]
    assert debt["owner"] == new["id"] and debt["refs"] == [new["id"] + ":2"]
    assert hot["candidates"] and all(
        c["build_context_id"] == "receipt-new" for c in hot["candidates"]
    )
    assert all(
        c["evidence_pack"]["program_facts"]["build_context_id"] == "receipt-new"
        for c in hot["candidates"]
    )
    assert "receipt-old" not in str(hot["summaries"])
    exact = discovery.run(build_hierarchy([new], [], EMPTY_LIFECYCLE), EMPTY_LIFECYCLE)
    assert exact["reuse"]["exact_hits"] + exact["reuse"]["cross_build_hits"] == exact["cache_hits"]


@pytest.mark.parametrize(
    "change", ["source", "position", "deep_fact", "target", "lookup", "gap", "contract"]
)
def test_cross_build_observable_changes_miss(monkeypatch, tmp_path, change):
    calls = []
    install_view_agent(monkeypatch, calls)
    discovery = HierarchicalDiscovery(
        client=SimpleNamespace(), cache_dir=tmp_path, require_current=lambda: None
    )
    old = reusable_function()
    discovery.run(build_hierarchy([old], [], EMPTY_LIFECYCLE), EMPTY_LIFECYCLE, compose=False)
    new = reusable_function(build="receipt-new")
    hierarchy = build_hierarchy([new], [], EMPTY_LIFECYCLE)
    current = hierarchy["functions"][new["id"]]
    if change == "source":
        current["source"] += " /* meaningful to the model */"
    elif change == "position":
        current["start_line"], current["end_line"] = 2, 6
    elif change == "deep_fact":
        current["facts"]["large_unread_fact"] = {"text": "x" * 30000}
    elif change == "target":
        current["facts"]["build_context"]["target"]["pointer_bits"] = 32
    elif change == "lookup":
        current["facts"]["build_context"]["include_lookups"] = [{"exists": True}]
    elif change == "gap":
        hierarchy["gaps"].append(
            {
                "caller": new["id"],
                "build_context_id": "receipt-new",
                "reason": "new unresolved callee",
            }
        )
    else:
        discovery.model_identity = {"model": "changed"}
    changed = discovery.run(hierarchy, EMPTY_LIFECYCLE, compose=False)
    assert changed["model_calls"] == 1 and changed["cache_hits"] == 0
    assert changed["reuse"]["recomputed_units"] == 1
    if change == "gap":
        assert changed["gaps"][0]["build_context_id"] == "receipt-new"


def test_cross_build_local_change_keeps_other_leaf_and_invalidates_parent(monkeypatch, tmp_path):
    calls = []
    install_view_agent(monkeypatch, calls, hypothesis=False)
    discovery = HierarchicalDiscovery(
        client=SimpleNamespace(), cache_dir=tmp_path, require_current=lambda: None
    )
    a, b = reusable_function(calls=["b"]), reusable_function("b")
    discovery.run(build_hierarchy([a, b], [], EMPTY_LIFECYCLE), EMPTY_LIFECYCLE)
    new_a, new_b = reusable_function(build="receipt-new", calls=["b"]), reusable_function(
        "b", "receipt-new"
    )
    new_b["source"] += " changed"
    result = discovery.run(build_hierarchy([new_a, new_b], [], EMPTY_LIFECYCLE), EMPTY_LIFECYCLE)
    assert result["reuse"]["cross_build_hits"] == 1
    assert result["model_calls"] >= 2


def test_cross_build_internal_switch_uses_same_view_but_recomputes_new_binding(
    monkeypatch, tmp_path
):
    calls = []
    install_view_agent(monkeypatch, calls)
    discovery = HierarchicalDiscovery(
        client=SimpleNamespace(),
        cache_dir=tmp_path,
        require_current=lambda: None,
        enable_cross_build_reuse=False,
    )
    old = reusable_function()
    discovery.run(build_hierarchy([old], [], EMPTY_LIFECYCLE), EMPTY_LIFECYCLE, compose=False)
    new = reusable_function(build="receipt-new")
    result = discovery.run(
        build_hierarchy([new], [], EMPTY_LIFECYCLE), EMPTY_LIFECYCLE, compose=False
    )
    assert result["model_calls"] == 1 and result["reuse"]["cross_build_hits"] == 0
    assert calls[0] == calls[1]


def test_cross_build_parent_membership_and_ambiguous_locator_cannot_reuse(monkeypatch, tmp_path):
    calls = []
    install_view_agent(monkeypatch, calls, hypothesis=False)
    discovery = HierarchicalDiscovery(
        client=SimpleNamespace(), cache_dir=tmp_path, require_current=lambda: None
    )
    a = reusable_function()
    discovery.run(build_hierarchy([a], [], EMPTY_LIFECYCLE), EMPTY_LIFECYCLE)
    new, b = reusable_function(build="receipt-new"), reusable_function("b", "receipt-new")
    changed = discovery.run(build_hierarchy([new, b], [], EMPTY_LIFECYCLE), EMPTY_LIFECYCLE)
    assert changed["reuse"]["cross_build_hits"] == 1 and changed["model_calls"] == 2
    duplicate = reusable_function(build="duplicate-receipt")
    ambiguous = discovery.run(
        build_hierarchy([new, duplicate], [], EMPTY_LIFECYCLE), EMPTY_LIFECYCLE, compose=False
    )
    assert ambiguous["reuse"]["eligible_units"] == 0
    assert ambiguous["reuse"]["miss_reasons"]["ambiguous_command_symbol"] == 2


def test_cross_build_reuses_logical_prose_refs_with_current_binding_catalog(monkeypatch, tmp_path):
    from zscope.orchestration.hierarchical_discovery import digest
    from zscope.orchestration.hierarchical_reuse import SummaryReuseView

    calls = []

    def run(agent, data):
        calls.append(deepcopy(data))
        agent.visible.update(agent.members)
        unit = agent.inventory[next(iter(agent.members))]
        value = summary(unit, hypothesis=True)
        alias = unit["id"]
        value["hypotheses"][0].update(
            description=f"read {alias}:2",
            required_facts=[f"allocation at {alias}:2", "cleanup_coverage"],
            positive_example=f'const char *message = "{alias}:2"; // read {alias}:2',
            applicability=f"当前 {alias} 分配成功且失败路径可达",
        )
        value["unknowns"] = ["当前逻辑边界 " + data["unit"]["id"]]
        value["obligations"] = [
            {
                "kind": "release",
                "object": "resource",
                "generation": "allocation@2",
                "owner": alias,
                "condition": "on failure",
                "boundary": "return",
                "status": "open",
                "transfer_to": "",
                "refs": [alias + ":2"],
                "assumptions": [],
            }
        ]
        return AgentResponse(success=True, data=value)

    monkeypatch.setattr(ContractDiscoveryAgent, "run", run)
    discovery = HierarchicalDiscovery(
        client=SimpleNamespace(), cache_dir=tmp_path, require_current=lambda: None
    )
    old = reusable_function()
    alias = SummaryReuseView(build_hierarchy([old], [], EMPTY_LIFECYCLE), EMPTY_LIFECYCLE).ids[
        old["id"]
    ]
    old["source"] += f'\n4: const char *message = "{alias}:2";'
    old["manifest"]["source_digest"] = digest(old["source"])
    old["facts"]["literal_identity"] = alias
    original = deepcopy(old)
    cold = discovery.run(build_hierarchy([old], [], EMPTY_LIFECYCLE), EMPTY_LIFECYCLE)
    cold_calls = deepcopy(calls)
    assert cold["model_calls"] >= 2  # Function and parent compositions all ran.
    assert old == original
    assert cold_calls[0]["unit"]["source"] == original["source"]
    assert cold_calls[0]["unit"]["facts"]["literal_identity"] == alias

    new = reusable_function(build="receipt-new")
    new["source"] = old["source"]
    new["manifest"]["source_digest"] = digest(new["source"])
    new["facts"]["literal_identity"] = alias
    hierarchy = build_hierarchy([new], [], EMPTY_LIFECYCLE)
    hot = discovery.run(hierarchy, EMPTY_LIFECYCLE)
    assert len(calls) == len(cold_calls)
    assert hot["model_calls"] == 0
    assert hot["reuse"]["cross_build_hits"] == cold["model_calls"]
    assert {binding["unit_id"] for binding in hot["reference_bindings"].values()} == set(
        hot["summaries"]
    )
    binding = hot["reference_bindings"][alias]
    assert binding["unit_id"] == new["id"]
    assert binding["level"] == "function"
    assert binding["build_context_id"] == "receipt-new"
    assert binding["file"] == new["file"]
    assert binding["usr"] == new["usr"]
    assert (binding["start_line"], binding["end_line"]) == (1, 5)
    for value in hot["summaries"].values():
        h = value["hypotheses"][0]
        assert h["description"] == f"read {alias}:2"
        assert h["positive_example"] == f'const char *message = "{alias}:2"; // read {alias}:2'
        assert h["source_ref"] == h["sink_ref"] == new["id"] + ":2"
        assert value["obligations"][0]["owner"] == new["id"]
        assert value["obligations"][0]["refs"] == [new["id"] + ":2"]
        assert "reference_bindings" not in value
    for candidate in hot["candidates"]:
        contract = candidate["evidence_pack"]["hierarchical_contract"]
        assert contract["reference_bindings"] == {alias: binding}
        assert candidate["build_context_id"] == "receipt-new"

    fresh = HierarchicalDiscovery(
        client=SimpleNamespace(),
        cache_dir=tmp_path / "fresh",
        require_current=lambda: None,
        enable_cross_build_reuse=False,
    ).run(hierarchy, EMPTY_LIFECYCLE)
    assert calls[len(cold_calls) :] == cold_calls
    assert hot["candidates"] == fresh["candidates"]
    assert hot["summaries"] == fresh["summaries"]
    assert hot["reference_bindings"] == fresh["reference_bindings"]
    for request in cold_calls:
        for debt in request["inherited_obligations"]:
            assert debt["owner"] == alias
            assert debt["obligation_uid"].startswith("DEBT_")
        assert all("reference_bindings" not in child for child in request["children"].values())


def test_cross_build_unknown_full_alias_is_not_cached_but_identifier_substrings_are_data(
    monkeypatch, tmp_path
):
    unknown = "FN_" + "f" * 32
    mentions = {"value": f"read {unknown}:2"}

    def run(agent, data):
        agent.visible.update(agent.members)
        unit = agent.inventory[next(iter(agent.members))]
        value = summary(unit, hypothesis=True)
        value["hypotheses"][0]["description"] = mentions["value"]
        return AgentResponse(success=True, data=value)

    monkeypatch.setattr(ContractDiscoveryAgent, "run", run)
    discovery = HierarchicalDiscovery(
        client=SimpleNamespace(), cache_dir=tmp_path / "unknown", require_current=lambda: None
    )
    for build in ("receipt-old", "receipt-new"):
        unit = reusable_function(build=build)
        result = discovery.run(
            build_hierarchy([unit], [], EMPTY_LIFECYCLE), EMPTY_LIFECYCLE, compose=False
        )
        assert result["model_calls"] == 1 and result["cache_hits"] == 0
        assert result["reuse"]["miss_reasons"]["unsupported_summary_reference"] == 1
    assert not list((tmp_path / "unknown").rglob("*.json"))

    mentions["value"] = f"symbol prefix_{unknown}_suffix and {unknown}0 are program data"
    boundary = HierarchicalDiscovery(
        client=SimpleNamespace(), cache_dir=tmp_path / "boundary", require_current=lambda: None
    )
    old = reusable_function()
    boundary.run(build_hierarchy([old], [], EMPTY_LIFECYCLE), EMPTY_LIFECYCLE, compose=False)
    new = reusable_function(build="receipt-new")
    hot = boundary.run(build_hierarchy([new], [], EMPTY_LIFECYCLE), EMPTY_LIFECYCLE, compose=False)
    assert hot["model_calls"] == 0 and hot["reuse"]["cross_build_hits"] == 1
    contract = hot["candidates"][0]["evidence_pack"]["hierarchical_contract"]
    assert contract["hypothesis"]["description"] == mentions["value"]
    assert contract["reference_bindings"] == {}


def test_cross_build_reuse_preserves_currentness_before_rebinding(monkeypatch, tmp_path):
    calls = []
    install_view_agent(monkeypatch, calls)
    current = lambda: None
    discovery = HierarchicalDiscovery(
        client=SimpleNamespace(), cache_dir=tmp_path, require_current=lambda: current()
    )
    old = reusable_function()
    discovery.run(build_hierarchy([old], [], EMPTY_LIFECYCLE), EMPTY_LIFECYCLE, compose=False)
    new = reusable_function(build="receipt-new")

    def invalidated():
        raise ValueError("current dependency changed")

    current = invalidated
    with pytest.raises(ValueError, match="current dependency changed"):
        discovery.run(build_hierarchy([new], [], EMPTY_LIFECYCLE), EMPTY_LIFECYCLE, compose=False)
    assert len(calls) == 1


def test_parallel_layers_match_serial_and_cancel(monkeypatch, tmp_path):
    import json
    import threading
    import time
    from zscope.common.cancellation import (
        CancellationError,
        CancellationToken,
        current_cancellation_token,
    )

    functions = [function(f"leaf{i}") for i in range(8)]
    tree = build_hierarchy(functions, [], EMPTY_LIFECYCLE)
    ids = sorted(tree["functions"])
    tree["units"] = [
        {"id": "feature", "level": "feature", "members": ids},
        {"id": "module", "level": "module", "members": ids},
    ]
    lock = threading.Lock()
    active = peak = 0

    def model(agent, request):
        nonlocal active, peak
        unit = request["unit"]
        if unit["level"] == "function":
            with lock:
                active += 1
                peak = max(peak, active)
            time.sleep(0.20)
            with lock:
                active -= 1
        else:
            assert set(ids) <= request["children"].keys()
            if unit["level"] == "module":
                assert "feature" in request["children"]
        return AgentResponse(
            success=True, data=summary(unit), metadata={"cumulative_total_tokens": 7}
        )

    monkeypatch.setattr(ContractDiscoveryAgent, "run", model)

    def run(width):
        executor = HierarchicalDiscovery(
            client=object(),
            cache_dir=tmp_path / str(width),
            require_current=lambda: None,
            hierarchical_workers=width,
        )
        return executor.run(tree, EMPTY_LIFECYCLE)

    serial, parallel = run(1), run(4)
    speed = serial["elapsed_seconds"] / parallel["elapsed_seconds"]
    print(
        f"hierarchy serial={serial['elapsed_seconds']}s parallel={parallel['elapsed_seconds']}s speedup={speed:.2f}x"
    )
    assert peak == 4 and speed > 3.0
    serial.pop("elapsed_seconds")
    parallel.pop("elapsed_seconds")
    assert json.dumps(serial) == json.dumps(parallel)
    token = CancellationToken()
    seen = []

    def cancel(agent, request):
        seen.append(request["unit"]["id"])
        token.cancel("test")
        current_cancellation_token().raise_if_cancelled()

    monkeypatch.setattr(ContractDiscoveryAgent, "run", cancel)
    executor = HierarchicalDiscovery(
        client=object(),
        cache_dir=tmp_path / "cancel",
        require_current=lambda: None,
        hierarchical_workers=4,
        cancellation_token=token,
    )
    with pytest.raises(CancellationError):
        executor.run(tree, EMPTY_LIFECYCLE)
    assert 1 <= len(seen) <= 4 and not list((tmp_path / "cancel").glob("*.json"))


def test_deadline_retains_usage_settled_before_interruption(monkeypatch, tmp_path):
    from zscope.common.cancellation import current_cancellation_token
    from zscope.framework.llm_usage import ScanTokenUsageLedger

    ledger = ScanTokenUsageLedger()

    def interrupted(agent, request):
        ledger.settle(ledger.reserve(5, 3), prompt_tokens=5, completion_tokens=2)
        token = current_cancellation_token()
        token.cancel("deadline_exceeded")
        token.raise_if_cancelled()

    monkeypatch.setattr(ContractDiscoveryAgent, "run", interrupted)
    discovery = HierarchicalDiscovery(
        client=object(), cache_dir=tmp_path, require_current=lambda: None
    )
    report = discovery.run(
        build_hierarchy([function()], [], EMPTY_LIFECYCLE), EMPTY_LIFECYCLE, compose=False
    )
    assert report["ledger_total_tokens"] == ledger.snapshot()["consumed_tokens"] == 7
    assert report["completed_unit_tokens"] == 0 and not report["tokens_complete"]
    assert report["gaps"][0]["reason"] == "unit_deadline_exceeded"


def test_slow_leaf_does_not_delay_later_fast_leaves(monkeypatch, tmp_path):
    import json
    import time
    from threading import Lock

    tree = build_hierarchy([function(f"leaf{i}") for i in range(8)], [], EMPTY_LIFECYCLE)
    slow = min(tree["functions"])
    finished = {}
    lock = Lock()

    def run_unit(agent, request):
        unit = request["unit"]
        time.sleep(0.30 if unit["id"] == slow else 0.04)
        with lock:
            finished[unit["id"]] = time.monotonic()
        return AgentResponse(success=True, data=summary(unit), metadata={})

    monkeypatch.setattr(ContractDiscoveryAgent, "run", run_unit)

    def run(width):
        worker = HierarchicalDiscovery(
            client=object(),
            cache_dir=tmp_path / str(width),
            hierarchical_workers=width,
            require_current=lambda: None,
        )
        return worker.run(tree, EMPTY_LIFECYCLE, compose=False)

    serial = run(1)
    finished.clear()
    parallel = run(4)
    # All seven short leaves, including the second wave, finish before the first slow leaf.
    assert set(finished) == set(tree["functions"])
    assert all(end < finished[slow] for uid, end in finished.items() if uid != slow)
    print(
        "slow-leaf serial/parallel seconds",
        serial.pop("elapsed_seconds"),
        parallel.pop("elapsed_seconds"),
    )
    assert json.dumps(serial) == json.dumps(parallel)


def test_cache_refresh_failure_keeps_reused_summary_complete(monkeypatch, tmp_path):
    from zscope.orchestration import hierarchical_discovery as discovery_module

    install_view_agent(monkeypatch, [])
    worker = HierarchicalDiscovery(
        client=object(), cache_dir=tmp_path, require_current=lambda: None
    )

    def run(unit):
        return worker.run(
            build_hierarchy([unit], [], EMPTY_LIFECYCLE), EMPTY_LIFECYCLE, compose=False
        )

    run(reusable_function())

    def fail_write(*args):
        raise OSError("cache unavailable")

    monkeypatch.setattr(discovery_module, "write_json", fail_write)
    hot = run(reusable_function(build="new"))
    assert hot["reuse"]["cache_refresh_unavailable"] == hot["reuse"]["cross_build_hits"] == 1
    assert hot["status"] == "complete" and hot["model_calls"] == 0
    cold = run(reusable_function("other"))
    assert cold["reuse"]["cache_refresh_unavailable"] == 0
    assert any(g["reason"] == "cache_write_unavailable" for g in cold["gaps"])


def test_invalidated_layer_does_not_publish_completed_leaves(monkeypatch, tmp_path):
    from threading import Lock

    tree = build_hierarchy([function(f"leaf{i}") for i in range(8)], [], EMPTY_LIFECYCLE)
    finished = set()
    lock = Lock()

    def require_current():
        with lock:
            if len(finished) == 8:
                raise ValueError("input changed during layer")

    def run_unit(agent, request):
        unit = request["unit"]
        with lock:
            finished.add(unit["id"])
        return AgentResponse(success=True, data=summary(unit), metadata={})

    monkeypatch.setattr(ContractDiscoveryAgent, "run", run_unit)
    worker = HierarchicalDiscovery(
        client=object(), cache_dir=tmp_path, require_current=require_current, hierarchical_workers=2
    )
    with pytest.raises(ValueError, match="input changed during layer"):
        worker.run(tree, EMPTY_LIFECYCLE, compose=False)
    assert not list(tmp_path.rglob("*.json"))


def test_cancellation_returns_while_a_leaf_request_is_blocked(monkeypatch, tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    from zscope.common.cancellation import CancellationError, CancellationToken

    token = CancellationToken()
    started, release = Event(), Event()
    requests = []
    tree = build_hierarchy([function(f"leaf{i}") for i in range(3)], [], EMPTY_LIFECYCLE)

    def blocked(agent, request):
        requests.append(request["unit"]["id"])
        started.set()
        assert release.wait(timeout=10)
        return AgentResponse(success=True, data=summary(request["unit"]), metadata={})

    monkeypatch.setattr(ContractDiscoveryAgent, "run", blocked)
    worker = HierarchicalDiscovery(
        client=object(),
        cache_dir=tmp_path,
        hierarchical_workers=1,
        require_current=lambda: None,
        cancellation_token=token,
    )
    with ThreadPoolExecutor(max_workers=1) as caller:
        run = caller.submit(worker.run, tree, EMPTY_LIFECYCLE, compose=False)
        try:
            assert started.wait(timeout=5)
            token.cancel("scan cancelled")
            with pytest.raises(CancellationError, match="scan cancelled"):
                run.result(timeout=2)
            assert len(requests) == 1 and not list(tmp_path.rglob("*.json"))
        finally:
            release.set()


def test_bounded_unit_budget_prioritizes_blind_spots_and_skips_trivial(monkeypatch, tmp_path):
    trivial = function("tiny", "b1")
    trivial["start_line"], trivial["end_line"] = 1, 3
    trivial["facts"]["functions"][0]["events"] = []

    noisy_static = function("static_dense", "b1")
    noisy_static["start_line"], noisy_static["end_line"] = 1, 20
    noisy_static["facts"]["functions"][0]["events"] = [{"event_kind": "call"}]

    blind_cross = function("cross_boundary", "b1", calls=["peer"])
    blind_cross["start_line"], blind_cross["end_line"] = 1, 80
    blind_cross["facts"]["functions"][0]["events"] = [
        {"event_kind": "call", "callee": {"usr": "c:@F@peer"}},
        {"event_kind": "acquire"},
        {"event_kind": "lock"},
        {"event_kind": "return"},
    ]

    peer = function("peer", "b2")
    peer["start_line"], peer["end_line"] = 1, 50
    peer["facts"]["functions"][0]["events"] = [{"event_kind": "release"}, {"event_kind": "unlock"}]

    links = [{"target_id": "app", "members": ["b1", "b2"]}]
    tree = build_hierarchy([trivial, noisy_static, blind_cross, peer], links, EMPTY_LIFECYCLE)

    seen_requests = []

    def run_unit(agent, request):
        seen_requests.append((request["unit"]["level"], request["unit"]["id"], request["max_iterations"], deepcopy(request)))
        agent.visible.update(agent.members)
        leaf = agent.inventory[sorted(agent.members)[0]]
        return AgentResponse(success=True, data=summary(leaf), metadata={"cumulative_total_tokens": 10})

    monkeypatch.setattr(ContractDiscoveryAgent, "run", run_unit)
    discovery = HierarchicalDiscovery(
        client=SimpleNamespace(),
        cache_dir=tmp_path,
        require_current=lambda: None,
        max_iterations=8,
        leaf_max_iterations=4,
        max_units=4,
        max_function_units=2,
        max_feature_units=1,
        max_module_units=1,
        trivial_function_max_lines=5,
        static_candidate_counts={
            ("b1", "c:@F@static_dense"): 6,
            ("b1", "c:@F@cross_boundary"): 0,
            ("b2", "c:@F@peer"): 0,
        },
    )
    report = discovery.run(tree, EMPTY_LIFECYCLE)
    fn_calls = [item for item in seen_requests if item[0] == "function"]
    comp_calls = [item for item in seen_requests if item[0] != "function"]
    assert {item[1] for item in fn_calls} == {blind_cross["id"], peer["id"]}
    assert all(item[2] == 4 for item in fn_calls)
    assert all(item[2] == 8 for item in comp_calls)
    # Candidate-blindness: static_candidate_counts must never enter any prompt payload.
    assert all("static_candidate" not in str(item[3]) for item in seen_requests)
    assert report["budget"]["skipped_trivial_units"] == 1
    assert report["budget"]["skipped_budget_units"] >= 1
    assert report["budget"]["executed_units"]["function"] == 2
    assert any(g.get("reason") == "active_discovery_unit_budget_cap" for g in report["gaps"])


def test_soft_token_budget_stops_new_units_and_keeps_completed_results(monkeypatch, tmp_path):
    from zscope.framework.llm_usage import ScanTokenUsageLedger
    from zscope.orchestration.hierarchical_discovery import mode_outcomes

    ledger = ScanTokenUsageLedger()
    funcs = [function(f"f{i}", "b1") for i in range(4)]
    tree = build_hierarchy(funcs, [], EMPTY_LIFECYCLE)
    calls = []

    def run_unit(agent, request):
        calls.append(request["unit"]["id"])
        ledger.settle(ledger.reserve(60, 40), prompt_tokens=60, completion_tokens=40)
        agent.visible.update(agent.members)
        leaf = agent.inventory[sorted(agent.members)[0]]
        return AgentResponse(
            success=True,
            data=summary(leaf, hypothesis=True),
            metadata={"cumulative_total_tokens": 100},
        )

    monkeypatch.setattr(ContractDiscoveryAgent, "run", run_unit)
    discovery = HierarchicalDiscovery(
        client=SimpleNamespace(),
        cache_dir=tmp_path,
        require_current=lambda: None,
        hierarchical_workers=1,
        soft_token_budget=150,
    )
    report = discovery.run(tree, EMPTY_LIFECYCLE)
    assert len(calls) == 2
    assert report["status"] == "budget_limited"
    assert report["budget"]["soft_token_budget_reached"] is True
    assert report["budget"]["skipped_soft_token_budget_units"] >= 2
    assert report["ledger_total_tokens"] == 200
    assert len(report["summaries"]) == 2
    assert len(report["candidates"]) == 2
    assert all(c["location"].endswith(":2") for c in report["candidates"])
    assert any(g.get("reason") == "active_discovery_soft_token_budget_reached" for g in report["gaps"])
    outcomes = mode_outcomes([], report)
    assert outcomes["discovery_tokens"] == 200


def test_filter_active_discovery_candidates_suppresses_static_duplicates_and_keeps_blind_spots(monkeypatch, tmp_path):
    from zscope.orchestration.hierarchical_discovery import filter_active_discovery_candidates

    a = function("worker", "b1")
    a["end_line"] = 80
    b = function("caller", "b1")
    b["end_line"] = 80
    inv = {a["id"]: a, b["id"]: b}

    def make_cand(defect, sink_line, source_unit, source_line, obj, level="function", assumptions=()):
        h = summary(a, hypothesis=True)["hypotheses"][0]
        h["defect_class"] = defect
        h["source_ref"] = f"{source_unit['id']}:{source_line}"
        h["sink_ref"] = f"{a['id']}:{sink_line}"
        h["object"] = obj
        h["assumptions"] = list(assumptions)
        unit = {"id": f"{level.upper()}_1", "level": level}
        return HierarchicalDiscovery.candidate(h, inv, unit, "digest")

    # 1) Same anchor/mechanism emitted at both function and feature level -> dedup to feature.
    fn_dup = make_cand("resource_leak", 20, a, 10, "ctx.buf", level="function")
    feat_dup = make_cand("resource_leak", 21, b, 15, "ctx.buf", level="feature")
    # 2) Covered by deterministic static candidate (same function, same mechanism_family, nearby line).
    static_dup = make_cand("memory_leak", 42, a, 30, "req.ptr", level="function")
    # 3) Different mechanism family at the SAME line -> must NOT be suppressed.
    novel_diff_mech = make_cand("race", 42, a, 40, "req.state", level="function")
    # 4) Same mechanism family, different object & far line -> must NOT be suppressed.
    novel_far_line = make_cand("resource_leak", 70, b, 5, "other.fd", level="feature")

    static_anchors = [
        {
            "build_context_id": "b1",
            "function_usr": "c:@F@worker",
            "function": "worker",
            "line": 40,
            "source_line": 31,
            "mechanism_family": "resource_lifecycle",
            "subject": "req.ptr",
            "candidate_uid": "CAND_STATIC_1",
            "validation_cluster_uid": "VAL_STATIC_1",
        }
    ]
    filtered = filter_active_discovery_candidates(
        [fn_dup, feat_dup, static_dup, novel_diff_mech, novel_far_line],
        static_anchors=static_anchors,
        max_candidates=2,
    )
    assert filtered["raw_count"] == 5
    assert filtered["suppressed_duplicate_discovery"] == 1
    assert filtered["suppressed_duplicate_static"] == 1
    assert filtered["suppressed_budget_cap"] == 1
    assert len(filtered["submitted"]) == 2
    # Cross-function feature hypotheses rank ahead of single-function ones under global cap.
    assert {c["id"] for c in filtered["submitted"]} == {feat_dup["id"], novel_far_line["id"]}

    # Without cap, both novel candidates (different mechanism & far line) survive.
    uncapped = filter_active_discovery_candidates(
        [static_dup, novel_diff_mech, novel_far_line],
        static_anchors=static_anchors,
        max_candidates=0,
    )
    assert {c["id"] for c in uncapped["submitted"]} == {novel_diff_mech["id"], novel_far_line["id"]}

    # Per-unit cap inside HierarchicalDiscovery limits hypotheses emitted by one noisy unit.
    def noisy_run(agent, request):
        agent.visible.update(agent.members)
        val = summary(a, hypothesis=False)
        for line in (10, 20, 30, 40):
            h = summary(a, hypothesis=True)["hypotheses"][0]
            h["source_ref"] = f"{a['id']}:{line}"
            h["sink_ref"] = f"{a['id']}:{line}"
            h["violated_condition"] = f"leak at {line}"
            val["hypotheses"].append(h)
        return AgentResponse(success=True, data=val, metadata={"cumulative_total_tokens": 5})

    monkeypatch.setattr(ContractDiscoveryAgent, "run", noisy_run)
    capped_run = HierarchicalDiscovery(
        client=SimpleNamespace(),
        cache_dir=tmp_path,
        require_current=lambda: None,
        max_candidates_per_unit=2,
    ).run(build_hierarchy([a], [], EMPTY_LIFECYCLE), EMPTY_LIFECYCLE, compose=False)
    assert len(capped_run["candidates"]) == 2
    assert capped_run["budget"]["per_unit_candidates_capped"] == 2


def test_hierarchical_discovery_usage_attributed_to_active_discovery_stage():
    from zscope.framework.llm_usage import LLMUsageAttribution, ScanTokenUsageLedger

    attr = LLMUsageAttribution.from_trace(
        trace_agent="hierarchical_discovery",
        trace_label="contract_discovery; unit_id=FN_abc",
        llm_ref="default",
    )
    assert attr.stage == "active_discovery"
    assert attr.agent == "hierarchical_discovery"
    assert attr.audit_unit_uid == "FN_abc"

    ledger = ScanTokenUsageLedger()
    res = ledger.reserve(100, 50, attribution=attr)
    ledger.settle(res, prompt_tokens=100, completion_tokens=25, provider_reported=True)
    snap = ledger.snapshot()
    assert snap["usage_attribution"]["by_stage"]["active_discovery"]["total_tokens"] == 125
    assert snap["usage_attribution"]["by_agent"]["hierarchical_discovery"]["total_tokens"] == 125
    assert snap["usage_attribution"]["totals"]["total_tokens"] == 125


def test_compact_hierarchical_supplement_evicted_before_function_source():
    from zscope.core.validation.context_budget import fit_evidence

    source_text = "\n".join(f"{i}: int x{i} = {i};" for i in range(1, 30))
    evidence_slice = {
        "code": {"function_context": source_text},
        "obligation": {"function": "demo", "location": "demo.c:10"},
        "evidence": {"source": "x1", "sink": "x2"},
        "decision_facts": {"fact_uids": ["FACT_1"], "missing_fact_kinds": []},
        "hierarchical_supplement": {
            "authority": "unverified_context",
            "summary": {"unknowns": ["x" * 60_000]},
        },
    }
    fitted = fit_evidence(evidence_slice, max_tokens=12_000)
    assert fitted["code"]["function_context"] == source_text
    assert fitted["decision_critical_omissions"] == []
    assert fitted["hierarchical_supplement"] == {}
    assert "hierarchical_supplement" in fitted["slice_truncated_sections"]


def test_active_discovery_runtime_defaults_and_tier_isolation():
    from zscope.config.config import AnalysisConfig
    from zscope.config.support import load_runtime_spec
    from zscope.orchestration.parallel_analyzer import ParallelAnalyzer

    runtime = load_runtime_spec()
    assert runtime.analysis.active_discovery_max_units == 96
    assert runtime.analysis.active_discovery_max_function_units == 64
    assert runtime.analysis.active_discovery_max_feature_units == 24
    assert runtime.analysis.active_discovery_max_module_units == 8
    assert runtime.analysis.active_discovery_max_iterations == 8
    assert runtime.analysis.active_discovery_leaf_max_iterations == 4
    assert runtime.analysis.active_discovery_soft_token_budget == 15_000_000
    assert runtime.analysis.active_discovery_max_candidates == 60
    assert runtime.analysis.active_discovery_max_candidates_per_unit == 3

    with pytest.raises(ValueError):
        AnalysisConfig(active_discovery_max_units=0)
    with pytest.raises(ValueError):
        AnalysisConfig(active_discovery_soft_token_budget=-1)

    for depth in ("fast", "balanced"):
        stub = ParallelAnalyzer.__new__(ParallelAnalyzer)
        stub.base_config = SimpleNamespace(
            analysis=runtime.analysis,
            scan=SimpleNamespace(depth=depth),
        )
        stub._hierarchical_discovery_done = False
        stub._active_discovery_state = {"enabled": False, "profile": depth, "status": "not_run"}
        stub._run_hierarchical_discovery()
        assert stub._hierarchical_discovery_done is False
        assert stub._active_discovery_state["enabled"] is False

