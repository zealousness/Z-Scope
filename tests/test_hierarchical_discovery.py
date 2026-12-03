from copy import deepcopy
from types import SimpleNamespace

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


EMPTY_LIFECYCLE = {"boundaries": [], "lifetimes": []}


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
