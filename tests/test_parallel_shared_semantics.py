import threading
from pathlib import Path

import pytest

from zscope.config.config import (
    AgentConfig,
    AnalysisConfig,
    ConcurrencyConfig,
    IndexingConfig,
    LLMConfig,
    ProjectConfig,
    ZScopeConfig,
)
from zscope.config.function_entry import FunctionEntry
from zscope.core.analysis import analyzer as analyzer_module
from zscope.orchestration import parallel_analyzer as parallel_module
from zscope.orchestration.parallel_analyzer import ParallelAnalyzer
from zscope.orchestration.subagents import SubAgentTicket
from zscope.rules.catalog import RuleCatalogError
from zscope.semantics.models import LocalPatternSemantics
from zscope.orchestration.semantic_modeling import SessionSemanticResult
from zscope.orchestration.global_modeler import GlobalModelStats


class FakeCodeIndex:
    pass


@pytest.mark.parametrize("status", ["unknown", "unreachable"])
@pytest.mark.parametrize("exposure", [None, "api"])
def test_unreached_batch_occurrence_exposure(status, exposure):
    from zscope.core.validation.evidence import (
        build_validation_evidence_pack,
        build_validator_evidence_slice_v3,
    )

    issue = {
        "function": "helper",
        "entry_exposure": exposure,
        "reachability_attribution": {"status": status},
    }
    state = {"entry_func": "__batch__", "agent_context": {"func_name": "__batch__"}}
    pack = build_validation_evidence_pack(
        issue, state, "", code_index=FakeCodeIndex(), snapshot_store=None,
        score_components_fn=lambda *args: {},
    )
    occurrence = build_validator_evidence_slice_v3(issue, pack, "")["canonical_occurrence"]
    assert occurrence["entry_identity"] is None
    assert occurrence["entry_exposure"] == (exposure or "unknown")
    assert occurrence["entry_origin"] == ("discovered" if exposure else "unreached")
    assert occurrence["entry_is_external_root"] is bool(exposure)
    assert not occurrence["is_internal_diff_root"]
    assert "as the public trigger" not in " ".join(pack["validation_requirements"])


def _config(tmp_path: Path) -> ZScopeConfig:
    llm = LLMConfig(api_key="test", base_url="http://localhost", models=["test"])
    return ZScopeConfig(
        llm=llm,
        llms={"default": llm},
        indexing=IndexingConfig(),
        analysis=AnalysisConfig(
            snapshot_dir=str(tmp_path / "snapshots"),
            user_config_db=str(tmp_path / "user-config"),
        ),
        project=ProjectConfig(
            project_root=tmp_path,
            agents=[AgentConfig(name="vulnerability_analyzer", task="audit")],
        ),
        concurrency=ConcurrencyConfig(entry_workers=3),
    )


def test_analyzer_initializes_java_project_file_rule_cache(tmp_path: Path) -> None:
    analyzer = analyzer_module.Analyzer(_config(tmp_path), code_index=FakeCodeIndex())

    assert analyzer._java_project_file_rule_cache is None
    assert analyzer._java_project_file_rule_emitted is False
    with analyzer._java_project_file_rule_cache_lock:
        assert analyzer._java_project_file_rule_cache is None


def test_parallel_analyzer_builds_shared_semantics_once_per_batch(monkeypatch, tmp_path) -> None:
    counts = {"build": 0, "compile": 0}
    seen_semantics = []
    seen_overlays = []
    seen_lock = threading.Lock()

    class CountingLocalPatternSemanticBuilder:
        def __init__(self, *args, **kwargs):
            pass

        def build(self) -> LocalPatternSemantics:
            counts["build"] += 1
            semantics = LocalPatternSemantics()
            semantics.add_api("allocator", "shared_alloc", "test-builder")
            return semantics

    class CountingSemanticOverlayCompiler:
        def __init__(self, *args, **kwargs):
            pass

        def compile(self):
            counts["compile"] += 1
            return {"pointer_targets": [{"name": "shared_pointer_target"}]}

    def fake_run(self):
        semantics = self._get_local_pattern_semantics()
        overlay = self._get_semantic_overlay()
        assert "shared_alloc" in semantics.allocators
        assert overlay["pointer_targets"][0]["name"] == "shared_pointer_target"

        semantics.add_api(
            "allocator",
            f"{self.config.project.entry_function}_alloc",
            "test-run",
        )
        overlay.setdefault("mutated_entries", []).append(self.config.project.entry_function)

        with seen_lock:
            seen_semantics.append(semantics)
            seen_overlays.append(overlay)

        return {
            "overall_verdict": "clean",
            "issues": [],
            "metadata": {"audit_observations": [], "context_tokens": 1},
        }

    monkeypatch.setattr(
        parallel_module,
        "LocalPatternSemanticBuilder",
        CountingLocalPatternSemanticBuilder,
    )
    monkeypatch.setattr(
        analyzer_module,
        "LocalPatternSemanticBuilder",
        CountingLocalPatternSemanticBuilder,
    )
    monkeypatch.setattr(
        parallel_module,
        "SemanticOverlayCompiler",
        CountingSemanticOverlayCompiler,
    )
    monkeypatch.setattr(
        analyzer_module,
        "SemanticOverlayCompiler",
        CountingSemanticOverlayCompiler,
    )
    monkeypatch.setattr(analyzer_module.Analyzer, "run", fake_run)

    semantics = CountingLocalPatternSemanticBuilder().build()
    overlay = CountingSemanticOverlayCompiler().compile()
    result = SessionSemanticResult(GlobalModelStats(), local_semantics=semantics, overlay=overlay)
    parallel = ParallelAnalyzer(
        _config(tmp_path), code_index=FakeCodeIndex(), semantic_result=result
    )
    results = parallel.analyze_function_entries(
        [
            FunctionEntry("alpha"),
            FunctionEntry("beta"),
            FunctionEntry("gamma"),
        ]
    )

    assert counts == {"build": 1, "compile": 1}
    assert set(results) == {"alpha", "beta", "gamma"}
    assert {result.verdict for result in results.values()} == {"clean"}

    assert len(seen_semantics) == 3
    assert len({id(semantics) for semantics in seen_semantics}) == 3
    assert "alpha_alloc" not in parallel._shared_local_pattern_semantics.allocators
    assert "beta_alloc" not in parallel._shared_local_pattern_semantics.allocators
    assert "gamma_alloc" not in parallel._shared_local_pattern_semantics.allocators

    assert len(seen_overlays) == 3
    assert len({id(overlay) for overlay in seen_overlays}) == 3
    assert "mutated_entries" not in parallel._shared_semantic_overlay


def test_parallel_analyzer_runs_global_model_before_entries(monkeypatch, tmp_path) -> None:
    events = []

    class CountingLocalPatternSemanticBuilder:
        def __init__(self, *args, **kwargs):
            pass

        def build(self) -> LocalPatternSemantics:
            return LocalPatternSemantics()

    class CountingSemanticOverlayCompiler:
        def __init__(self, *args, **kwargs):
            pass

        def compile(self):
            return {}

    class FakeStats:
        reachable_functions = 1
        modeled_functions = 1
        cache_hit_functions = 0
        deterministic_snapshot_count = 0
        llm_snapshot_count = 1
        failed_functions = 0
        unresolved_entry_functions = 0
        reconciled_functions = 1
        reconciliation_failures = 0
        stage_complete = True

        def to_dict(self):
            return {"reachable_functions": 1, "modeled_functions": 1}

    class FakeGlobalModeler:
        result = SessionSemanticResult(FakeStats(), local_semantics=LocalPatternSemantics())

        def run(self, entries):
            events.append(("global", [entry.function_name for entry in entries]))
            return FakeStats()

    def fake_from_helpers(*args, **kwargs):
        return FakeGlobalModeler()

    def fake_run(self):
        events.append(("entry", self.config.project.entry_function))
        return {
            "overall_verdict": "clean",
            "issues": [],
            "metadata": {"audit_observations": [], "context_tokens": 1},
        }

    monkeypatch.setattr(
        parallel_module,
        "LocalPatternSemanticBuilder",
        CountingLocalPatternSemanticBuilder,
    )
    monkeypatch.setattr(
        analyzer_module,
        "LocalPatternSemanticBuilder",
        CountingLocalPatternSemanticBuilder,
    )
    monkeypatch.setattr(
        parallel_module,
        "SemanticOverlayCompiler",
        CountingSemanticOverlayCompiler,
    )
    monkeypatch.setattr(
        analyzer_module,
        "SemanticOverlayCompiler",
        CountingSemanticOverlayCompiler,
    )
    monkeypatch.setattr(parallel_module.GlobalModeler, "from_analyzer_helpers", fake_from_helpers)
    monkeypatch.setattr(analyzer_module.Analyzer, "run", fake_run)

    config = _config(tmp_path)
    config.analysis.enable_global_model = True
    parallel = ParallelAnalyzer(config, code_index=FakeCodeIndex())
    results = parallel.analyze_function_entries([FunctionEntry("alpha")])

    assert list(results) == ["alpha"]
    assert events == [("global", ["alpha"]), ("entry", "alpha")]
    assert parallel._last_global_model_stats == {
        "reachable_functions": 1,
        "modeled_functions": 1,
    }


def test_parallel_analyzer_continues_partial_when_global_model_fails(monkeypatch, tmp_path) -> None:
    observed_flags = []

    class CountingLocalPatternSemanticBuilder:
        def __init__(self, *args, **kwargs):
            pass

        def build(self) -> LocalPatternSemantics:
            return LocalPatternSemantics()

    class CountingSemanticOverlayCompiler:
        def __init__(self, *args, **kwargs):
            pass

        def compile(self):
            return {}

    class IncompleteStats:
        reachable_functions = 1
        modeled_functions = 0
        cache_hit_functions = 0
        deterministic_snapshot_count = 0
        llm_snapshot_count = 0
        failed_functions = 1
        unresolved_entry_functions = 0
        reconciled_functions = 0
        reconciliation_failures = 0
        stage_complete = False

        def to_dict(self):
            return {"failed_functions": 1, "stage_complete": False}

    class IncompleteGlobalModeler:
        result = SessionSemanticResult(IncompleteStats(), local_semantics=LocalPatternSemantics())

        def run(self, entries):
            return IncompleteStats()

    def incomplete_global_model(*args, **kwargs):
        return IncompleteGlobalModeler()

    def fake_run(self):
        observed_flags.append(self.config.analysis.enable_global_model)
        return {
            "overall_verdict": "clean",
            "issues": [],
            "metadata": {"audit_observations": [], "context_tokens": 1},
        }

    monkeypatch.setattr(
        parallel_module,
        "LocalPatternSemanticBuilder",
        CountingLocalPatternSemanticBuilder,
    )
    monkeypatch.setattr(
        analyzer_module,
        "LocalPatternSemanticBuilder",
        CountingLocalPatternSemanticBuilder,
    )
    monkeypatch.setattr(
        parallel_module,
        "SemanticOverlayCompiler",
        CountingSemanticOverlayCompiler,
    )
    monkeypatch.setattr(
        analyzer_module,
        "SemanticOverlayCompiler",
        CountingSemanticOverlayCompiler,
    )
    monkeypatch.setattr(
        parallel_module.GlobalModeler,
        "from_analyzer_helpers",
        incomplete_global_model,
    )
    monkeypatch.setattr(analyzer_module.Analyzer, "run", fake_run)

    config = _config(tmp_path)
    config.analysis.enable_global_model = True
    parallel = ParallelAnalyzer(config, code_index=FakeCodeIndex())
    parallel.analyze_function_entries([FunctionEntry("alpha")])

    assert observed_flags == [True]
    assert parallel.semantic_result.partial
    assert parallel._last_global_model_stats == {
        "failed_functions": 1,
        "stage_complete": False,
    }


def test_scan_validation_queue_validates_one_shared_ledger_group(tmp_path) -> None:
    """Wrapper occurrences are merged before any validator work is scheduled."""

    parallel = ParallelAnalyzer(_config(tmp_path), code_index=FakeCodeIndex())
    ticket = SubAgentTicket(
        id="RULE_1",
        skill="bounds",
        task="validate one structured bounds obligation",
        trigger="copy",
        line=12,
        context_slice="copy(dst, src, count);",
        priority_score=90,
        origin="src/demo.c:10",
        sink="src/demo.c:12",
        resource_kind="buffer",
        evidence={
            "candidate_uid": "CAND_SHARED",
            "evidence_hash": "evidence",
            "decision_evidence_hash": "decision",
            "validation_cluster_uid": "VAL_SHARED",
            "context_signature": "context",
            "candidate_payload": {
                "id": "RULE_1",
                "category": "bounds",
                "defect_class": "bounds",
                "function": "sink",
                "source": "count",
                "sink": "copy(dst, src, count)",
                "location": "src/demo.c:12",
            },
        },
    )
    parallel._candidate_ledger.add(
        ticket,
        source="clang_ast_cfg",
        call_path=["entry_a", "sink"],
        record_role="validation_obligation",
        entry_identity="entry_a",
    )
    parallel._candidate_ledger.add(
        ticket,
        source="graph_rule",
        call_path=["entry_b", "sink"],
        record_role="validation_obligation",
        entry_identity="entry_b",
    )

    from types import SimpleNamespace
    from zscope.core.validation.evidence import (
        build_validation_evidence_pack,
        build_validator_evidence_slice_v3,
    )
    from zscope.core.validation.runner import ValidationRunner

    parallel._last_materialized_entries = [
        FunctionEntry(
            "entry_a",
            exposure="resource_owner",
            diff_focus={
                "mode": "diff_impact",
                "context_callers": [{"function_name": "public_api"}],
                "changed_functions": [
                    {
                        "function_name": "sink",
                        "file_path": "src/demo.c",
                        "changed_lines": [12],
                        "diff_hunks": ["-old\\n+new"],
                    }
                ],
            },
        )
    ]
    original_partition = parallel._partition_fast_validation_queue

    def inspect(pending):
        (issue,) = pending
        assert issue["evidence_pack"]["entry_origin"] == "diff_internal_root"
        state = {"entry_func": "__batch__", "agent_context": {"func_name": "__batch__"}}
        index = SimpleNamespace(
            get_file_snippet=lambda *a: "", get_function_impl=lambda *a, **kw: {}
        )
        pack = build_validation_evidence_pack(
            issue,
            state,
            "",
            code_index=index,
            snapshot_store=None,
            score_components_fn=lambda *args: {},
        )
        entry = pack["entry_context"]
        assert entry["current_analysis_entry"] == "entry_a"
        assert not entry["zero_callers_is_expected_for_entry"]
        assert not ValidationRunner._externally_reachable(
            SimpleNamespace(raw_issue=issue, evidence_pack=pack)
        )
        requirements = " ".join(pack["validation_requirements"])
        assert "as the public trigger" not in requirements and "caller locks" in requirements
        occurrence = build_validator_evidence_slice_v3(issue, pack, "")["canonical_occurrence"]
        assert occurrence["is_internal_diff_root"] and not occurrence["entry_is_external_root"]
        assert occurrence["upstream_context_callers"] == [{"function_name": "public_api"}]
        assert occurrence["diff_context"][0]["diff_hunks"] == ["-old\\n+new"]
        return original_partition(pending)

    parallel._partition_fast_validation_queue = inspect
    parallel._run_scan_validation_queue()

    with pytest.raises(RuntimeError, match="candidate ledger is frozen"):
        parallel._candidate_ledger.add(
            ticket,
            source="late_producer",
            record_role="validation_obligation",
        )

    assert parallel._global_validation_state["validation_group_count"] == 1
    assert parallel._global_validation_state["scan_level_raw_occurrence_count"] == 2
    snapshot = parallel._candidate_ledger.lifecycle_snapshot()
    assert snapshot["summary"]["validation_group_count"] == 1
    assert snapshot["summary"]["raw_occurrence_count"] == 2
    assert snapshot["outcomes"][0]["candidate_disposition"] == "needs_review"
    # This fixture deliberately has no Validator agent, so the runner closes
    # the one queued obligation as review without issuing an LLM attempt.
    # ``test_validation_runner_selects_one_representative_per_validation_cluster``
    # covers the corresponding one-validator-call coalescing behavior.
    assert snapshot["outcomes"][0]["validation_attempt_count"] == 0


@pytest.mark.parametrize("mode", ["off", "shadow"])
@pytest.mark.parametrize("depth", ["balanced", "deep"])
def test_batch_without_exact_inventory_preserves_discovery_gap_before_freeze(
    monkeypatch, tmp_path, mode, depth
) -> None:
    from zscope.orchestration import snapshot_candidates

    config = _config(tmp_path)
    config.analysis.semantic_snapshot_candidate_mode = mode
    config.scan.depth = depth
    parallel = ParallelAnalyzer(config, code_index=FakeCodeIndex())
    parallel.semantic_result = object()
    events = []

    def assert_gap():
        assert parallel._active_discovery_state == {
            "enabled": False,
            "profile": depth,
            "status": "unavailable",
            "reason": "hierarchical_discovery_requires_exact_static_inventory",
        }

    def register(result, registrar, **kwargs):
        assert events == []
        assert_gap()
        assert result is parallel.semantic_result
        assert not registrar.ledger._frozen
        assert kwargs["mode"] == "shadow"
        events.append("snapshot")
        return []

    original_validate = parallel._run_scan_validation_queue

    def validate():
        assert_gap()
        events.append("validate")
        original_validate()
        assert parallel._candidate_ledger._frozen

    monkeypatch.setattr(parallel_module, "rollout_active_discovery_mode", lambda config: "active")
    monkeypatch.setattr(parallel, "_run_scan_validation_queue", validate)
    monkeypatch.setattr(snapshot_candidates, "register_conditional_snapshot_candidates", register)
    try:
        parallel.analyze_function_entries([])
        assert events == (["snapshot", "validate"] if mode == "shadow" else ["validate"])
    finally:
        parallel.close()


def test_instance_validation_checks_current_inputs_and_discovers_before_freeze(
    monkeypatch, tmp_path
):
    """Verify the production queue order; synthetic hooks do not prove native coverage."""
    config = _config(tmp_path)
    config.scan.depth = "deep"
    parallel = ParallelAnalyzer(config, code_index=FakeCodeIndex())
    parallel._batch_instance_scoped = True
    events = []

    def require_current():
        assert not parallel._candidate_ledger._frozen
        events.append("current")

    def discover():
        assert events == ["current"]
        assert not parallel._candidate_ledger._frozen
        events.append("hierarchical_discovery")

    original_freeze = parallel._candidate_ledger.freeze

    def freeze():
        assert events == ["current", "hierarchical_discovery"]
        events.append("freeze")
        original_freeze()

    monkeypatch.setattr(parallel, "require_current_instance_inputs", require_current)
    monkeypatch.setattr(parallel, "_run_hierarchical_discovery", discover)
    monkeypatch.setattr(parallel._candidate_ledger, "freeze", freeze)
    try:
        parallel._run_scan_validation_queue()
        assert events == ["current", "hierarchical_discovery", "freeze"]
        assert parallel._candidate_ledger._frozen
        assert parallel._global_validation_state["validation_queue_drained"] is True
    finally:
        parallel.close()


def test_project_deterministic_fact_pass_collects_reachable_function_once(tmp_path) -> None:
    class ReachableCodeIndex:
        def get_function_impl(self, name, **_kwargs):
            code = {
                "entry_a": """
int entry_a(void) {
    return worker();
}
""",
                "entry_b": """
int entry_b(void) {
    return worker();
}
""",
                "worker": """
int worker(void) {
    Job job;
    pthread_create(&tid, NULL, thread_main, &job);
    pthread_detach(tid);
    return 0;
}
""",
            }.get(name)
            if code is None:
                return None
            return {
                "name": name,
                "index_name": f"{name}@src/demo.c",
                "file": "src/demo.c",
                "code": code,
            }

        def get_callees(self, name, limit=0):
            del limit
            return [{"name": "worker", "file": "src/demo.c"}] if name.startswith("entry_") else []

    config = _config(tmp_path)
    # This pass deliberately exercises the Clang CFG detector.  Rule
    # governance now excludes that engine when the weak ``regex`` backend is
    # selected, so make the required structure capability explicit here.
    config.indexing.backend = "unified"
    config.analysis.project_deterministic_fact_pass_v1 = True
    config.analysis.decision_fact_graph_v1 = True
    config.analysis.decision_context_v32 = True
    parallel = ParallelAnalyzer(config, code_index=ReachableCodeIndex())
    parallel._shared_local_pattern_semantics = LocalPatternSemantics()
    parallel._shared_semantic_overlay = {}

    parallel._run_project_deterministic_fact_pass(
        [FunctionEntry("entry_a"), FunctionEntry("entry_b")]
    )

    state = parallel._project_fact_pass_state
    assert state["status"] == "complete"
    assert state["reachable_functions"] == 3
    assert state["rule_candidate_counts"] == {
        "by_engine": {"cpp_clang_cfg": 2},
        "by_rule": {"clang_cfg_stack_address_passed_to_thread": 2},
        "total": 2,
    }
    records = parallel._candidate_ledger.records()
    stack_records = [record for record in records if record.defect_class == "stack_escape"]
    assert len(stack_records) == 1
    assert len(stack_records[0].occurrence_uids) == 2
    assert stack_records[0].ticket.skill == "stack_escape"
    candidate_payload = stack_records[0].ticket.evidence["candidate_payload"]
    assert candidate_payload["candidate_kind"] == "deterministic_rule"
    assert candidate_payload["rule_engine"] == "cpp_clang_cfg"
    assert candidate_payload["rule_revision"] == 7
    assert candidate_payload["rule_catalog_sha256"]


def test_project_deterministic_fact_pass_rejects_unregistered_rule_before_ledger(
    tmp_path, monkeypatch
) -> None:
    class SingleFunctionCodeIndex:
        def get_function_impl(self, name, **_kwargs):
            return {
                "name": name,
                "index_name": f"{name}@src/demo.c",
                "file": "src/demo.c",
                "code": "int entry(void) { return 0; }",
            }

        def get_callees(self, _name, limit=0):
            del limit
            return []

    class UnknownRuleGenerator:
        def __init__(self, *_args, **_kwargs):
            pass

        def generate_issues(self, *_args, **_kwargs):
            return [{"rule_id": "not_registered", "defect_class": "stack_escape"}]

    config = _config(tmp_path)
    config.indexing.backend = "unified"
    parallel = ParallelAnalyzer(config, code_index=SingleFunctionCodeIndex())
    parallel._shared_local_pattern_semantics = LocalPatternSemantics()
    parallel._shared_semantic_overlay = {}
    monkeypatch.setattr(
        parallel_module,
        "ClangAstCfgCandidateGenerator",
        UnknownRuleGenerator,
    )

    with pytest.raises(RuleCatalogError, match="unknown c_cpp rule id"):
        parallel._run_project_deterministic_fact_pass([FunctionEntry("entry")])

    assert parallel._candidate_ledger.records() == []
