from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from zscope.agents.validator_agent.agent import ValidatorAgent
from zscope.agents.validator_agent.investigation import InvestigationSession
from zscope.common.cancellation import CancellationError, CancellationToken, bind_cancellation_token
from zscope.core.validation.evidence_completion import EvidenceCompletionQueue
from zscope.core.validation.execution_context import ExecutionContext, current_execution_context
from zscope.core.validation.runner import (
    ValidationRunner,
    _PreparedValidation,
    _ValidationWorkerResult,
)
from zscope.orchestration.scheduler import VALIDATOR_ROLE, ScanScheduler
from zscope.retrieval.instance_index import InstanceScope
from zscope.semantics.build_scope import current_build_id
from zscope.tools.contracts import tool_result
from zscope.tools.static_findings import QueryStaticFindingsTool


def _scheduled_groups(monkeypatch, run_worker, applied, checked, depth="balanced"):
    for number in range(6):
        scope = InstanceScope(
            f"build-{number % 2}", f"usr-{number}", f"scope-{number}", function_names=("entry",)
        )
        runner = object.__new__(ValidationRunner)
        runner._instance_scope = scope
        monkeypatch.setattr(
            runner,
            "config",
            SimpleNamespace(
                scan=SimpleNamespace(depth=depth), project=SimpleNamespace(language="c_cpp")
            ),
            raising=False,
        )
        row = {"candidate_uid": f"candidate-{number}", "impact_level": "high"}
        item = _PreparedValidation(0, row, "entry", "same code", {}, allow_v3=True)
        monkeypatch.setattr(
            runner,
            "_prepare_validation_group",
            lambda state, issues, fast, item=item: (
                (issues, [item]) if fast == (depth == "fast") else pytest.fail("incorrect depth")
            ),
        )
        monkeypatch.setattr(runner, "_assign_v3_investigation_budget", lambda prepared: prepared)
        monkeypatch.setattr(runner, "_finish_validation_group", lambda state, issues: None)
        monkeypatch.setattr(runner, "_validate_with_deadline", run_worker)

        def apply(state, result, scope=scope):
            assert threading.current_thread() is threading.main_thread()
            assert current_build_id() == scope.build_context_id
            applied.append(result)

        monkeypatch.setattr(runner, "_apply_validation_worker_result", apply)
        yield runner, [row], lambda scope=scope: checked.append(scope.identity)


@pytest.mark.parametrize("depth", ["fast", "balanced", "deep"])
def test_scheduler_shares_workers_and_restores_exact_scope(monkeypatch, depth):
    scheduler = ScanScheduler(entry_workers=1, validator_workers=4, investigator_workers=1)
    started = threading.Barrier(4)
    seen = {}
    applied: list[_ValidationWorkerResult] = []
    checked: list[str] = []

    def work(item, *, parent_token, validator_agent):
        number = int(item.raw_issue["candidate_uid"].rsplit("-", 1)[-1])
        seen[number] = current_execution_context()
        if number < 4:
            started.wait(timeout=3)
        time.sleep(0.15)
        if number == 4:
            raise ValueError("one worker failed")
        return _ValidationWorkerResult(item.index, item.raw_issue, item.issue_func, True)

    state = {"validation_queue_drained": False}
    try:
        before = time.monotonic()
        ValidationRunner.run_scheduled_scopes(
            state, _scheduled_groups(monkeypatch, work, applied, checked, depth), scheduler
        )
        assert time.monotonic() - before < 0.45
        assert state["validation_queue_drained"]
        assert [result.raw_issue["candidate_uid"] for result in applied] == [
            f"candidate-{number}" for number in range(6)
        ]
        assert [result.success for result in applied] == [True, True, True, True, False, True]
        assert seen == {
            number: ExecutionContext(f"build-{number % 2}", ("entry", f"usr-{number}"))
            for number in range(6)
        }
        assert all(checked.count(f"scope-{number}") >= 2 for number in range(6))
        probes_ready = threading.Barrier(4)

        def probe():
            probes_ready.wait(timeout=3)
            return current_execution_context()

        probes = [scheduler.submit(VALIDATOR_ROLE, probe) for _ in range(4)]
        assert [future.result(timeout=4) for future in probes] == [ExecutionContext()] * 4
    finally:
        scheduler.shutdown(cancel_futures=True)


def test_balanced_scheduler_cancels_inflight_scopes(monkeypatch):
    scheduler = ScanScheduler(entry_workers=1, validator_workers=2, investigator_workers=1)
    token = CancellationToken()
    joined = threading.Barrier(2)
    stopped = threading.Event()
    applied: list[_ValidationWorkerResult] = []
    checked: list[str] = []

    def work(item, *, parent_token, validator_agent):
        joined.wait(timeout=3)
        if item.raw_issue["candidate_uid"] == "candidate-0":
            raise CancellationError("controlled scan stop")
        try:
            while not parent_token.is_cancelled():
                time.sleep(0.01)
            parent_token.raise_if_cancelled()
        finally:
            stopped.set()

    state = {"validation_queue_drained": False}
    try:
        with (
            bind_cancellation_token(token),
            pytest.raises(CancellationError, match="controlled scan stop"),
        ):
            ValidationRunner.run_scheduled_scopes(
                state, _scheduled_groups(monkeypatch, work, applied, checked), scheduler
            )
        assert stopped.wait(2)
        assert not state["validation_queue_drained"] and not applied
    finally:
        token.cancel("test teardown")
        scheduler.shutdown(cancel_futures=True)


def test_instance_validation_streams_priority_windows_and_releases_helpers(monkeypatch):
    from weakref import WeakSet
    from zscope.orchestration.parallel_analyzer import ParallelAnalyzer

    owner = object.__new__(ParallelAnalyzer)
    owner.base_config = SimpleNamespace(scan=SimpleNamespace(depth="fast"), project=None)
    owner._cancellation_token = CancellationToken()
    owner._validation_semantics_snapshots = {}
    owner._validation_semantics_receipts = {}
    owner._validation_semantics_fact_receipts = {}
    owner._validation_contracts_by_build = {}
    owner._prepare_validation_semantic_window = lambda scopes: admissions.append(len(scopes))
    owner._require_validation_window_current = lambda scopes: rechecks.append(len(scopes))
    live = WeakSet()
    admissions = []
    rechecks = []
    created = []
    first_counts = []

    class Helper:
        def __init__(self, scope):
            self._instance_semantics_snapshot = SimpleNamespace(scope=scope)
            runner = object.__new__(ValidationRunner)
            runner.config = owner.base_config
            runner._instance_scope = scope
            runner.input_current_guard = self._require_instance_semantics_current
            self.validation_runner = runner

        def _require_instance_semantics_current(self):
            return None

    def build_helper(scope):
        helper = Helper(scope)
        live.add(helper)
        created.append(len(live))
        return helper

    def work(self, item, **kwargs):
        if not first_counts:
            first_counts.append(len(created))
        return _ValidationWorkerResult(item.index, item.raw_issue, item.issue_func, True)

    owner._instance_validation_helper = build_helper
    monkeypatch.setattr(ValidationRunner, "_prepare_validation_group", lambda self, state, issues, fast: (
        issues, [_PreparedValidation(i, issue, "entry", "code", {}) for i, issue in enumerate(issues)]
    ))
    monkeypatch.setattr(ValidationRunner, "_assign_v3_investigation_budget", lambda self, prepared: prepared)
    monkeypatch.setattr(ValidationRunner, "_validate_with_deadline", work)
    monkeypatch.setattr(ValidationRunner, "_finish_validation_group", lambda *args: None)
    monkeypatch.setattr(ValidationRunner, "_apply_validation_worker_result", lambda self, state, result: (
        state["issues"].append(result.raw_issue["id"])
    ))
    groups = [
        (
            InstanceScope("build", f"usr-{i}", f"scope-{i}", function_names=("entry",)),
            [{"id": (i, j), "severity": "high" if i % 2 else "low"} for j in range(2)],
        )
        for i in range(41)
    ]
    state = {"issues": [], "observations": [], "validation_queue_drained": False}
    with ScanScheduler(entry_workers=1, validator_workers=2, investigator_workers=1) as scheduler:
        owner._scheduler = scheduler
        owner._run_instance_validation_windows(
            state, groups, validator_workers=2, started=time.monotonic()
        )
        assert not live
    expected_order = [*range(1, 41, 2), *range(0, 41, 2)]
    assert state["issues"] == [(i, j) for i in expected_order for j in range(2)]
    assert state["validation_queue_drained"] and state["pending_new_issues"] == []
    assert sum(admissions) == 41 and max(admissions) <= 16
    assert first_counts and first_counts[0] <= 16 and max(created) <= 16
    assert sum(rechecks) >= 41 * 2


@pytest.mark.parametrize("depth", ["fast", "balanced", "deep"])
def test_instance_helpers_preserve_result_cache_scope(monkeypatch, depth):
    from zscope.core.validation.runner import ValidationResultCache
    from zscope.orchestration import parallel_analyzer as orchestration

    def new_analyzer(config, **kwargs):
        cache = kwargs["validation_result_cache"]
        if cache is None:
            cache = ValidationResultCache()
        return SimpleNamespace(validation_runner=SimpleNamespace(_validator_result_cache=cache))

    monkeypatch.setattr(orchestration, "Analyzer", new_analyzer)
    analyzer = SimpleNamespace(
        _scheduler=object(),
        base_config=SimpleNamespace(scan=SimpleNamespace(depth=depth)),
        _validation_semantic_snapshot=lambda scope: object(),
        _instance_semantics_context=object(),
        _validation_snapshot_is_frozen=lambda snapshot: True,
        code_index=object(),
        snapshot_store=None,
        user_config=None,
        force_ignore_history=False,
        maintain_mode=False,
        _candidate_ledger=None,
        _shared_llm_clients={},
        _validation_result_cache=ValidationResultCache(),
        _cancellation_token=None,
        _candidate_ir_persistence_lock=None,
        _decision_fact_cache={},
        project_knowledge_service=None,
    )
    scopes = [
        InstanceScope("build-a", "same-usr", "a"),
        InstanceScope("build-b", "same-usr", "b"),
    ]
    cache_a, cache_b = [
        orchestration.ParallelAnalyzer._instance_validation_helper(
            analyzer, scope
        ).validation_runner._validator_result_cache
        for scope in scopes
    ]
    cache_a.put("identical", {"verdict": "verified"})
    assert cache_a.get("identical") == {"verdict": "verified"}
    if depth in {"balanced", "deep"}:
        assert cache_b.get("identical") is None
    else:
        assert cache_a is cache_b is analyzer._validation_result_cache


def test_static_findings_handles_incomplete_frozen_and_backend_records():
    # A non-mapping ticket or attribution used to reach .get unconditionally.
    ledger = SimpleNamespace(
        is_frozen=True,
        frozen_records=lambda: [
            {
                "build_context_id": "a",
                "candidate_uid": "one",
                "ticket": "old-format",
                "terminal_issue": None,
            },
            {
                "build_context_id": "a",
                "candidate_uid": "two",
                "ticket": {"evidence": {"candidate_payload": False}},
                "terminal_issue": {
                    "attribution": ["legacy"],
                    "location": {"file": "a.c", "line": 4},
                },
            },
            {"build_context_id": "b", "candidate_uid": "foreign"},
        ],
    )
    index = SimpleNamespace(
        pinned_build_context_id="a",
        get_instance_backend_signals=lambda **kwargs: {
            "status": "complete",
            "build_context_id": "a",
            "rows": [None, {"file_path": "a.c", "line": 4, "tool": "saber"}],
        },
    )
    catalog = SimpleNamespace(snapshot=lambda: SimpleNamespace(records=[None]))
    result = QueryStaticFindingsTool(index, catalog, ledger).execute({})
    records = result["data"]["findings"]
    assert result["status"] == "partial"
    assert len(records) == 3
    assert {row["finding_id"] for row in records if row["record_type"] == "candidate"} == {
        "candidate:one",
        "candidate:two",
    }


def test_static_findings_through_scoped_catalog_keeps_only_pinned_candidates():
    from zscope.retrieval.instance_index import ScopedCodeIndex
    from zscope.tools.symbols import SymbolCatalog

    def unscoped_index():
        pytest.fail("The scoped catalog must not delegate to the project-wide index")

    base = SimpleNamespace(
        _cache_lock=threading.RLock(),
        _get_macro_definition_index=unscoped_index,
        _get_regex_type_definition_index=unscoped_index,
        _get_global_definition_index=unscoped_index,
    )
    scoped = ScopedCodeIndex(base, InstanceScope("build", "usr", "entry"))
    catalog = SymbolCatalog(scoped)
    ledger = SimpleNamespace(
        is_frozen=True,
        frozen_records=lambda: [
            {"build_context_id": build, "candidate_uid": build} for build in ("build", "other")
        ],
    )
    result = QueryStaticFindingsTool(scoped, catalog, ledger).execute({})
    assert result["status"] == "partial"
    assert result["coverage"]["details"]["build_context_id"] == "build"
    assert [row["finding_id"] for row in result["data"]["findings"]] == ["candidate:build"]
    assert not catalog.snapshot().records
    assert {
        "_get_macro_definition_index",
        "_get_regex_type_definition_index",
        "_get_global_definition_index",
    } <= set(scoped.scope_report()["blocked_consumers"])


@pytest.mark.parametrize("depth", ["fast", "balanced", "deep"])
def test_v1_preserves_depth_prompt_and_allocates_output_room(depth):
    calls: list[dict[str, Any]] = []

    def completion(messages, **kwargs):
        if not calls:
            assert ("State the decisive evidence concisely" in messages[-1]["content"]) is (
                depth != "fast"
            )
        calls.append(kwargs)
        result = {
            "verdict": "uncertain",
            "reasoning": "Need current evidence.",
            "positive_evidence": [],
            "negative_evidence": [],
            "evidence_refs": [],
            "blocking_negative_evidence": False,
            "missing_fact_request": None,
        }
        return {
            "choices": [
                {
                    "finish_reason": "length" if len(calls) == 1 else "stop",
                    "message": {"content": "{" if len(calls) == 1 else json.dumps(result)},
                }
            ],
            "usage": {},
        }

    client = SimpleNamespace(
        chat_completion=completion, max_tokens=8192, supports_structured_output=True
    )
    result = ValidatorAgent(client, []).run(
        {
            "scan_depth": depth,
            "finding_uid": "candidate",
            "validation_cluster_uid": "cluster",
            "validation_pass": "initial",
            "evidence_slice": {
                "protocol_version": "zscope.validator-protocol.v3",
                "obligation": {"candidate_uid": "candidate", "validation_cluster_uid": "cluster"},
            },
        }
    )
    assert result.success and result.data["verdict"] == "uncertain"
    assert calls[0]["max_tokens"] == 12288 < calls[1]["max_tokens"]
    assert result.metadata["validator_length_retry_count"] == 1


def _session(build, execute, *, followup=""):
    return InvestigationSession(
        {
            "scan_depth": "balanced",
            "candidate_build_context_id": build,
            "autonomous_validation": True,
            "balanced_followup_kind": followup,
            "evidence_slice": {
                "obligation": {"candidate_uid": "candidate", "validation_cluster_uid": "cluster"},
                "allowed_missing_fact_kinds": [followup] if followup else [],
            },
        },
        execute_tool=execute,
        tools_schema=[],
        pass_kind="investigation_synthesis",
    )


def test_duplicate_observation_reuses_original_toolfact_without_growing_catalog():
    calls = []

    def execute(name, args):
        calls.append((name, args))
        return tool_result(
            status="ok", data={"source": {"code": "int x = 0;", "build_context_id": "build"}}
        )

    session = _session("build", execute)
    first = session("read_code", {"file_path": "demo.c", "start_line": 1})
    second = session(
        "read_code", {"start_line": 1, "build_context_id": "build", "file_path": "demo.c"}
    )
    assert len(calls) == 1
    assert second["reused_from_tool_fact"] == first["evidence_ref"]
    assert "data" not in second
    assert list(session.tool_fact_catalog) == [first["evidence_ref"]]
    session.no_new_evidence_fact_stop = True
    stopped = session("read_code", {"file_path": "demo.c", "start_line": 1})
    assert "no_new_evidence_fact_stop" in stopped["error"]
    assert len(calls) == 1
    fact = session.record_fact(
        {
            "fact_kind": "value_range",
            "summary": "x starts at zero",
            "evidence_refs": [second["reused_from_tool_fact"]],
        }
    )["fact"]
    issue = {"build_context_id": "build", "missing_fact_kinds": ["value_range"]}
    ValidationRunner._apply_v3_investigation_facts(
        issue,
        {"verdict": "verified", "evidence_refs": [fact["fact_uid"]]},
        {
            "validator_tool_fact_catalog": session.tool_fact_catalog,
            "validator_investigation_facts": [fact],
        },
    )
    assert issue["v3_evidence_closure"]["complete"] and not issue["missing_fact_kinds"]


@pytest.mark.parametrize("functions", [[], None, [None]])
def test_balanced_followup_requires_a_function_body(functions):
    index = SimpleNamespace(
        pinned_build_context_id="build",
        get_function_program_facts=lambda *a, **k: {
            "build_context_id": "build",
            "complete": True,
            "function_identity": {"usr": "usr"},
            "functions": functions,
        },
    )
    issue = {"function": "entry", "file": "a.c", "build_context_id": "build"}
    assert EvidenceCompletionQueue.balanced_followup_context(issue, index, "value_range") == {}


@pytest.fixture
def followup_index(tmp_path: Path, monkeypatch):
    from zscope.config.config import IndexingConfig
    from zscope.retrieval.clang_backend import ClangBackend
    from zscope.retrieval.code_index import CodeIndex

    executable = os.environ.get("Z_SCOPE_TEST_CLANG_INDEXER")
    if not executable:
        pytest.skip("native follow-up requires Z_SCOPE_TEST_CLANG_INDEXER")
    monkeypatch.setenv("Z_SCOPE_CLANG_BATCH_MEMORY_MB", "512")
    source = tmp_path / "followup.c"
    source.write_text(
        """#include <pthread.h>
#include <stdlib.h>
#include <unistd.h>
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static int *borrowed;
static int *published;
static unsigned length;
struct connection { int fd; };
static void remember(int *p) {
    pthread_mutex_lock(&lock);
    borrowed = p;
    pthread_mutex_unlock(&lock);
}
int callback_driver(int *p) {
    remember(p);
    free(p);
    return *borrowed;
}
static void publish(int *p, unsigned n) { published = p; length = n; }
void *writer(void *p) { publish(p, 1); return NULL; }
int publish_driver(int *p) {
    pthread_t thread;
    if (pthread_create(&thread, NULL, writer, p)) return 0;
    int result = length ? *published : 0;
    pthread_join(thread, NULL);
    return result;
}
static void destroy(struct connection *c) {
    if (c->fd >= 0 && c->fd < 1024) close(c->fd);
    free(c);
}
void cleanup_driver(struct connection *c, int fd) {
    c->fd = dup2(fd, 2048);
    destroy(c);
}
int ordered_callback(int *p) {
    remember(p);
    int result = *borrowed;
    free(p);
    return result;
}
void synchronized_publish(int *p) {
    pthread_mutex_lock(&lock);
    publish(p, 1);
    pthread_mutex_unlock(&lock);
}
void destroy_all(struct connection *c) {
    if (c->fd >= 0) close(c->fd);
    free(c);
}
""",
        encoding="utf-8",
    )
    database = tmp_path / "compile_commands.json"
    database.write_text(
        json.dumps(
            [
                {
                    "file": str(source),
                    "directory": str(tmp_path),
                    "arguments": ["clang", "-pthread", "-c", str(source)],
                }
            ]
        ),
        encoding="utf-8",
    )
    backend = ClangBackend(frontend="batch", clang_indexer_path=executable, max_threads=2)
    assert backend.initialize(str(tmp_path), compile_commands_path=str(database))
    try:
        yield CodeIndex(
            tmp_path, database, backend=backend, indexing_config=IndexingConfig(backend="clang")
        ), source
    finally:
        backend.close()


@pytest.mark.parametrize(
    ("rule", "function", "caller", "kind", "snippet"),
    [
        (
            "global_callback_context_borrowed_under_lock",
            "remember",
            "callback_driver",
            "caller_contract",
            "remember(p);",
        ),
        (
            "clang_cfg_global_pointer_length_pair_published_without_lock",
            "publish",
            "writer",
            "caller_contract",
            "publish(p, 1);",
        ),
        (
            "clang_cfg_fd_open_return_without_close",
            "destroy",
            "cleanup_driver",
            "value_range",
            "if (c->fd >= 0",
        ),
    ],
)
@pytest.mark.parametrize("depth", ["balanced", "deep"])
def test_balanced_followup_uses_real_current_calls_and_cfg(
    followup_index, rule, function, caller, kind, snippet, depth
):
    from zscope.config.function_entry import FunctionEntry
    from zscope.core.validation.pipeline import ValidationPipeline
    from zscope.orchestration.entry_instances import plan_entry_instances
    from zscope.retrieval.instance_index import ScopedCodeIndex
    from zscope.rules.validation_obligations import attach_obligation_binding
    from zscope.tools.read_code import ReadCodeTool
    from zscope.tools.source_access import ProjectSourceAccess
    from zscope.tools.symbols import SymbolCatalog

    index, source = followup_index
    plan = plan_entry_instances(index, [FunctionEntry(function, file_path=source.name)])
    assert len(plan.instances) == 1
    scope = InstanceScope.from_entry_instance(plan.instances[0])
    scoped = ScopedCodeIndex(index, scope)
    build = scope.build_context_id
    line = next(
        number for number, text in enumerate(source.read_text().splitlines(), 1) if snippet in text
    )
    raw = {
        "rule": rule,
        "function": function,
        "build_context_id": build,
        "file_path": source.name,
        "line": line,
        "validation_mode": depth,
        "candidate_uid": "candidate",
        "validation_cluster_uid": "cluster",
        "source": snippet,
        "sink": caller,
        "resource_identity": function,
        "missing_fact_kinds": [kind],
        "decision_fact_slice": {"missing_fact_kinds": [kind]},
    }
    assert attach_obligation_binding(raw)
    assert EvidenceCompletionQueue.balanced_followup_kind(raw) == kind
    ctx = EvidenceCompletionQueue.balanced_followup_context(raw, scoped, kind)
    assert ctx["function_usr"] == scope.usr
    assert caller in {row["caller_name"] for row in ctx["observed_direct_callers"]}
    if kind == "value_range":
        assert any("1024" in row["condition"] for row in ctx["guards_at_finding"])
    assert not EvidenceCompletionQueue.balanced_followup_context(
        {**raw, "build_context_id": "foreign"}, scoped, kind
    )

    tool = ReadCodeTool(scoped, SymbolCatalog(scoped), ProjectSourceAccess(source.parent))
    session = _session(build, lambda name, args: tool.execute(args), followup=kind)
    observed = session("read_code", {"file_path": source.name, "start_line": 1, "end_line": 36})
    fact = session.record_fact(
        {
            "fact_kind": kind,
            "summary": f"Current compiled {caller} reaches {function} on the cited path.",
            "evidence_refs": [observed["evidence_ref"]],
        }
    )["fact"]
    facts = [fact]
    for extra in (["happens_before"] if function == "publish" else ["cleanup_coverage"]):
        facts.append(
            session.record_fact(
                {
                    "fact_kind": extra,
                    "summary": f"Source shows the relevant synchronization or cleanup in {caller}.",
                    "evidence_refs": [observed["evidence_ref"]],
                }
            )["fact"]
        )
    verdict = {
        "schema_version": "zscope.validator-result.v3",
        "candidate_uid": "candidate",
        "validation_cluster_uid": "cluster",
        "pass": "investigation_synthesis",
        "stop_reason": "investigation_complete",
        "verdict": "verified",
        "blocking_negative_evidence": False,
        "positive_evidence": ["The current source contains the required path."],
        "evidence_refs": [item["fact_uid"] for item in facts],
    }
    metadata = {
        "validator_tool_fact_catalog": session.tool_fact_catalog,
        "validator_investigation_facts": facts,
    }
    not_resolved = {**raw, "build_context_id": "foreign"}
    ValidationRunner._apply_v3_investigation_facts(not_resolved, verdict, metadata)
    assert not_resolved["missing_fact_kinds"] == [kind]
    outstanding = {**raw}
    ValidationRunner._apply_v3_investigation_facts(
        outstanding,
        {**verdict, "verdict": "uncertain", "missing_fact_request": {"fact_kind": kind}},
        metadata,
    )
    assert outstanding["missing_fact_kinds"] == [kind]
    ValidationRunner._apply_v3_investigation_facts(raw, verdict, metadata)
    assert raw["missing_fact_kinds"] == raw["decision_fact_slice"]["missing_fact_kinds"] == []
    assert raw["v3_evidence_closure"]["complete"]
    pipeline = ValidationPipeline(SimpleNamespace(get_user_feedback=lambda issue: None))
    outcome = pipeline.apply_validator_result(
        raw, verdict, verdict="verified", score_data={"final_score": 0.1}
    )
    assert outcome.report_bucket == "issues", raw.get("promotion_review_reason")
    assert raw["candidate_disposition"] == "confirmed"


@pytest.mark.parametrize(
    ("rule", "function", "snippet", "reason"),
    [
        (
            "global_callback_context_borrowed_under_lock",
            "ordered_callback",
            "int result = *borrowed;",
            "The caller consumes the borrow before releasing the object.",
        ),
        (
            "clang_cfg_global_pointer_length_pair_published_without_lock",
            "synchronized_publish",
            "publish(p, 1);",
            "The observed caller holds the mutex across publication.",
        ),
        (
            "clang_cfg_fd_open_return_without_close",
            "destroy_all",
            "if (c->fd >= 0) close(c->fd);",
            "Every nonnegative descriptor reaches the close operation.",
        ),
    ],
)
def test_balanced_followup_with_compiled_blocking_evidence_stays_out_of_confirmed(
    followup_index, rule, function, snippet, reason
):
    from zscope.config.function_entry import FunctionEntry
    from zscope.core.validation.pipeline import ValidationPipeline
    from zscope.orchestration.entry_instances import plan_entry_instances
    from zscope.rules.validation_obligations import attach_obligation_binding
    from zscope.tools.read_code import ReadCodeTool
    from zscope.tools.source_access import ProjectSourceAccess
    from zscope.tools.symbols import SymbolCatalog

    index, source = followup_index
    scope = InstanceScope.from_entry_instance(
        plan_entry_instances(index, [FunctionEntry(function, file_path=source.name)]).instances[0]
    )
    scoped = scope.wrap(index)
    build = scope.build_context_id
    kind = EvidenceCompletionQueue.balanced_followup_kind({"rule": rule})
    raw = {
        "rule": rule,
        "function": function,
        "file_path": source.name,
        "build_context_id": build,
        "validation_mode": "balanced",
        "candidate_uid": "candidate",
        "validation_cluster_uid": "cluster",
        "source": snippet,
        "sink": function,
        "resource_identity": function,
        "missing_fact_kinds": [kind],
    }
    assert attach_obligation_binding(raw)
    tool = ReadCodeTool(scoped, SymbolCatalog(scoped), ProjectSourceAccess(source.parent))
    session = _session(build, lambda name, args: tool.execute(args), followup=kind)
    first = next(
        number
        for number, text in enumerate(source.read_text().splitlines(), 1)
        if f"{function}(" in text
    )
    observation = session(
        "read_code", {"file_path": source.name, "start_line": first, "end_line": first + 5}
    )
    assert snippet in observation["data"]["source"]["code"]
    fact = session.record_fact(
        {
            "fact_kind": kind,
            "summary": reason,
            "evidence_refs": [observation["evidence_ref"]],
        }
    )["fact"]
    verdict = {
        "schema_version": "zscope.validator-result.v3",
        "candidate_uid": "candidate",
        "validation_cluster_uid": "cluster",
        "pass": "investigation_synthesis",
        "stop_reason": "investigation_complete",
        "verdict": "verified",
        "blocking_negative_evidence": True,
        "negative_evidence": [reason],
        "positive_evidence": ["The path exists in this build."],
        "evidence_refs": [fact["fact_uid"]],
    }
    ValidationRunner._apply_v3_investigation_facts(
        raw,
        verdict,
        {
            "validator_tool_fact_catalog": session.tool_fact_catalog,
            "validator_investigation_facts": [fact],
        },
    )
    pipeline = ValidationPipeline(SimpleNamespace(get_user_feedback=lambda issue: None))
    assert (
        pipeline.apply_validator_result(
            raw, verdict, verdict="verified", score_data={"final_score": 1.0}
        ).report_bucket
        == "observations"
    )
    assert raw["candidate_disposition"] == "needs_review"


@pytest.mark.parametrize("depth", ["fast", "balanced", "deep"])
@pytest.mark.parametrize("primary_status", ["confirmed", "needs_review", "rejected_with_evidence"])
def test_scheduled_mirror_retries_keep_independent_investigation(
    monkeypatch, depth, primary_status
):
    from test_fast_precision_optimization import mirror_candidate
    from test_validation_runner import _runner, _state, _validator_v3_result
    from zscope.framework.base import AgentResponse

    first = mirror_candidate("a", "clang_ast_cfg", "clang_cfg_return_with_lock_held")
    alias = mirror_candidate("b", "regex", "return_while_lock_held")
    for row in (first, alias):
        row["security_obligation"]["obligation_uid"] = row["id"]
        row["resource_identity"] = "lock_object"
    state = _state(first)
    runner = _runner(None, scan=SimpleNamespace(depth=depth))
    runner.config.project.language = "c_cpp"
    started = []
    investigated = []

    def investigate(request, *, max_iterations):
        investigated.append((request["finding_uid"], max_iterations))
        session = _session(
            "build-a",
            lambda *_: tool_result(
                status="ok",
                data={
                    "source": {
                        "file": "sample.c",
                        "start_line": 20,
                        "code": "return -1;",
                        "build_context_id": "build-a",
                    }
                },
            ),
        )
        observation = session("read_code", {"file_path": "sample.c", "start_line": 20})
        fact = session.record_fact(
            {
                "fact_kind": "lockset",
                "summary": "return reached while holding the mutex",
                "evidence_refs": [observation["evidence_ref"]],
            }
        )["fact"]
        return AgentResponse(
            success=True,
            data={
                **_validator_v3_result(
                    validation_pass="investigation_synthesis", verdict="verified"
                ),
                "candidate_uid": request["finding_uid"],
                "validation_cluster_uid": request["validation_cluster_uid"],
                "evidence_refs": [fact["fact_uid"]],
            },
            metadata={
                "validator_tool_fact_catalog": session.tool_fact_catalog,
                "validator_investigation_facts": [fact],
            },
        )

    agent = SimpleNamespace(investigate=investigate)
    monkeypatch.setattr(runner, "_model_result_requires_review", lambda *_: True)

    def work(item, **kwargs):
        started.append(item.raw_issue["id"])
        if item.raw_issue is alias and depth in {"balanced", "deep"}:
            assert item.allow_v3 and item.v3_max_iterations > 0
            data = runner._run_v3_targeted_investigation(
                item, agent, _validator_v3_result(), runner._empty_token_metadata()
            )
            assert data["pass"] == "investigation_synthesis" and data["verdict"] == "verified"
            return _ValidationWorkerResult(
                item.index, item.raw_issue, item.issue_func, True, val_data=data
            )
        return _ValidationWorkerResult(item.index, item.raw_issue, item.issue_func, True)

    def apply(state, result):
        if result.raw_issue is alias and depth != "fast":
            ValidationRunner._apply_validation_worker_result(runner, state, result)
            assert alias["candidate_disposition"] == "confirmed", (
                alias.get("validator_claim_replay"),
                alias.get("promotion_review_reason"),
            )
        else:
            result.raw_issue["candidate_disposition"] = (
                primary_status if result.raw_issue is first else "confirmed"
            )

    original = runner._prepare_validation_group

    def prepare(state, issues, *, fast):
        assert fast is (depth == "fast")
        return original(state, issues, fast=fast)

    monkeypatch.setattr(runner, "_prepare_validation_group", prepare)
    monkeypatch.setattr(runner, "_validate_with_deadline", work)
    monkeypatch.setattr(runner, "_apply_validation_worker_result", apply)
    scheduler = ScanScheduler(entry_workers=1, validator_workers=2, investigator_workers=1)
    try:
        ValidationRunner.run_scheduled_scopes(
            state, [(runner, [first, alias], lambda: None)], scheduler
        )
    finally:
        scheduler.shutdown(cancel_futures=True)
    shared = primary_status == "confirmed"
    assert alias["candidate_disposition"] == ("deduplicated_alias" if shared else "confirmed")
    assert sorted(started) == (["a"] if shared else ["a", "b"])
    if not shared and depth != "fast":
        assert investigated == [
            ("b", alias["validator_pass_history"][-1]["max_iterations"])
        ]
        assert alias["validator_v3_entered"]


@pytest.mark.parametrize("depth", ["balanced", "deep"])
def test_tool_message_projection_pins_folded_history_at_high_water(depth, monkeypatch):
    from copy import deepcopy
    from zscope.agents.validator_agent import investigation
    from zscope.framework.llm_client import LLMClient

    code = "int value;\n" * 350
    session = _session(
        "build",
        lambda *_: tool_result(
            status="ok",
            data={
                "source": {
                    "file": "a.c",
                    "start_line": 2,
                    "end_line": 351,
                    "code": code,
                    "build_context_id": "build",
                }
            },
        ),
    )
    session.input_data.update(scan_depth=depth)
    original = session("read_code", {"file_path": "a.c", "start_line": 2})
    ref = original["evidence_ref"]
    def turn(i):
        return [
            {"role": "assistant", "content": "", "tool_calls": [{"id": str(i)}]},
            {"role": "tool", "tool_call_id": str(i), "content": json.dumps(original)},
        ]

    transcript = [msg for i in range(4) for msg in turn(i)]
    below = deepcopy(transcript)
    session.project_investigation_messages(below, spent_tokens=0)
    assert below == transcript
    transcript.extend(turn(4))
    monkeypatch.setattr(
        investigation, "_COMPACTION_TRIGGER_TOKENS", LLMClient.estimate_tokens(transcript) - 1
    )
    catalog = deepcopy(session.tool_fact_catalog)
    receipts = deepcopy(session.repeat_query_receipts)
    unprojected = deepcopy(transcript)
    wire = deepcopy(unprojected)
    session.project_investigation_messages(wire, spent_tokens=0)
    assert session._compacted_up_to_index == 4
    folded = json.loads(wire[1]["content"])
    assert folded["evidence_ref"] == ref and folded["location"]["end_line"] == 351
    assert folded["location"]["file"] == "a.c" and len(wire[1]["content"]) < 1000
    assert wire[4:] == transcript[4:] and unprojected == transcript

    transcript.extend(turn(5))
    next_wire = deepcopy(transcript)
    session.project_investigation_messages(next_wire, spent_tokens=0)
    assert session._compacted_up_to_index == 4
    assert json.dumps(next_wire[:len(wire)]).encode() == json.dumps(wire).encode()
    assert next_wire[len(wire):] == turn(5)
    assert session.tool_fact_catalog == catalog and session.repeat_query_receipts == receipts

    session.input_data["v3_soft_token_budget"] = 100
    session.project_investigation_messages(wire, spent_tokens=101)
    assert "advisory" in wire[-1]["content"]
    assert session("read_code", {"file_path": "a.c", "start_line": 2})["evidence_ref"] == ref
    fact = session.record_fact(
        {"fact_kind": "value_range", "summary": "source read", "evidence_refs": [ref]}
    )["fact"]
    issue = {"build_context_id": "build", "missing_fact_kinds": ["value_range"]}
    ValidationRunner._apply_v3_investigation_facts(
        issue,
        {"verdict": "verified", "evidence_refs": [fact["fact_uid"]]},
        {
            "validator_tool_fact_catalog": session.tool_fact_catalog,
            "validator_investigation_facts": [fact],
        },
    )
    assert issue["v3_evidence_closure"]["complete"]


@pytest.fixture(scope="module")
def batch2_compiled(tmp_path_factory):
    import subprocess
    from cpp_memory_tools import compiler
    from test_single_slot_pool import native_index

    root = tmp_path_factory.mktemp("batch2")
    source = root / "conditions.c"
    source.write_text(
        """#include <stdlib.h>
#include <sys/socket.h>
static int fill(int *out, int value) {
    if (value < 0) return -1;
    *out = value;
    return 0;
}
static int report_value(int n) { return n; }
static int discard_value(int n) { return 0; }
int discarded(int value) {
    int result = 0;
    fill(&result, value);
    return discard_value(result);
}
int dependent(int value) {
    int result = 0;
    fill(&result, value);
    return report_value(result);
}
int independent(int value) {
    int result = 0;
    fill(&result, value);
    return report_value(value);
}
static int saved;
static int set_value(int a) {
    if (a < 0) return -1;
    saved = a;
    return 0;
}
static volatile int published;
static void consult(void) { published = saved; }
static int finish(void) { return 0; }
int masked(int a) {
    set_value(a);
    consult();
    return finish();
}
void *array_from_socket(int fd) {
    size_t q;
    recv(fd, &q, sizeof(q), 0);
    return calloc(q, sizeof(int));
}
void *capped(size_t q) {
    if (q > 128) return NULL;
    return malloc(q);
}
void *changed(size_t q) {
    if (q > 128) return NULL;
    --q;
    return malloc(q);
}
static void *zeroed(size_t q) { return calloc(q, 1); }
void *through_zeroed(size_t q) { return zeroed(q); }
static void *reserve(size_t k) {
    return malloc(k);
}
void *bounded_caller(void) { return reserve(32); }
void *open_caller(size_t argument) {
    return reserve(argument);
}
static void *escaped(size_t k) {
    return malloc(k);
}
void *(*factory)(size_t) = escaped;
void *network_extent(int fd) {
    size_t quantity;
    recv(fd, &quantity, sizeof(quantity), 0);
    return malloc(quantity);
}
int guarded(char **buf, size_t n) {
    *buf = malloc(n);
    if (!*buf) return -1;
    return 0;
}
int lost(size_t n) {
    void *object = malloc(n);
    if (!object) return -1;
    return 0;
}
void *constant_extent(void) {
    size_t amount = 3 * 4;
    return malloc(amount);
}
""",
        encoding="utf-8",
    )
    cmd = [compiler(), "-c", str(source), "-o", str(root / "conditions.o")]
    subprocess.run(cmd, check=True)
    database = root / "compile_commands.json"
    database.write_text(
        json.dumps([{"file": str(source), "directory": str(root), "arguments": cmd}])
    )
    backend, index = native_index(root, source, database)
    try:
        yield source, index
    finally:
        backend.close()


def test_compiled_status_and_allocation_rules(batch2_compiled):
    from zscope.core.candidates.clang_ast_cfg import ClangAstCfgCandidateGenerator
    from zscope.core.candidates.regex import RegexCandidateGenerator
    from zscope.core.validation.claims import _missing_rule_conditions

    source, index = batch2_compiled
    get = index.get_function_program_facts
    status = "error_probe_can_return_success"
    allocation = "clang_cfg_external_size_allocation_without_limit"

    def candidates(function, rule):
        get_callee = lambda build, usr: get(usr, str(source), build_context_id=build)
        generator = (
            RegexCandidateGenerator(program_facts_provider=get, callee_facts_provider=get_callee)
            if rule == status
            else ClangAstCfgCandidateGenerator(program_facts_provider=get)
        )
        impl = index.get_function_impl(function, file_path=str(source), include_context=False)
        code = "\n".join(
            f"{n} | {line}"
            for n, line in enumerate(source.read_text().splitlines(), 1)
            if impl["start_line"] <= n <= impl["end_line"]
        )
        rows = [
            x for x in generator.generate_issues(function, code, str(source)) if x["rule"] == rule
        ]
        for row in rows:
            row["build_context_id"] = get(function, str(source))["build_context_id"]
        return rows

    def adjudicate(row, confirmed):
        from test_validation_runner import _runner, _validator_v3_result
        from zscope.orchestration.candidate_envelope import annotate_issue_identity
        from zscope.core.candidates.decision_facts import attach_decision_facts
        from zscope.core.validation.evidence import build_validator_evidence_slice_v3

        row.update(decision_fact_graph_v1=True, decision_context_v31=True)
        annotate_issue_identity(
            row,
            project_root=str(source.parent),
            project_id="compiled",
            entry_function=row["function"],
        )
        attach_decision_facts(row)
        ev = build_validator_evidence_slice_v3(row, row["evidence_pack"], source.read_text())
        row["validator_evidence_ref_catalog"] = ev["evidence_ref_catalog"]
        refs = [
            ref
            for ref, record in ev["evidence_ref_catalog"].items()
            if record["kind"] in {"decision_fact", "rule_effect"}
        ]
        assert "rule-effect:" + row["rule"] in refs
        decision = {
            **_validator_v3_result(verdict="verified"),
            "candidate_uid": row["candidate_uid"],
            "validation_cluster_uid": row["validation_cluster_uid"],
            "evidence_refs": refs,
        }
        pipeline = _runner(None).validation_pipeline
        pipeline.apply_validator_result(
            row, decision, verdict="verified", score_data={"final_score": 1.0}
        )
        assert row["candidate_disposition"] == ("confirmed" if confirmed else "needs_review"), (
            row.get("validator_claim_replay"),
            row["missing_fact_kinds"],
            row.get("promotion_review_reason"),
        )

    (positive,) = candidates("dependent", status)
    assert not candidates("independent", status)
    assert positive["evidence_pack"]["status_flow"]["observed_output_uses"]
    assert not _missing_rule_conditions(positive, ["rule-effect:" + status])
    (masked,) = [
        row
        for row in candidates("masked", status)
        if row["evidence_pack"]["status_flow"]["observed_output_uses"]
    ]
    assert not _missing_rule_conditions(masked, ["rule-effect:" + status])
    assert not candidates("capped", allocation)
    assert candidates("changed", allocation)
    assert not candidates("zeroed", allocation)
    assert candidates("through_zeroed", allocation)
    (counted,) = candidates("array_from_socket", allocation)
    assert counted["evidence_pack"]["size_origin"]["constant_factor"] > 1
    assert not _missing_rule_conditions(counted, ["rule-effect:" + allocation])
    assert not candidates("reserve", allocation)
    assert not candidates("bounded_caller", allocation)
    (caller,) = candidates("open_caller", allocation)
    assert caller["evidence_pack"]["size_origin"]["parameter"] == "argument"
    (escaped,) = candidates("escaped", allocation)
    assert escaped["evidence_pack"]["caller_bound_guards"]["coverage"] == "partial"
    (received,) = candidates("network_extent", allocation)
    assert received["evidence_pack"]["size_origin"]["network_size_witness"]
    assert not _missing_rule_conditions(received, ["rule-effect:" + allocation])
    assert _missing_rule_conditions(escaped, ["rule-effect:" + allocation])

    for row in (positive, masked, counted, received):
        adjudicate(row, True)
    assert not candidates("discarded", status)
    for row in (escaped, caller):
        adjudicate(row, False)


def test_compiled_v1_counterfact_covers_only_the_bound_rule(batch2_compiled):
    from test_validation_claims import _issue, _rejected
    from zscope.core.validation.claims import (
        local_counterfact_ref,
        local_obligation_counterfact,
        replay_local_semantic_counter_claim,
    )
    from zscope.rules.validation_obligations import attach_obligation_binding

    src, index = batch2_compiled
    lines = src.read_text().splitlines()
    alloc = lines.index("    *buf = malloc(n);") + 1
    guard = lines.index("    if (!*buf) return -1;") + 1
    build = index.get_function_program_facts("guarded", str(src))["build_context_id"]
    pinned = SimpleNamespace(
        pinned_build_context_id=build, get_function_program_facts=index.get_function_program_facts
    )
    issue = _issue()

    def bind(rule, function, line, category):
        issue.update(
            rule=rule,
            rule_id=rule,
            function=function,
            file=str(src),
            category=category,
            defect_class=category,
            location=f"{src}:{line}",
            build_context_id=build,
            validation_mode="balanced",
        )
        attach_obligation_binding(issue)

    bind(
        "clang_cfg_allocation_result_used_without_null_check",
        "guarded",
        guard,
        "unchecked_allocation",
    )
    issue["evidence_pack"] = {
        "ast_cfg": {
            "events": [
                {
                    "kind": "allocation_result",
                    "variable": "buf",
                    "expression": lines[alloc - 1],
                    "line": alloc,
                },
                {"kind": "unchecked_allocation_use", "variable": "buf", "line": guard},
            ]
        }
    }
    witness = local_obligation_counterfact(issue, pinned)
    assert witness["condition"] == "sink_independent"
    ref = local_counterfact_ref(witness)
    issue["validator_evidence_ref_catalog"][ref] = {
        "kind": "local_rule_counterfact",
        "summary": witness,
    }
    decision = {**_rejected(), "blocking_negative_evidence": True}
    assert not replay_local_semantic_counter_claim(issue, decision).accepted
    decision["evidence_refs"].append(ref)
    assert replay_local_semantic_counter_claim(issue, decision).accepted
    from test_validation_runner import _runner

    pipeline = _runner(None).validation_pipeline
    from copy import deepcopy

    local = deepcopy(issue)
    pipeline.apply_validator_result(
        local, decision, verdict="rejected", score_data={"final_score": 0}
    )
    assert local["candidate_disposition"] == "rejected_with_evidence"
    issue["validation_mode"] = "deep"
    assert replay_local_semantic_counter_claim(issue, decision).accepted
    issue["validation_mode"] = "unknown_depth"
    assert not replay_local_semantic_counter_claim(issue, decision).accepted
    issue["validation_mode"] = "balanced"
    issue["severity"] = "critical"
    assert not replay_local_semantic_counter_claim(issue, decision).accepted
    del issue["severity"]
    issue["category"] = "race"
    assert not replay_local_semantic_counter_claim(issue, decision).accepted
    bind(
        "error_path_allocation_not_released",
        "lost",
        lines.index("    if (!object) return -1;") + 1,
        "memory_leak",
    )
    assert not local_obligation_counterfact(issue, pinned)
    runner = _runner(None, scan=SimpleNamespace(depth="balanced"))
    prepared = _PreparedValidation(0, issue, "lost", src.read_text(), issue["evidence_pack"])
    assert runner._model_result_requires_review(prepared, decision)
    assert not replay_local_semantic_counter_claim(issue, decision).accepted
    bind(
        "arithmetic_size_before_sink",
        "constant_extent",
        lines.index("    size_t amount = 3 * 4;") + 1,
        "integer_overflow",
    )
    issue["source"] = "3 * 4"
    assert local_obligation_counterfact(issue, pinned)["result"] == 12


@pytest.mark.parametrize(
    "severity,missing,disputed,rounds,tokens",
    [
        ("critical", [], False, 24, 700000),
        ("high", [], False, 20, 600000),
        ("high", ["value_range", "caller_contract"], False, 24, 700000),
        ("medium", [], False, 14, 350000),
        ("low", ["value_range", "caller_contract"], False, 22, 600000),
        ("medium", [], True, 30, 900000),
    ],
)
def test_v3_budget_by_risk_and_open_questions(severity, missing, disputed, rounds, tokens):
    from test_validation_runner import _runner

    row = {"impact_level": severity, "missing_fact_kinds": missing}
    item = _PreparedValidation(0, row, "entry", "", {})
    for depth, expected in (("balanced", (rounds, tokens)), ("deep", (rounds, tokens))):
        runner = _runner(None, scan=SimpleNamespace(depth=depth))
        selected = runner._enable_investigation(item, disputed=disputed)
        assert (selected.v3_max_iterations, selected.v3_soft_tokens) == expected


@pytest.mark.parametrize("severity,missing,rounds", [
    ("high", [], 24), ("medium", [], 22), ("medium", ["value_range"], 14),
])
def test_open_ended_v1_uncertainty_keeps_investigation_headroom(severity, missing, rounds):
    from test_validation_runner import _runner
    issue = {"impact_level": severity, "missing_fact_kinds": missing,
             "cheap_validation": {"verdict": "uncertain", "stop_reason": "no_evidence_gain"}}
    runner = _runner(None, scan=SimpleNamespace(depth="balanced"))
    item = _PreparedValidation(0, issue, "entry", "", {})
    assert runner._enable_investigation(item).v3_max_iterations == rounds


def test_shared_fast_cache_coalesces_only_the_same_build():
    from concurrent.futures import ThreadPoolExecutor
    from test_validation_runner import _runner
    from zscope.core.validation.runner import ValidationResultCache

    cache = ValidationResultCache()
    runner = _runner(None, scan=SimpleNamespace(depth="fast"), result_cache=cache)

    def key(build):
        row = {"build_context_id": build, "validation_cluster_uid": "same-cluster"}
        return runner._validator_cache_key(_PreparedValidation(0, row, "f", "body", {}))

    a, b = key("A"), key("B")
    assert a and b and a != b
    together = threading.Barrier(3)

    def work(build):
        ticket = key(build)
        owner = cache.reserve(ticket)
        together.wait(timeout=5)
        if owner:
            cache.put(ticket, {"build": build})
        return owner, cache.wait(ticket, timeout=5)

    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(work, ["A", "A", "B"]))
    assert [value for _, value in results] == [{"build": "A"}, {"build": "A"}, {"build": "B"}]
    assert sum(owner for owner, _ in results) == 2

@pytest.mark.parametrize("inline", [False, True])
def test_rule_effect_source_receipts_cannot_relabel_one_failure(batch2_compiled, inline):
    from zscope.core.validation.claims import _missing_rule_conditions
    from zscope.rules.validation_obligations import RULE_EFFECT_CONDITIONS
    from zscope.tools.read_code import ReadCodeTool
    from zscope.tools.source_access import ProjectSourceAccess
    from zscope.tools.symbols import SymbolCatalog

    source, index = batch2_compiled
    build = index.get_function_program_facts("dependent", str(source))["build_context_id"]
    rule = "error_probe_can_return_success"
    fallible, observable = RULE_EFFECT_CONDITIONS[rule]
    tool = ReadCodeTool(index, SymbolCatalog(index), ProjectSourceAccess(source.parent))
    session = InvestigationSession(
        {"scan_depth": "balanced", "candidate_build_context_id": build, "autonomous_validation": True,
         "evidence_slice": {"obligation": {"candidate_uid": "c", "validation_cluster_uid": "v", "rule_id": rule}}},
        execute_tool=lambda name, args: tool.execute(args), tools_schema=[], pass_kind="investigation_synthesis")
    observed = session("read_code", {"file_path": source.name, "start_line": 1, "end_line": 25})
    def register(condition, line):
        args = {"fact_kind": "caller_contract", "summary": condition, "rule_condition": condition,
                "source_line": line, "evidence_refs": [observed["evidence_ref"]]}
        if not inline:
            return session.record_fact(args)
        result = session.accept_result({
            "verdict": "verified",
            "reasoning": "Compare the current source lines.",
            "positive_evidence": ["Current source."],
            "evidence_refs": [],
            "blocking_negative_evidence": False,
            "recorded_facts": [args],
        })
        return {"success": result["valid"], "fact": session.investigation_facts[-1] if result["valid"] else {}}
    failure_line = "if (value < 0) return -1;"
    assert not register(observable, "return -1;")["success"]
    first = register(fallible, failure_line)["fact"]
    repeated = register(observable, failure_line)["fact"]
    effect = register(observable, "return report_value(result);")["fact"]
    def missing(facts):
        row = {"rule": rule, "build_context_id": build, "evidence_pack": {"status_flow": {
            "build_context_id": build, "callee_failure_returns": [{"line": 4}]}}}
        refs = ["rule-effect:" + rule, *(fact["fact_uid"] for fact in facts)]
        ValidationRunner._apply_v3_investigation_facts(row, {"verdict": "verified", "evidence_refs": refs},
            {"validator_investigation_facts": facts, "validator_tool_fact_catalog": session.tool_fact_catalog})
        return _missing_rule_conditions(row, refs)
    assert observable in missing([repeated])
    assert observable in missing([first, repeated])
    assert not missing([first, effect])


def test_evidence_completion_queue_lazy_executor_and_runner_close():
    from zscope.core.validation.evidence_completion import EvidenceCompletionQueue

    queue = EvidenceCompletionQueue(enabled=True, max_workers=4)
    assert queue._fact_provider_executor is None
    executor = queue._get_fact_provider_executor()
    assert executor is not None and queue._fact_provider_executor is executor
    queue.close(wait=True)
    assert queue._fact_provider_executor is None
    assert executor._shutdown is True


def test_knowledge_db_reaps_dead_thread_connections_and_filters_globals(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from zscope.retrieval.knowledge_db import KnowledgeDB

    db = KnowledgeDB(str(tmp_path / "knowledge.db"))
    try:
        db._conn.executemany(
            "INSERT INTO global_variables (name, type_str, file_path, line, is_extern, storage_class, qualifiers, initializer, definition_kind) "
            "VALUES (?, 'int', ?, ?, 0, 'static', '', '', 'definition')",
            [(f"g_{i}", "a.c", i + 1) for i in range(50)],
        )
        db._conn.execute(
            "INSERT INTO function_symbol_refs (function_name, function_file, symbol_name, symbol_kind, symbol_file, reference_line, access_kind) "
            "VALUES ('fn_uses_one', 'a.c', 'g_7', 'global', 'a.c', 10, 'read')"
        )
        db._conn.commit()

        ctx_empty = db.get_function_symbol_context("fn_uses_none", "a.c")
        assert ctx_empty["referenced_globals"] == []
        ctx_one = db.get_function_symbol_context("fn_uses_one", "a.c")
        assert len(ctx_one["referenced_globals"]) == 1
        assert ctx_one["referenced_globals"][0]["name"] == "g_7"
        assert ctx_one["referenced_globals"][0]["line"] == 8

        # Spawn short-lived threads that each open a thread-local SQLite connection;
        # once those threads exit, opening a fresh connection must reap them.
        with ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(lambda _: db._conn.execute("SELECT 1").fetchone(), range(6)))
        assert len(db._connections) >= 2
        with ThreadPoolExecutor(max_workers=1) as pool:
            pool.submit(lambda: db._conn.execute("SELECT 1").fetchone()).result()
        # Only the main thread + the one worker thread (at most 2) should remain tracked.
        assert len(db._connections) <= 2
    finally:
        db.close()


def test_instance_validation_scales_window_scopes_for_high_worker_count(monkeypatch):
    from zscope.orchestration.parallel_analyzer import ParallelAnalyzer

    owner = object.__new__(ParallelAnalyzer)
    owner.base_config = SimpleNamespace(scan=SimpleNamespace(depth="balanced"), project=None)
    owner._cancellation_token = CancellationToken()
    owner._validation_semantics_snapshots = {}
    owner._validation_semantics_receipts = {}
    owner._validation_semantics_fact_receipts = {}
    owner._validation_contracts_by_build = {}
    admissions: list[int] = []
    owner._prepare_validation_semantic_window = lambda scopes: admissions.append(len(scopes))
    owner._require_validation_window_current = lambda scopes: None

    class Helper:
        def __init__(self, scope):
            self._instance_semantics_snapshot = SimpleNamespace(scope=scope)
            runner = object.__new__(ValidationRunner)
            runner.config = owner.base_config
            runner._instance_scope = scope
            runner._input_current_guard = self._require_instance_semantics_current
            self.validation_runner = runner

        def _require_instance_semantics_current(self):
            return None

    owner._instance_validation_helper = Helper
    monkeypatch.setattr(
        ValidationRunner,
        "_prepare_validation_group",
        lambda self, state, issues, fast: (
            issues,
            [_PreparedValidation(i, issue, "entry", "code", {}) for i, issue in enumerate(issues)],
        ),
    )
    monkeypatch.setattr(ValidationRunner, "_assign_v3_investigation_budget", lambda self, prepared: prepared)
    monkeypatch.setattr(
        ValidationRunner,
        "_validate_with_deadline",
        lambda self, item, **kwargs: _ValidationWorkerResult(
            item.index, item.raw_issue, item.issue_func, True
        ),
    )
    monkeypatch.setattr(ValidationRunner, "_finish_validation_group", lambda *args: None)
    monkeypatch.setattr(
        ValidationRunner,
        "_apply_validation_worker_result",
        lambda self, state, result: state["issues"].append(result.raw_issue["id"]),
    )

    # 60 single-issue scopes with 48 validator workers (target=192, max_window_scopes=128)
    # should execute in a single window instead of getting artificially split at 32 scopes.
    groups = [
        (
            InstanceScope("build", f"usr-{i}", f"scope-{i}", function_names=("entry",)),
            [{"id": i, "severity": "high"}],
        )
        for i in range(60)
    ]
    state = {"issues": [], "observations": [], "validation_queue_drained": False}
    with ScanScheduler(entry_workers=1, validator_workers=4, investigator_workers=1) as scheduler:
        owner._scheduler = scheduler
        owner._run_instance_validation_windows(
            state, groups, validator_workers=48, started=time.monotonic()
        )
    assert sum(admissions) == 60
    assert owner._streaming_admission_limits(48)[0] >= 32
    assert len(state["issues"]) == 60
    assert state["validation_queue_drained"] is True
