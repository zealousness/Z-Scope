"""Batch 2 regression tests: memory lifecycle governance, bounded streaming scheduler,
micro-batch WAL commit, fail-closed invariants, persist_checkpoint non-blocking write,
and fingerprint runtime-dir exclusion.
"""

from __future__ import annotations

from collections import OrderedDict
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import nullcontext
from dataclasses import dataclass
import gc
import json
from pathlib import Path
import threading
import time
from types import SimpleNamespace
import weakref

import pytest

from zscope.common.cancellation import CancellationError, CancellationToken
from zscope.core.candidates.decision_facts import DecisionFactGraph, DecisionFactGraphCache
from zscope.core.validation.runner import (
    ValidationResultCache,
    ValidationRunner,
    _PreparedValidation,
    _ValidationWorkerResult,
)
from zscope.orchestration.jobs.fingerprint import compute_input_fingerprint
from zscope.orchestration.jobs.scan_work import CHECKPOINT_FILENAME, persist_checkpoint
from zscope.orchestration.jobs.store import JobStore
from zscope.orchestration.parallel_analyzer import ParallelAnalyzer
from zscope.orchestration.scheduler import ScanScheduler
from zscope.orchestration.validation_memory import maybe_trim_allocator
from zscope.retrieval.instance_index import InstanceScope, ScopedCodeIndex
from zscope.retrieval.knowledge_db import KnowledgeDB


def test_scoped_code_index_close_clears_all_per_scope_caches_without_closing_base():
    base_closed = []

    class DummyBase:
        def close(self):
            base_closed.append(True)

    scope = InstanceScope("build-1", "usr-1", "src/a.c", function_names=("foo",))
    scoped = ScopedCodeIndex(DummyBase(), scope)
    scoped.__dict__["_program_rows"][("build-1", "usr-1", "src/a.c")] = {"complete": True}
    scoped.__dict__["_context_row_cache"] = {"build-1": {"build_context_id": "build-1"}}
    scoped.__dict__["_native_probe_cache"] = ({"complete": True}, None)
    scoped.__dict__["_fact_queries"].append({"query": "foo"})
    scoped.__dict__["_scope_gaps"].append({"reason": "gap"})
    scoped.__dict__["_blocked_calls"]["find_function_callers"] = {"count": 1}

    scoped.close()

    assert scoped.__dict__["_program_rows"] == {}
    assert scoped.__dict__["_context_row_cache"] == {}
    assert "_native_probe_cache" not in scoped.__dict__
    assert scoped.__dict__["_fact_queries"] == []
    assert scoped.__dict__["_scope_gaps"] == []
    assert scoped.__dict__["_blocked_calls"] == {}
    assert base_closed == []


def test_validation_runner_close_breaks_analyzer_cycle_and_preserves_shared_cache():
    shared_cache = ValidationResultCache(max_entries=16)
    shared_cache.put("keep", {"verdict": "verified"})
    private_cache = ValidationResultCache(max_entries=16)
    private_cache.put("drop", {"verdict": "verified"})

    class DummyBase:
        pass

    class DummyAnalyzer:
        def __init__(self, cache, owns_cache: bool):
            self.code_index = ScopedCodeIndex(
                DummyBase(), InstanceScope("b", "u", "a.c", function_names=("f",))
            )
            self.code_index.__dict__["_program_rows"][("b", "u", "a.c")] = {"complete": True}
            runner = object.__new__(ValidationRunner)
            runner._closed = False
            runner._owns_result_cache = owns_cache
            runner._validator_result_cache = cache
            runner._evidence_completion_queue = None
            runner.code_index = self.code_index
            runner.get_tools = self._cb
            runner.tool_policy_for_agent = self._cb
            runner.attach_agent_contract = self._cb
            runner.remember_validation_result = self._cb
            runner.issue_key_fn = self._cb
            runner.deduplicate_issues = self._cb
            runner.get_contract_registry = self._cb
            runner._input_current_guard = self._cb
            runner.validation_pipeline = SimpleNamespace(issue_key_fn=self._cb)
            self.validation_runner = runner

        def _cb(self, *args, **kwargs):
            return None

    shared_owner = DummyAnalyzer(shared_cache, owns_cache=False)
    private_owner = DummyAnalyzer(private_cache, owns_cache=True)
    shared_ref = weakref.ref(shared_owner)
    private_ref = weakref.ref(private_owner)

    shared_owner.validation_runner.close()
    private_owner.validation_runner.close()
    shared_owner.validation_runner = None
    private_owner.validation_runner = None
    del shared_owner, private_owner

    # Reference cycles are broken immediately; refcounting frees both without Gen-2 GC.
    assert shared_ref() is None
    assert private_ref() is None
    assert shared_cache.get("keep") == {"verdict": "verified"}
    assert private_cache.get("drop") is None


def test_decision_fact_graph_cache_enforces_byte_budget(monkeypatch):
    @dataclass(frozen=True)
    class FakeFact:
        summary: str
        code_snippet: str = ""
        file: str = "a.c"
        function: str = "f"
        payload: dict | None = None

    def make_graph(issue):
        return SimpleNamespace(
            facts=(FakeFact(summary="x" * 1500),),
            edges=(),
        )

    monkeypatch.setattr(DecisionFactGraph, "from_issue", staticmethod(make_graph))
    cache = DecisionFactGraphCache(max_entries=100, max_bytes=4500)
    for idx in range(5):
        cache.get_or_build({"function": f"fn_{idx}", "code_hash": f"h_{idx}"})
    assert len(cache._items) < 5
    assert cache.total_bytes <= 4500
    cache.clear()
    assert len(cache._items) == 0 and cache.total_bytes == 0


def test_knowledge_db_callee_caches_enforce_lru_limit(tmp_path):
    db = KnowledgeDB(str(tmp_path / "kdb.sqlite3"), callee_cache_max_entries=3)
    try:
        for i in range(5):
            db.insert_call_edge(f"caller_{i}", f"callee_{i}", "src/a.c", i + 1)
            db.insert_indirect_call(f"caller_{i}", f"ic_{i}", call_file="src/a.c", call_line=i + 1)
        db.commit()
        for i in range(5):
            db.get_callees(f"caller_{i}")
            db.get_indirect_callees(f"caller_{i}")
        assert len(db._callee_cache) == 3
        assert len(db._indirect_callee_cache) == 3
        assert list(db._callee_cache.keys()) == [
            ("caller_2", 30, ""),
            ("caller_3", 30, ""),
            ("caller_4", 30, ""),
        ]
        # Touch caller_2 so caller_3 becomes LRU.
        db.get_callees("caller_2")
        db.get_callees("caller_0")
        assert ("caller_2", 30, "") in db._callee_cache
        assert ("caller_3", 30, "") not in db._callee_cache
    finally:
        db.close()


def test_streaming_decouples_wave1_to_wave2_per_scope_commits_early_and_preserves_order(monkeypatch):
    """Slow scope 0 must not block fast scope 1 from running Wave 2, releasing its helper,
    and committing via micro-batch WAL, while final state['issues'] stays in [scope 0, scope 1] order.
    """
    owner = object.__new__(ParallelAnalyzer)
    owner.base_config = SimpleNamespace(scan=SimpleNamespace(depth="balanced"), project=None)
    owner._cancellation_token = CancellationToken()
    owner._validation_semantics_snapshots = {}
    owner._validation_semantics_receipts = {}
    owner._validation_semantics_fact_receipts = {}
    owner._validation_contracts_by_build = OrderedDict()
    owner._STREAMING_COMMIT_EVERY_SCOPES = 1
    owner._STREAMING_COMMIT_INTERVAL_SECONDS = 0.05
    owner._prepare_validation_semantic_window = lambda scopes: None
    owner._require_validation_window_current = lambda scopes: None

    scope0_release = threading.Event()
    scope1_committed = threading.Event()
    live_helpers: dict[str, weakref.ref] = {}
    committed_order: list[str] = []

    class FakeRun:
        input_revision = "rev-1"

        def previous_results(self):
            return {}

        def start(self, total, resumed):
            return None

        def commit(self, results):
            for res in results:
                committed_order.append(res.issue["id"])
            if "s1-alias" in committed_order:
                scope1_committed.set()
                scope0_release.set()

    owner.validation_run = FakeRun()

    class Helper:
        def __init__(self, scope):
            self._instance_semantics_snapshot = SimpleNamespace(scope=scope, digest="dig-1")
            runner = object.__new__(ValidationRunner)
            runner.config = owner.base_config
            runner._instance_scope = scope
            runner._input_current_guard = self._require_instance_semantics_current
            runner.checkpoint_model_identity = lambda: "m1"
            self.validation_runner = runner

        def _require_instance_semantics_current(self):
            return None

        def close(self):
            if self.validation_runner is not None:
                self.validation_runner.close()
                self.validation_runner = None

    def build_helper(scope):
        h = Helper(scope)
        live_helpers[scope.identity] = weakref.ref(h)
        return h

    owner._instance_validation_helper = build_helper
    monkeypatch.setattr(
        ValidationRunner,
        "_prepare_validation_group",
        lambda self, state, issues, fast: (
            issues,
            [_PreparedValidation(i, issue, "entry", "code", {}) for i, issue in enumerate(issues)],
        ),
    )

    def fake_plan(self, prepared):
        if len(prepared) == 2:
            # Scope 1 has a mirror partner -> triggers per-scope Wave 2 retry.
            return [prepared[0]], {prepared[0].index: [prepared[1]]}
        return prepared, {}

    monkeypatch.setattr(ValidationRunner, "_plan_validation_group", fake_plan)

    def fake_work(self, item, **kwargs):
        if item.raw_issue["id"] == "s0-primary":
            # Block scope 0 until scope 1 finishes BOTH Wave 1 AND Wave 2 AND commits!
            assert scope1_committed.wait(timeout=5.0), "scope 1 was blocked by slow scope 0"
            assert scope0_release.wait(timeout=2.0)
        return _ValidationWorkerResult(item.index, item.raw_issue, item.issue_func, True)

    def fake_apply(self, state, result):
        issue = result.raw_issue
        if issue["id"] == "s1-primary":
            # Rejected primary forces Wave 2 retry for s1-alias!
            issue["candidate_disposition"] = "rejected_with_evidence"
            issue["validation_status"] = "rejected"
        else:
            issue["candidate_disposition"] = "confirmed"
            issue["validation_status"] = "validated"
            state["issues"].append(issue)

    monkeypatch.setattr(ValidationRunner, "_validate_with_deadline", fake_work)
    monkeypatch.setattr(ValidationRunner, "_apply_validation_worker_result", fake_apply)
    monkeypatch.setattr(ValidationRunner, "_finish_validation_group", lambda *args: None)

    s0 = InstanceScope("b", "u0", "s0.c", function_names=("f0",))
    s1 = InstanceScope("b", "u1", "s1.c", function_names=("f1",))
    groups = [
        (s0, [{"id": "s0-primary", "obligation_uid": "o0", "severity": "critical"}]),
        (
            s1,
            [
                {"id": "s1-primary", "obligation_uid": "o1", "severity": "high"},
                {"id": "s1-alias", "obligation_uid": "o2", "severity": "high"},
            ],
        ),
    ]
    state = {"issues": [], "observations": [], "suppressed": [], "validation_queue_drained": False}
    with ScanScheduler(entry_workers=1, validator_workers=2, investigator_workers=1) as scheduler:
        owner._scheduler = scheduler
        owner._run_instance_validation_windows(
            state, groups, validator_workers=2, started=time.monotonic(), total_obligations=3
        )

    assert scope1_committed.is_set()
    # Scope 1 committed BEFORE Scope 0 even finished!
    assert committed_order.index("s1-alias") < committed_order.index("s0-primary")
    # Final state["issues"] MUST still follow deterministic planned order [s0-primary, s1-alias]!
    assert [item["id"] for item in state["issues"]] == ["s0-primary", "s1-alias"]
    gc.collect()
    assert all(ref() is None for ref in live_helpers.values())


def _streaming_scope(primary, retries=()):
    runner = SimpleNamespace(
        _bind_validation_scope=nullcontext,
        _require_current_inputs=lambda: None,
        _fast_group=lambda: False,
        _prepare_validation_group=lambda state, issues, fast: (issues, primary),
        _plan_validation_group=lambda prepared: (prepared, {}),
        _resolve_mirrors=lambda *args: retries,
        _finish_validation_group=lambda *args: None,
        _scoped_validate_with_deadline=None,
        _apply_validation_worker_result=lambda state, result: state["issues"].append(result),
        close=lambda: None,
    )
    return runner, [], lambda: None


@pytest.mark.parametrize("prepared", [None, []], ids=["finished", "no_primary"])
@pytest.mark.parametrize(
    "count, seconds_per_group, interrupt, expected",
    [
        (100, 0, False, [32, 64, 96, 100]),
        (7, 10, False, [3, 6, 7]),
        (65, 0, True, [32, 64]),
    ],
)
def test_streaming_sync_commit_boundaries(prepared, count, seconds_per_group, interrupt, expected):
    clock = 0
    last_commit = 0
    settled = []
    commits = []
    state = {}

    def scopes():
        nonlocal clock
        for _ in range(count):
            clock += seconds_per_group
            yield _streaming_scope(prepared)
        if interrupt:
            raise CancellationError("stop before next group")

    def due():
        pending = len(settled) - (commits[-1] if commits else 0)
        return pending and (
            pending >= ParallelAnalyzer._STREAMING_COMMIT_EVERY_SCOPES
            or clock - last_commit >= ParallelAnalyzer._STREAMING_COMMIT_INTERVAL_SECONDS
        )

    def commit(final):
        nonlocal last_commit
        commits.append(len(settled))
        last_commit = clock

    with pytest.raises(CancellationError) if interrupt else nullcontext():
        ValidationRunner.run_scheduled_scopes(
            state, scopes(), None, streaming=True, max_active_scopes=1,
            on_scope_settled=lambda idx, *_: settled.append(idx),
            should_flush_commit=due,
            on_flush_commit=commit,
        )
    assert commits == expected
    assert settled == list(range(count))
    assert state["validation_queue_drained"] is (not interrupt)


def test_streaming_large_waves_refill_only_free_slots(monkeypatch):
    from zscope.core.validation import runner as module

    def items(start):
        return [
            _PreparedValidation(i, {"severity": "high" if i % 2 else "low"}, "f", "code", {})
            for i in range(start, start + 100)
        ]

    submitted = []
    pending = {}
    checks = []
    cap = 4

    def submit(role, fn, item, **kwargs):
        future = Future()
        pending[future] = item.index
        submitted.append(item.index)
        assert len(pending) <= cap
        return future

    def complete_one(futures, **kwargs):
        nonlocal cap
        assert set(futures) == set(pending)
        if len(submitted) == 4:
            cap = 2  # Existing work must drain before refilling.
        future = next(iter(pending))
        future.set_result(pending.pop(future))
        return {future}, set(pending)

    monkeypatch.setattr(module, "wait", complete_one)
    state = {}
    ValidationRunner.run_scheduled_scopes(
        state,
        [_streaming_scope(items(0), items(100))],
        SimpleNamespace(submit=submit),
        streaming=True,
        max_active_obligations=lambda: cap,
        require_admitted_current=checks.append,
    )
    assert cap == 2 and len(checks) > 2 and all(indices == [0] for indices in checks)
    assert submitted == [
        i for start in (0, 100) for parity in (1, 0) for i in range(start + parity, start + 100, 2)
    ]
    assert state["issues"] == list(range(200)) and state["validation_queue_drained"]


@pytest.mark.parametrize("cancel_future", [False, True])
def test_streaming_second_wave_shares_slots_and_cancels_unsent_work(monkeypatch, cancel_future):
    from zscope.core.validation import runner as module

    items = [_PreparedValidation(i, {}, "f", "code", {}) for i in range(10)]
    pending = []
    closed = []
    state = {}
    submitted = []

    def submit(role, fn, item, **kwargs):
        future = Future()
        pending.append(future)
        submitted.append(item.index)
        assert len(pending) <= 2
        return future

    def complete_one(futures, **kwargs):
        assert len(pending) == 2
        if submitted == [0, 1]:
            first = pending.pop(0)
            first.set_result(0)
            return {first}, set(pending)
        if cancel_future:
            pending[-1].cancel()
            return {pending[-1]}, {pending[0]}
        raise CancellationError("cancel during refill")

    monkeypatch.setattr(module, "wait", complete_one)
    with pytest.raises(CancellationError, match="cancel"):
        ValidationRunner.run_scheduled_scopes(
            state,
            [_streaming_scope(items[:1], items[2:]), _streaming_scope(items[1:2])],
            SimpleNamespace(submit=submit),
            streaming=True,
            max_active_obligations=2,
            on_scope_closed=closed.append,
            on_flush_commit=lambda final: pytest.fail("incomplete group committed"),
        )
    assert submitted == [0, 1, 2]
    assert sorted(closed) == [0, 1] and all(future.cancelled() for future in pending)
    assert not state["validation_queue_drained"]


def test_streaming_deep_appendix_shares_outer_queue_and_retries(monkeypatch):
    from zscope.core.validation import runner as module

    release_sibling = threading.Event()
    submitted = []
    futures = []
    wait = module.wait

    def observe_wait(pending, **kwargs):
        if len(submitted) == 3:
            # Only one free slot until the other outer scope finishes.
            release_sibling.set()
        return wait(pending, **kwargs)

    def validate(item, **kwargs):
        if item.raw_issue["id"] == "sibling":
            assert release_sibling.wait(3)
        return _ValidationWorkerResult(item.index, item.raw_issue, item.issue_func, True)

    def apply(state, result):
        assert result.success
        state["issues"].append(result.raw_issue["line"])

    def scope(row):
        runner = object.__new__(ValidationRunner)
        runner._instance_scope = None
        runner.config = SimpleNamespace(scan=SimpleNamespace(depth="deep"))
        runner.scheduler = scheduler
        runner._review_facts_enabled = lambda: True
        runner._review_flag = lambda name: True
        runner._review_enabled = lambda: False
        runner._supplement_decision_explanations = lambda state: None
        runner._review_checkpoint = lambda *args: None
        runner._update_candidate_ledger = lambda *args: None
        runner._related_candidate_ledger = lambda *args: SimpleNamespace(
            mark_issue_terminal=lambda *args, **kwargs: None
        )
        runner._prepare_validation_group = lambda state, issues, fast: (
            issues,
            [_PreparedValidation(i, issue, "f", "code", {}) for i, issue in enumerate(issues)],
        )
        runner._plan_validation_group = lambda items: (items[:10], {0: items[10:]})
        runner._resolve_mirrors = lambda state, items, partners: partners[0]
        runner._validate_with_deadline = validate
        runner._apply_validation_worker_result = apply
        return runner, [row], lambda: None

    parent = {
        "id": "parent",
        "line": 0,
        "review_related_proposals": [
            {"line": i, "severity": "high" if i % 2 else "low"} for i in range(1, 21)
        ],
    }
    state = {}
    with ScanScheduler(entry_workers=1, validator_workers=1, investigator_workers=1) as scheduler:
        submit = scheduler.submit

        def tracked_submit(role, fn, item, **kwargs):
            assert sum(not future.done() for future in futures) < 2
            submitted.append(item.raw_issue["line"])
            future = submit(role, fn, item, **kwargs)
            futures.append(future)
            return future

        monkeypatch.setattr(scheduler, "submit", tracked_submit)
        monkeypatch.setattr(module, "wait", observe_wait)
        try:
            ValidationRunner.run_scheduled_scopes(
                state,
                [scope(parent), scope({"id": "sibling", "line": 21})],
                scheduler,
                streaming=True,
                max_active_obligations=2,
            )
        finally:
            release_sibling.set()
    assert submitted == [0, 21, *range(1, 11, 2), *range(2, 11, 2), *range(11, 21, 2), *range(12, 21, 2)]
    assert state["issues"] == list(range(22))
    assert "_collect_streaming_appendix" not in state


def test_streaming_limits_in_combined_report():
    owner = object.__new__(ParallelAnalyzer)
    owner.max_workers = 2
    limits = {
        "commit_every_scopes": 7,
        "commit_interval_seconds": 3.5,
        "max_active_scopes": 4,
        "max_active_obligations": 8,
        "under_memory_pressure": True,
    }
    owner._global_validation_state = {"streaming_limits": limits}
    report = owner.generate_combined_report({})
    for section in ("summary", "metadata"):
        assert report[section]["global_validation_queue"]["streaming_limits"] == limits


@pytest.mark.parametrize("workers", [1, 2, 48])
def test_memory_pressure_never_increases_streaming_capacity(monkeypatch, workers):
    from zscope.orchestration import parallel_analyzer as pa

    owner = object.__new__(ParallelAnalyzer)
    monkeypatch.setattr(pa, "process_rss", lambda _pid: 1024**3)
    capacities = []
    for gib in (8, 4, 2):
        monkeypatch.setattr(pa, "resource_limits", lambda: {"available_memory_bytes": gib * 1024**3})
        capacities.append(owner._streaming_admission_limits(workers)[:2])
    for normal, moderate, severe in zip(*capacities):
        assert normal >= moderate >= severe >= 1
    if workers == 1:
        assert capacities == [(1, 4)] * 3


def test_memory_aware_admission_backpressure(monkeypatch):
    from zscope.orchestration import parallel_analyzer as pa

    owner = object.__new__(ParallelAnalyzer)
    monkeypatch.setattr(
        pa,
        "resource_limits",
        lambda: {
            "available_memory_bytes": 16 * 1024**3,
            "task_memory_budget_bytes": 12 * 1024**3,
        },
    )
    monkeypatch.setattr(pa, "process_rss", lambda _pid: 8 * 1024**3)
    cap_normal, obl_normal, p_normal = owner._streaming_admission_limits(48)
    assert cap_normal == 64 and obl_normal == 144 and p_normal is False

    # Live-FFmpeg regression: task_memory_budget_bytes is 75% of *remaining*
    # free RAM (7.5 GiB when 10 GiB is still free). Own RSS of 8 GiB must NOT
    # trigger false severe pressure while 10 GiB headroom remains!
    monkeypatch.setattr(
        pa,
        "resource_limits",
        lambda: {
            "available_memory_bytes": 10 * 1024**3,
            "task_memory_budget_bytes": int(10 * 1024**3 * 0.75),
        },
    )
    monkeypatch.setattr(pa, "process_rss", lambda _pid: 8 * 1024**3)
    cap_headroom, obl_headroom, p_headroom = owner._streaming_admission_limits(48)
    assert cap_headroom == 64 and obl_headroom == 144 and p_headroom is False

    # Moderate pressure (< 5 GiB available) halves cap.
    monkeypatch.setattr(
        pa,
        "resource_limits",
        lambda: {
            "available_memory_bytes": 4 * 1024**3,
            "task_memory_budget_bytes": 3 * 1024**3,
        },
    )
    cap_mod, obl_mod, p_mod = owner._streaming_admission_limits(48)
    assert cap_mod == 32 and obl_mod < obl_normal and p_mod is True

    # Severe pressure (< 2.5 GiB available) throttles aggressively.
    monkeypatch.setattr(
        pa,
        "resource_limits",
        lambda: {
            "available_memory_bytes": 2 * 1024**3,
            "task_memory_budget_bytes": int(2 * 1024**3 * 0.75),
        },
    )
    cap_sev, obl_sev, p_sev = owner._streaming_admission_limits(48)
    assert cap_sev == 4 and obl_sev <= 48 and p_sev is True

    # A large resident heap has already been deducted from available memory.
    monkeypatch.setattr(pa, "resource_limits", lambda: {"available_memory_bytes": 11 * 1024**3})
    monkeypatch.setattr(pa, "process_rss", lambda _pid: 19 * 1024**3)
    assert owner._streaming_admission_limits(16) == (32, 48, False)
    monkeypatch.setattr(pa, "resource_limits", lambda: {"available_memory_bytes": 0})
    assert owner._streaming_admission_limits(16) == (4, 16, True)
    # Use the RSS fallback only if host/cgroup headroom cannot be read.
    monkeypatch.setattr(pa, "resource_limits", lambda: {"available_memory_bytes": None})
    cap_rss, obl_rss, p_rss = owner._streaming_admission_limits(48)
    assert cap_rss == 4 and obl_rss <= 48 and p_rss is True


def test_progress_windows_do_not_force_repeated_full_gc(monkeypatch):
    from zscope.orchestration import parallel_analyzer as pa

    owner = object.__new__(ParallelAnalyzer)
    owner.base_config = SimpleNamespace()
    owner._scheduler = object()
    owner._cancellation_token = CancellationToken()
    owner._prepare_validation_semantic_window = lambda scopes: None
    owner._require_validation_window_current = lambda scopes: None
    owner._validation_semantics_snapshots = {}
    owner._validation_semantics_receipts = {}
    owner._validation_semantics_fact_receipts = {}
    owner._validation_contracts_by_build = {}
    owner._instance_validation_helper = lambda scope: SimpleNamespace(
        _instance_semantics_snapshot=scope,
        validation_runner=None,
        _require_instance_semantics_current=lambda: None,
    )
    now, headroom = 0, 11
    collections, trims = [], []
    monkeypatch.setattr(pa, "time", SimpleNamespace(monotonic=lambda: now))
    monkeypatch.setattr(pa, "gc", SimpleNamespace(collect=lambda gen=2: collections.append(gen)))
    monkeypatch.setattr(pa, "maybe_trim_allocator", lambda **kw: trims.append(now))
    monkeypatch.setattr(pa, "process_rss", lambda _: 19 * 1024**3)
    monkeypatch.setattr(
        pa, "resource_limits", lambda: {"available_memory_bytes": headroom * 1024**3}
    )
    monkeypatch.setattr(pa, "log_validation_memory", lambda *a, **kw: None)
    monkeypatch.setattr(ValidationRunner, "_issue_queue_score", lambda *args: 0)

    def drive(state, scopes, scheduler, **callbacks):
        nonlocal headroom, now
        for index, (_, issues, _) in enumerate(item for item in scopes if item is not None):
            callbacks["on_scope_settled"](index, issues, {})
            callbacks["on_scope_closed"](index)
            if (index + 1) % 64 == 0:
                now += 90
                if now >= 180:
                    headroom = 2
                callbacks["on_flush_commit"](False)
        callbacks["on_flush_commit"](True)

    monkeypatch.setattr(ValidationRunner, "run_scheduled_scopes", drive)
    groups = [(SimpleNamespace(identity=str(i)), [{}]) for i in range(64 * 6)]
    owner._run_instance_validation_windows(
        {"issues": [], "observations": []}, groups, validator_workers=16, started=0
    )
    assert collections == [0, 2, 0, 0, 0, 2]
    assert trims == [180, 540]


def test_maybe_trim_allocator_respects_disable_env(monkeypatch):
    monkeypatch.setenv("ZSCOPE_DISABLE_MALLOC_TRIM", "1")
    assert maybe_trim_allocator(force=True) is None


def test_fingerprint_skips_internal_runtime_state_dirs(tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    (project / "build").mkdir()
    (project / "build" / "compile_commands.json").write_text("[]", encoding="utf-8")
    cfg = project / "zscope.yaml"
    cfg.write_text(
        """\
config_version: 3
llms:
  default:
    base_urls: ["http://127.0.0.1:9/"]
    models: ["dummy-model"]
    api_key: "dummy-key"
project:
  language: c_cpp
  targets:
    - id: main
      compile_commands: build/compile_commands.json
scan:
  preset: balanced
""",
        encoding="utf-8",
    )
    (project / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")

    before = compute_input_fingerprint(cfg, scan_depth="balanced")

    # Simulate WebUI acceptance DB, LLM Wiki, SVF cache, link targets, and conversations
    # being created or updated during/between scan attempts.
    for rel in (
        ".zscope_acceptance/dispositions.sqlite3",
        ".zscope/wiki/index.json",
        ".zscope_svf_cache/group_1.json",
        ".zscope-link-targets/targets.json",
        ".zscope_conversations/turn1.json",
    ):
        target = project / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("runtime-state", encoding="utf-8")

    after = compute_input_fingerprint(cfg, scan_depth="balanced")
    assert after["sha256"] == before["sha256"]
    assert after["components"]["source_manifest"] == before["components"]["source_manifest"]


def test_persist_checkpoint_does_not_hold_jobs_db_lock_during_serialization(tmp_path):
    from zscope.orchestration.jobs.models import utc_now_iso

    store = JobStore(tmp_path / ".zscope_jobs" / "jobs.db")
    store.initialize()
    run_dir = (tmp_path / ".zscope_jobs" / "job_1" / "run_1").resolve()
    run_dir.mkdir(parents=True)
    now = utc_now_iso()
    created = store.create_job(
        {
            "job_id": "job_1",
            "run_id": "run_1",
            "revision": 1,
            "input_revision": "rev-1",
            "status": "running",
            "phase": "checkpointing",
            "created_at": now,
            "updated_at": now,
            "requested_stop_at": None,
            "resolved_stop_time": None,
            "stop_at_epoch": None,
            "scan_depth": "balanced",
            "config_path": str(tmp_path / "zscope.yaml"),
            "config_sha256": "a" * 64,
            "project_root": str(tmp_path),
            "project_id": "proj-1",
            "working_directory": str(tmp_path),
            "run_dir": str(run_dir),
            "owner_pid": None,
            "owner_token": "tok-1",
            "owner_start_ticks": None,
            "owner_boot_id": None,
            "owner_heartbeat_at": now,
            "scanner_pid": None,
        }
    )
    assert created["job_id"] == "job_1"

    dump_entered = threading.Event()
    allow_dump_finish = threading.Event()
    heartbeat_ok = threading.Event()

    orig_dump = json.dump

    def slow_dump(obj, fp, *args, **kwargs):
        dump_entered.set()
        assert allow_dump_finish.wait(timeout=5.0)
        return orig_dump(obj, fp, *args, **kwargs)

    from zscope.orchestration.jobs import scan_work as sw

    orig_sw_dump = sw.json.dump
    sw.json.dump = slow_dump
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            fut = pool.submit(
                persist_checkpoint,
                run_dir,
                {"job_id": "job_1", "run_id": "run_1", "input_revision": "rev-1", "plan_fingerprint": "fp-1", "report": {}},
                store_path=store.db_path,
                job_id="job_1",
                run_id="run_1",
                owner_token="tok-1",
                input_revision="rev-1",
                plan_fingerprint="fp-1",
            )
            assert dump_entered.wait(timeout=5.0)
            # Heartbeat MUST succeed without hitting sqlite3.OperationalError: database is locked!
            assert store.heartbeat("job_1", owner_token="tok-1", at=utc_now_iso()) is True
            heartbeat_ok.set()
            allow_dump_finish.set()
            target = fut.result(timeout=5.0)
    finally:
        sw.json.dump = orig_sw_dump

    assert heartbeat_ok.is_set()
    assert target == run_dir / CHECKPOINT_FILENAME
    assert target.is_file()
    raw = target.read_text(encoding="utf-8")
    assert "\n  " not in raw
    assert json.loads(raw)["plan_fingerprint"] == "fp-1"


def test_owner_spawn_scanner_defaults_malloc_arena_max_on_linux(tmp_path, monkeypatch):
    import sys
    from zscope.orchestration.jobs import owner as owner_mod

    captured_envs: list[dict[str, str]] = []

    class DummyProc:
        pid = 12345

    def fake_popen(argv, **kwargs):
        captured_envs.append(dict(kwargs["env"]))
        return DummyProc()

    monkeypatch.setattr(owner_mod.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(owner_mod.sys, "platform", "linux")
    monkeypatch.delenv("MALLOC_ARENA_MAX", raising=False)

    run_dir = tmp_path / "run"
    run_dir.mkdir()
    inst = object.__new__(owner_mod.Owner)
    inst.launch = {"argv": [sys.executable, "-c", "pass"], "cwd": str(tmp_path)}
    inst.run_dir = run_dir
    inst.store = SimpleNamespace(db_path=tmp_path / "jobs.db")
    inst.job_id = "j1"
    inst.run_id = "r1"
    inst.token = "t1"
    inst._add_artifact = lambda *a, **kw: None
    inst._update = lambda *a, **kw: None
    inst._spawn_scanner()
    assert captured_envs[-1]["MALLOC_ARENA_MAX"] == "4"
    inst._progress_reader.close()

    # Explicit user override must be preserved.
    monkeypatch.setenv("MALLOC_ARENA_MAX", "8")
    inst._spawn_scanner()
    assert captured_envs[-1]["MALLOC_ARENA_MAX"] == "8"
    inst._progress_reader.close()


def test_persist_checkpoint_compresses_large_payload_and_verifies_roundtrip(tmp_path, monkeypatch):
    import gzip
    import hashlib
    from zscope.orchestration.jobs import scan_work as sw
    from zscope.orchestration.jobs.models import utc_now_iso

    store = JobStore(tmp_path / ".zscope_jobs" / "jobs.db")
    store.initialize()
    run_dir = (tmp_path / ".zscope_jobs" / "job_1" / "run_1").resolve()
    run_dir.mkdir(parents=True)
    now = utc_now_iso()
    store.create_job(
        {
            "job_id": "job_1",
            "run_id": "run_1",
            "revision": 1,
            "input_revision": "rev-1",
            "status": "running",
            "phase": "checkpointing",
            "created_at": now,
            "updated_at": now,
            "requested_stop_at": None,
            "resolved_stop_time": None,
            "stop_at_epoch": None,
            "scan_depth": "balanced",
            "config_path": str(tmp_path / "zscope.yaml"),
            "config_sha256": "a" * 64,
            "project_root": str(tmp_path),
            "project_id": "proj-1",
            "working_directory": str(tmp_path),
            "run_dir": str(run_dir),
            "owner_pid": None,
            "owner_token": "tok-1",
            "owner_start_ticks": None,
            "owner_boot_id": None,
            "owner_heartbeat_at": now,
            "scanner_pid": None,
        }
    )

    monkeypatch.setattr(sw, "_CHECKPOINT_COMPRESS_THRESHOLD_BYTES", 512)
    monkeypatch.setattr(sw, "registry_fingerprint", lambda: {"schema": "test", "sha256": "r" * 64})
    big_report = {
        "completeness": "complete",
        "summary": {"total_issues": 0},
        "metadata": {"padding": "x" * 16384},
    }
    payload = {
        "job_id": "job_1",
        "run_id": "run_1",
        "input_revision": "rev-1",
        "plan_fingerprint": "fp-1",
        "versions": sw.instance_versions(),
        "registry": {"schema": "test", "sha256": "r" * 64},
        "instance_analysis": {
            "status": "analyzed",
            "instances": [{"identity": "inst-a"}],
        },
        "report": big_report,
    }
    target = sw.persist_checkpoint(
        run_dir,
        payload,
        store_path=store.db_path,
        job_id="job_1",
        run_id="run_1",
        owner_token="tok-1",
        input_revision="rev-1",
        plan_fingerprint="fp-1",
    )

    assert target == run_dir / sw.CHECKPOINT_GZIP_FILENAME
    assert target.is_file()
    assert not (run_dir / sw.CHECKPOINT_FILENAME).exists()
    assert not (run_dir / (sw.CHECKPOINT_FILENAME + ".tmp")).exists()
    compressed = target.read_bytes()
    assert compressed[:2] == b"\x1f\x8b"
    assert len(compressed) < 1024  # 16 KiB repetitive payload compresses well below 1 KiB
    decoded = json.loads(gzip.decompress(compressed).decode("utf-8"))
    assert decoded["schema"] == sw.CHECKPOINT_SCHEMA
    assert decoded["report"]["metadata"]["padding"] == "x" * 16384

    receipt = store.trusted_completion(
        "job_1",
        run_id="run_1",
        owner_token="tok-1",
        input_revision="rev-1",
        plan_fingerprint="fp-1",
    )
    assert receipt is not None
    assert receipt["data"]["checkpoint_path"] == str(target)
    assert receipt["data"]["checkpoint_sha256"] == hashlib.sha256(compressed).hexdigest()

    plan = SimpleNamespace(instances=[SimpleNamespace(identity="inst-a")])
    verified = sw.verify_bound_checkpoint(receipt, plan=plan, input_revision="rev-1")
    assert verified is not None
    assert verified["report"]["metadata"]["padding"] == "x" * 16384

    # Tampering a single byte must fail verification closed.
    target.write_bytes(compressed[:-1] + bytes([compressed[-1] ^ 0xFF]))
    assert sw.verify_bound_checkpoint(receipt, plan=plan, input_revision="rev-1") is None


def test_owner_retries_transient_sqlite_io_errors_without_crashing(tmp_path, monkeypatch):
    import sqlite3
    from zscope.orchestration.jobs import owner as owner_mod
    from zscope.orchestration.jobs.models import JobError

    class FlakyStore:
        def __init__(self) -> None:
            self.get_calls = 0
            self.hb_calls = 0

        def get_job(self, job_id: str) -> dict:
            self.get_calls += 1
            if self.get_calls <= 2:
                cause = sqlite3.OperationalError("disk I/O error")
                raise JobError("store_error", f"cannot read job store: {cause}", status_code=500) from cause
            return {
                "job_id": job_id, "run_id": "run_1", "owner_token": "tok-1",
                "status": "running", "revision": 1,
            }

        def heartbeat(self, job_id: str, *, run_id: str, owner_token: str, at: str) -> bool:
            assert run_id == "run_1" and owner_token == "tok-1"
            self.hb_calls += 1
            if self.hb_calls <= 2:
                raise sqlite3.OperationalError("disk I/O error")
            return True

    flaky = FlakyStore()
    run_dir = tmp_path / "run_1"
    run_dir.mkdir()
    inst = owner_mod.Owner(
        store=flaky,  # type: ignore[arg-type]
        job_id="job_1",
        run_id="run_1",
        run_dir=run_dir,
        launch_path=run_dir / "launch.json",
        token="tok-1",
    )
    monkeypatch.setattr(inst, "_STORE_RETRY_BASE_SLEEP", 0.0)
    inst.job = {"status": "running", "owner_start_ticks": 1, "owner_boot_id": "b1"}

    inst._heartbeat(force=True)
    assert flaky.hb_calls == 3

    reloaded = inst._reload_job()
    assert reloaded["run_id"] == "run_1"
    assert flaky.get_calls == 3

    # Non-transient attempt takeover must still fail closed immediately without retry.
    class SupersededStore:
        def __init__(self) -> None:
            self.calls = 0

        def get_job(self, job_id: str) -> dict:
            self.calls += 1
            return {"job_id": job_id, "run_id": "run_2", "status": "running", "revision": 2}

    superseded = SupersededStore()
    inst.store = superseded  # type: ignore[arg-type]
    with pytest.raises(owner_mod._OwnerFailure) as exc_info:
        inst._reload_job()
    assert exc_info.value.code == "attempt_superseded"
    assert exc_info.value.transient is False
    assert superseded.calls == 1
