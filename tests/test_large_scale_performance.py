"""Targeted regression tests for large-scale performance fixes across Z-SCOPE."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Dict

import pytest


def test_session_scheduler_submit_chunks_over_5000_items_and_counts_snapshot(tmp_path: Path):
    from zscope.orchestration.jobs.session_scheduler import SessionWorkScheduler
    from zscope.orchestration.jobs.store import JobStore
    from zscope.orchestration.jobs.work_queue import _MAX_ENQUEUE_ITEMS

    store_path = tmp_path / "jobs.sqlite3"
    run_dir = tmp_path / "run_1"
    run_dir.mkdir()
    store = JobStore(store_path)
    store.initialize()
    store.create_job_with_request(
        fields={
            "job_id": "job-large",
            "run_id": "run-1",
            "attempt_no": 1,
            "revision": 1,
            "status": "running",
            "phase": "scanning",
            "owner_token": "tok-1",
            "config_path": str(tmp_path / "zscope.yaml"),
            "config_sha256": "0" * 64,
            "project_root": str(tmp_path),
            "project_id": "proj-1",
            "working_directory": str(tmp_path),
            "scan_depth": "fast",
            "run_dir": str(run_dir),
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z",
            "input_revision": "rev-1",
        },
        request_id="req-large-1",
        endpoint="/api/jobs/start",
        payload_hash="hash-1",
    )

    scheduler = SessionWorkScheduler(
        store_path=store_path,
        job_id="job-large",
        run_id="run-1",
        owner_token="tok-1",
        run_dir=run_dir,
        worker_count=1,
    )
    total = _MAX_ENQUEUE_ITEMS + 120
    items = [
        {
            "kind": "entry_analysis",
            "scope_key": f"entry_{i}",
            "build": "build-a",
            "payload": {"index": i},
        }
        for i in range(total)
    ]
    res = scheduler.submit(items)
    assert len(res["enqueued"]) == total
    assert len(res["duplicates"]) == 0

    counts = scheduler._queue.counts_snapshot()
    full = scheduler._queue.snapshot()
    assert counts["counts"]["pending"] == total
    assert counts["unresolved_count"] == total
    assert counts["frontier_batch"] == full["frontier_batch"]
    assert counts["counts"] == full["counts"]


def test_knowledge_db_compute_derived_affected_files_accepts_2_and_3_args_and_indexes(tmp_path: Path):
    from zscope.retrieval.knowledge_db import KnowledgeDB

    db_path = tmp_path / "knowledge.sqlite3"
    db = KnowledgeDB(db_path)
    try:
        a = db.compute_derived_affected_files({"src/a.c"}, {"src/a.c", "src/b.c"})
        b = db.compute_derived_affected_files({"src/a.c"}, set(), {"src/a.c", "src/b.c"})
        assert a == b
        assert "src/a.c" in a

        with sqlite3.connect(db_path) as conn:
            indexes = {
                row[0]
                for row in conn.execute("SELECT name FROM sqlite_master WHERE type='index'")
            }
        for expected in (
            "idx_cf_usr_kind",
            "idx_compilation_command",
            "idx_functions_file_line",
            "idx_ic_svf_group",
            "idx_taint_svf_group",
            "idx_fpf_function",
        ):
            assert expected in indexes
    finally:
        db.close()


def test_sqlite_indexes_present_across_state_stores(tmp_path: Path):
    from zscope.config.acceptance_feedback import AcceptanceFeedbackStore
    from zscope.config.user_config_store import UserConfigStore
    from zscope.orchestration.jobs.store import JobStore
    from zscope.orchestration.jobs.work_queue import WorkQueue
    from zscope.review_memory.store import ReviewMemoryStore
    from zscope.snapshots.store import SnapshotStore

    def index_names(db_path: Path) -> set[str]:
        with sqlite3.connect(db_path) as conn:
            return {
                row[0]
                for row in conn.execute("SELECT name FROM sqlite_master WHERE type='index'")
            }

    snap = SnapshotStore(tmp_path / "snaps")
    assert "idx_validation_cache_time" in index_names(snap.db_path)

    jobs = JobStore(tmp_path / "jobs.sqlite3")
    jobs.initialize()
    job_idx = index_names(jobs.db_path)
    assert {"idx_jobs_created", "idx_jobs_status_created"} <= job_idx

    wq = WorkQueue(tmp_path / "wq.sqlite3", job_id="job-1", input_revision="rev-1")
    wq_idx = index_names(wq.db_path)
    assert {
        "idx_items_status_batch",
        "idx_items_status_completed",
        "idx_items_status_failed",
        "idx_items_status_eligible",
    } <= wq_idx

    rm = ReviewMemoryStore(tmp_path, ".zscope_rm")
    rm_idx = index_names(rm.db_path)
    assert {"idx_job_status_created", "idx_job_status_reviews"} <= rm_idx

    ucs_dir = tmp_path / "ucs"
    ucs_dir.mkdir()
    ucs = UserConfigStore(ucs_dir, project_root=tmp_path)
    ucs_idx = index_names(ucs.db_path)
    assert {"idx_finding_baselines_status_updated", "idx_config_warnings_created"} <= ucs_idx

    acc = AcceptanceFeedbackStore(tmp_path / "acc.sqlite3")
    assert "idx_acceptance_dispositions_report_issue" in index_names(acc.db_path)


def test_wiki_source_index_has_section_index_and_matches_preparsed(tmp_path: Path):
    from zscope.wiki.source_index import SourceIndex

    proj = tmp_path / "proj"
    (proj / "docs").mkdir(parents=True)
    (proj / "docs" / "architecture.md").write_text(
        "# Session Lock\n\nMutex `session_lock` guards `conn_table` writes.\n",
        encoding="utf-8",
    )
    db_path = tmp_path / "source_index.sqlite3"
    idx = SourceIndex(db_path)
    try:
        idx.rebuild(proj)
        with sqlite3.connect(db_path) as conn:
            indexes = {
                row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='index'")
            }
        assert "idx_sections_source_id" in indexes

        hits = idx.search({"subject_ids": ["session_lock"], "obligation_kind": "locking"}, max_results=5)
        assert hits
        assert "session_lock" in json.dumps(hits[0])
        idx.pin_sections()
        sec_hits = idx.search_sections("session_lock")
        assert sec_hits
        sec = idx.knowledge_section(sec_hits[0][0]["ref_id"])
        assert sec is not None and "_heading_cf" not in sec and "_body_cf" not in sec
    finally:
        idx.close()


def test_issue_identity_category_priority_and_merge_dedup():
    from zscope.common.issue_identity import merge_duplicate_issue, normalize_issue_category

    assert normalize_issue_category("stack overflow in parser") == "stack_overflow"
    assert normalize_issue_category("double free of handle") == "double_free"
    assert normalize_issue_category("null pointer dereference") == "null_pointer_dereference"
    assert normalize_issue_category("file descriptor leak on error path") == "fd_leak"
    assert normalize_issue_category("memory leak on error path") == "memory_leak"
    assert normalize_issue_category("mutex lock order inversion") == "deadlock"

    primary: Dict[str, Any] = {
        "id": "ISS-1",
        "dedup_decisions": [{"method": "exact", "root_cause_key": "k1"}],
        "duplicate_sources": [{"id": "ISS-0", "source": "clang"}],
        "entry_paths": [["main", "f"]],
    }
    incoming: Dict[str, Any] = {
        "id": "ISS-2",
        "candidate_source": "svf",
        "entry_paths": [["main", "f"], ["api", "f"]],
    }
    merge_duplicate_issue(primary, incoming, decision={"method": "exact", "root_cause_key": "k1"})
    merge_duplicate_issue(primary, incoming, decision={"method": "flow", "root_cause_key": "k2"})
    assert len(primary["dedup_decisions"]) == 2
    assert len(primary["duplicate_sources"]) == 2
    assert primary["entry_paths"] == [["main", "f"], ["api", "f"]]


def test_acceptance_exclude_one_set_and_resolver():
    from zscope.config.acceptance_feedback import resolver_from_report
    from zscope.reporting.issue_markdown import issue_identity

    issues = [
        {
            "id": f"ISS-{i}",
            "build_context_id": "build-1",
            "function": f"fn_{i}",
            "location": f"src/f{i}.c:10",
            "category": "memory_leak",
            "description": f"leak {i}",
        }
        for i in range(25)
    ]
    report = {
        "report_views": {
            "with_needs_review": {"issues": issues},
            "default": {"issues": issues},
        }
    }
    id0 = issue_identity(issues[0])
    id1 = issue_identity(issues[1])
    resolve = resolver_from_report(report, report_id="rep-1")
    res0 = resolve("rep-1", id0)
    res1 = resolve("rep-1", id1)
    assert res0 is not None and res1 is not None
    assert id0 not in res0.duplicate_targets
    assert id1 in res0.duplicate_targets
    assert id1 not in res1.duplicate_targets
    assert id0 in res1.duplicate_targets


def test_conversation_recorder_evicts_ended_sessions(tmp_path: Path):
    from zscope.framework.conversation_recorder import ConversationRecorder

    recorder = ConversationRecorder(tmp_path)
    for i in range(20):
        session = recorder.begin_session(
            agent_name="validator",
            label=f"validate_{i}",
        )
        recorder.record_session_end(session, iterations=1, context_tokens=100)
    assert len(recorder._session_states) == 0
    assert len(recorder._ended_sessions) == 20


def test_decision_fact_graph_cache_accounts_for_attributes_bytes():
    from zscope.core.candidates.decision_facts import (
        DecisionFact,
        DecisionFactGraph,
        DecisionFactGraphCache,
    )

    big_payload = "x" * 20000
    g1 = DecisionFactGraph(
        facts=(
            DecisionFact(
                fact_uid="f1",
                fact_kind="cfg",
                subject_uid="s1",
                function_uid="fn1",
                cfg_node_uid="n1",
                producer_engine="clang",
                polarity="positive",
                attributes={"blob": big_payload},
                code_hash="h1",
                completeness="complete",
            ),
        ),
        edges=(),
    )
    g2 = DecisionFactGraph(
        facts=(
            DecisionFact(
                fact_uid="f2",
                fact_kind="cfg",
                subject_uid="s2",
                function_uid="fn2",
                cfg_node_uid="n2",
                producer_engine="clang",
                polarity="positive",
                attributes={"blob": big_payload},
                code_hash="h2",
                completeness="complete",
            ),
        ),
        edges=(),
    )
    est = DecisionFactGraphCache._estimate_graph_bytes(g1)
    assert est > 20000
    cache = DecisionFactGraphCache(max_entries=100, max_bytes=25000)
    with cache._lock:
        cache._items["k1"] = g1
        cache._entry_bytes["k1"] = est
        cache._total_bytes = est
    issue2 = {
        "id": "i2",
        "location": "src/a.c:10",
        "category": "memory_leak",
        "description": "leak",
        "code_snippet": big_payload,
        "evidence_pack": {"ast_cfg": {"blob": big_payload}},
    }
    g_built = cache.get_or_build(issue2)
    assert g_built is not None
    assert cache.total_bytes <= 25000 or len(cache._items) == 1


def test_complete_fact_store_lru_eviction_and_split_cfg(tmp_path: Path):
    from zscope.retrieval.validation_facts import CompleteFactStore, FACT_VERSION, digest, split_cfg

    src = tmp_path / "a.c"
    src.write_text("int f(void) { return 0; }\n", encoding="utf-8")
    db = tmp_path / "compile_commands.json"
    db.write_text(
        json.dumps([{"directory": str(tmp_path), "file": str(src), "arguments": ["clang", "-c", str(src)]}]),
        encoding="utf-8",
    )
    facts_dir = tmp_path / "facts"
    facts_dir.mkdir()
    store = CompleteFactStore(tmp_path, db, facts_dir)
    # Compile DB snapshot is cached across repeated calls with identical mtime/size.
    snap1 = store._compile_db_snapshot()
    snap2 = store._compile_db_snapshot()
    assert snap1[0] is snap2[0] and snap1[1] is snap2[1]

    # Populate > _max_decoded_facts cached JSON files and confirm LRU cap holds.
    uids = []
    env = store.compiler_environment()
    for i in range(store._max_decoded_facts + 4):
        raw = {
            "version": FACT_VERSION,
            "dependencies": {},
            "compiler_environment": env,
            "functions": {},
            "index": i,
        }
        uid = "CF_" + digest(raw)
        uids.append(uid)
        payload = {**raw, "fact_store_id": uid}
        (facts_dir / f"{uid}.json").write_text(json.dumps(payload), encoding="utf-8")
        with store._lock:
            store._collected.add(uid)
        store.load(uid)
    assert len(store._decoded_facts) == store._max_decoded_facts
    assert uids[0] not in store._decoded_facts
    assert uids[-1] in store._decoded_facts

    lines = ["int big_fn(int x)", " [B201 (ENTRY)]", "   Succs (1): B200"]
    for i in range(200, 0, -1):
        lines.append(f" [B{i}]")
        lines.append(f"   1: x = {i}")
        lines.append(f"   Preds (1): B{i + 1}")
        lines.append(f"   Succs (1): B{i - 1}")
    lines.extend([" [B0 (EXIT)]", "   Preds (1): B1"])
    parsed = split_cfg("\n".join(lines))
    assert len(parsed) == 1
    assert parsed[0]["complete"] is True
    assert len(parsed[0]["blocks"]) == 202


def test_merge_unified_evidence_candidates_bucketing_preserves_build_isolation():
    from zscope.core.candidates.adapters import merge_unified_evidence_candidates

    clang_a = {
        "id": "c-a",
        "build_context_id": "build-a",
        "file_path": "src/a.c",
        "location": "src/a.c:42",
        "function": "foo",
        "category": "memory_leak",
        "candidate_source": "clang_ast_cfg",
        "evidence_sources": ["clang_ast_cfg"],
    }
    svf_a = {
        "id": "s-a",
        "build_context_id": "build-a",
        "file_path": "src/a.c",
        "location": "src/a.c:42",
        "function": "foo",
        "category": "memory_leak",
        "candidate_source": "svf_value_flow",
        "evidence_sources": ["svf_value_flow"],
    }
    svf_b = {
        **svf_a,
        "id": "s-b",
        "build_context_id": "build-b",
    }
    merged = merge_unified_evidence_candidates([clang_a, svf_a, svf_b], enabled=True)
    builds = [m["build_context_id"] for m in merged]
    assert builds.count("build-a") == 1
    assert builds.count("build-b") == 1


def test_candidate_ledger_indexed_lookups_and_pending_snapshot():
    from zscope.orchestration.candidates import CandidateLedger
    from zscope.orchestration.jobs.instance_results import InstanceKey
    from zscope.orchestration.subagents import SubAgentTicket

    ledger = CandidateLedger(project_id="proj", revision="rev1")
    keys: Dict[tuple[str, str], InstanceKey] = {}
    records = []
    for i in range(30):
        entry = f"entry-{i}"
        build = "build-1" if i % 2 == 0 else "build-2"
        inst = InstanceKey(f"inst-{i}", build, f"c:@F@{entry}", f"/src/f{i}.c")
        keys[(entry, build)] = inst
        ticket = SubAgentTicket(
            id=f"t-{i}",
            skill="memory_leak",
            task=f"leak {i}",
            trigger="malloc",
            line=10 + i,
            context_slice="void *p = malloc(16);",
            origin=f"src/f{i}.c:{10 + i}",
            sink=f"src/f{i}.c:{20 + i}",
            evidence={
                "build_context_id": build,
                "candidate_payload": {"build_context_id": build, "function": entry},
            },
        )
        rec, is_new = ledger.add(
            ticket,
            source="unit",
            call_path=[entry, "sink"],
            record_role="validation_obligation",
            entry_identity=entry,
        )
        assert is_new
        records.append((rec, inst))

    target_rec, target_inst = records[12]
    snap = ledger.pending_instance_snapshot(instance=target_inst, entry_instances=keys)
    assert len(snap.records) == 1
    assert snap.records[0].candidate_uid == target_rec.candidate_uid

    # Direct replacement of _records invalidates and rebuilds secondary indexes cleanly.
    ledger._records = dict(ledger._records)
    ledger.mark_reported([{"ticket": {"id": target_rec.candidate_id}, "status": "analyzed"}])
    assert target_rec.evidence_completion_status == "evidence_collected"
    assert target_rec.worker_report_id == target_rec.candidate_id


def test_review_memory_matcher_parity_with_precomputed_pattern_tokens():
    from zscope.review_memory.matcher import match_patterns, pattern_tokens

    issue = {
        "issue_id": "I-1",
        "build_context_id": "b1",
        "category": "null_dereference",
        "function": "parse_hdr",
        "description": "null check already guards hdr_ptr before dereference",
    }
    patterns = [
        {
            "pattern_id": "pat-1",
            "project_id": "proj",
            "status": "advisory",
            "rebuttal_quality": "actionable",
            "scope": {"build_context_id": "b1", "category": "null_dereference"},
            "false_positive_reason": "hdr_ptr is validated by parse_hdr precondition",
            "required_checks": ["check hdr_ptr guard"],
            "counter_conditions": [],
            "evidence_refs": [],
            "origin_review_ids": [],
            "candidate_snapshot": {"build_context_id": "b1", "function": "parse_hdr"},
        }
    ]
    a = match_patterns(issue, patterns, project_id="proj")
    token_map = {p["pattern_id"]: pattern_tokens(p) for p in patterns}
    b = match_patterns(issue, patterns, project_id="proj", pattern_tokens_map=token_map)
    assert a == b and len(a) == 1 and a[0]["pattern_id"] == "pat-1"


def test_web_and_mcp_scale_helpers(tmp_path: Path):
    from zscope.mcp.assistant_findings import _page
    from zscope.web.projects import ProjectLibrary
    from zscope.web.review_reports import _IndexedKeyList

    # _IndexedKeyList preserves list contract with O(1) membership
    indexed = _IndexedKeyList(["a", "b", "c"])
    assert isinstance(indexed, list)
    assert "b" in indexed and "z" not in indexed
    indexed.append("z")
    assert "z" in indexed and len(indexed) == 4

    # ProjectLibrary caches projects.json and invalidates on write
    cfg = tmp_path / "proj" / "zscope.yaml"
    cfg.parent.mkdir()
    cfg.write_text(
        "config_version: 3\nproject:\n  language: c_cpp\n  targets:\n    - id: main\n      compile_commands: compile_commands.json\nllms:\n  default:\n    base_urls: [http://127.0.0.1:8000]\n    models: [m]\n    api_key: k\n",
        encoding="utf-8",
    )
    lib = ProjectLibrary(tmp_path / "projects.json")
    opened = lib.open(str(cfg))
    pid = opened["project"]["project_id"]
    assert lib.resolve_path(pid) == cfg.resolve()
    assert lib._registry_cache is not None
    assert lib.resolve_path(pid) == cfg.resolve()
    lib.close()

    # assistant_findings._page fast-path matches exact counts, facets, and windows
    findings = [
        {
            "issue_id": f"I-{i}",
            "severity": "high" if i % 2 == 0 else "low",
            "function": f"fn_{i % 5}",
            "file": f"src/mod_{i % 3}/file_{i}.c",
            "location": f"src/mod_{i % 3}/file_{i}.c:{i + 1}",
            "category": "memory_leak",
            "validation_status": "needs_review" if i % 3 == 0 else "validated",
            "acceptance": {"state": "confirmed" if i % 2 == 0 else "pending"},
            "description": f"desc {i}",
        }
        for i in range(120)
    ]
    projected = {
        "report_id": "r1",
        "view": "with_needs_review",
        "coverage": {},
        "findings": findings,
    }
    page1 = _page(projected, tmp_path, {"page": 1, "limit": 10, "severity": "high"})
    assert page1["total"] == 120
    assert page1["filtered_total"] == 60
    assert len(page1["findings"]) == 10
    assert page1["has_more"] is True
    assert page1["facets"]["severity"]["high"] == 60
    page_prefixed = _page(
        projected, tmp_path, {"page": 1, "limit": 10, "path_prefix": "src/mod_0"}
    )
    assert page_prefixed["filtered_total"] == 40
