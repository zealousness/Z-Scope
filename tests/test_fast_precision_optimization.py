"""Regression cases for fast report alignment, candidate evidence and validation sharing."""

from __future__ import annotations

import json
from contextlib import contextmanager
from typing import Any

import pytest

from zscope.core.candidates.regex import LocalPatternSemantics, RegexCandidateGenerator
from zscope.reporting.issue_aggregation import project_issue_aggregation


def finding(
    uid: str, subject: str, line: int, op: str = "", source: int = 0, category: str = "memory_leak"
) -> dict[str, Any]:
    return {
        "candidate_uid": uid,
        "candidate_disposition": "confirmed",
        "file": "sample.c",
        "function": "process",
        "build_context_id": "build-a",
        "category": category,
        "source": subject,
        "line": line,
        "security_obligation": {
            "subject_uid": json.dumps({"expression": subject}),
            "source_uid": {"file": "sample.c", "line": source},
            "sink_uid": {"file": "sample.c", "line": line, "operation": op},
        },
    }


@pytest.mark.parametrize(
    "left,right,src_a,src_b",
    [
        ("rc", "rc at line 12", 0, 0),
        ("StatusReply reply at line 12", "reply", 0, 0),
        ("Job job at line 12", "&job", 0, 0),
        ("node->right = alloc(...) at line 12", "alloc(...) at line 12", 0, 0),
        ("LOCK(&guard) at line 12", "lock at line 12", 0, 0),
        ("open(...) at line 12", "fd = open(...)", 0, 12),
    ],
)
def test_matching_subject_or_source(left, right, src_a, src_b):
    group = [finding("a", left, 20, source=src_a), finding("b", right, 24, source=src_b)]
    assert project_issue_aggregation(group).aggregation_alias_count == 1


@pytest.mark.parametrize(
    "left,right",
    [
        ("free(ptr);", "free"),
        ("printf(buf);", "printf"),
        ("while (rc)", "continue on rc <= 0"),
    ],
)
def test_equal_operation_requires_same_line_without_a_subject(left, right):
    assert (
        project_issue_aggregation(
            [finding("a", "", 20, left), finding("b", "", 20, right)]
        ).aggregation_count
        == 1
    )
    assert (
        project_issue_aggregation(
            [finding("a", "", 20, left), finding("b", "", 22, right)]
        ).aggregation_count
        == 2
    )


@pytest.mark.parametrize(
    "left,right,src_a,src_b",
    [
        ("node->left", "node->right", 12, 13),
        ("table", "table->children", 12, 13),
        ("open(...)", "thread_ids", 12, 32),
        ("alloc(...)", "alloc(...)", 12, 13),
        ("resource", "resource", 12, 13),
    ],
)
def test_distinct_resource_sources_and_members_survive_a_shared_exit(left, right, src_a, src_b):
    group = [
        finding("a", left, 40, "return 0;", src_a),
        finding("b", right, 40, "return 0;", src_b),
    ]
    assert project_issue_aggregation(group).aggregation_count == 2


def test_race_alias_has_shared_family():
    group = [
        finding("a", "slot", 20, category="race"),
        finding("b", "slot", 23, category="unsynchronized_shared_state"),
    ]
    assert project_issue_aggregation(group).aggregation_count == 1


@pytest.mark.parametrize(
    "args,hit",
    [
        ("n, size", True),
        ("n + extra, 16", True),
        ("registry->capacity,\n sizeof(item_t)", True),
        ("area + 1, sizeof(uint32_t)", True),
        ("choose(n, pair[indices[i]]), 16u", True),
        ('key, "tag,)"', False),
        ('name ? name : "default"', False),
        ("1, sizeof(Item)", False),
    ],
)
def test_calloc_product_factors(args, hit):
    semantics = LocalPatternSemantics(calloc_allocators={"my_calloc": ["test"]})
    issues = RegexCandidateGenerator(semantics).generate_issues(
        "make",
        f"void *make(size_t n) {{\n return my_calloc({args});\n}}",
        "sample.c",
    )
    products = [i for i in issues if i["rule"] == "calloc_product_overflow"]
    assert bool(products) == hit
    if hit:
        assert " ".join(args.split()) == " ".join(products[0]["source"].split())


def test_calloc_uses_native_pointer_type_at_call_site():
    facts = {
        "complete": True,
        "functions": [
            {
                "memory_bounds": {
                    "calls": [
                        {
                            "callee": "my_calloc",
                            "location": {"line": 2},
                            "arguments": [{"type": "const char *"}, {"type": "int"}],
                        }
                    ]
                }
            }
        ],
    }
    gen = RegexCandidateGenerator(
        LocalPatternSemantics(calloc_allocators={"my_calloc": ["test"]}),
        program_facts_provider=lambda *_: facts,
    )
    assert not any(
        i["rule"] == "calloc_product_overflow"
        for i in gen.generate_issues(
            "make", "void *make(char *key, int n) {\n return my_calloc(key, n);\n}", "sample.c"
        )
    )


def test_compiled_callee_returns_and_copy_operands(tmp_path):
    from cpp_memory_tools import compiler
    from zscope.core.candidates.function_facts import FunctionFactSummary, StatusCalleeFacts
    from test_single_slot_pool import native_index
    from zscope.core.candidates.adapters import clang_native_matcher_candidates_from_program_facts
    from zscope.semantics.defaults import default_local_pattern_semantics

    source = tmp_path / "current.c"
    source.write_text(
        """#include <string.h>
#include <unistd.h>
static int success(int v) { if (v) return 0; return 0; }
static int delete_item(int v) { if (v) return -1; return 0; }
static int finish(int v) { return v; }
int batch(int v) {
    success(v);
    delete_item(v);
    delete_item(v);
    delete_item(v);
    return 0;
}
int tail(int v) {
    success(v);
    delete_item(v);
    return finish(v);
}
void copy_record(int fd, char *dst, char *src) {
    size_t count; read(fd, &count, sizeof(count)); memcpy(dst, src, count);
}
"""
    )
    database = tmp_path / "compile_commands.json"
    database.write_text(
        json.dumps(
            [
                {
                    "file": str(source),
                    "directory": str(tmp_path),
                    "arguments": [compiler(), "-c", str(source)],
                }
            ]
        )
    )
    backend, index = native_index(tmp_path, source, database)
    try:

        def facts(name):
            return index.get_function_program_facts(name, str(source))

        targets = {}
        for name in ("success", "delete_item"):
            result = facts(name)
            targets[result["build_context_id"], result["functions"][0]["callable"]["usr"]] = result
        snapshots = [
            FunctionFactSummary.create(
                analysis_unit_id=usr,
                build_context_id=build,
                usr=usr,
                function=usr,
                file_path=str(source),
                source=source.read_text(),
                program_facts=result,
            )
            for (build, usr), result in targets.items()
        ]
        lookup = StatusCalleeFacts(snapshots)
        for name in ("batch", "tail"):
            caller = facts(name)
            gen = RegexCandidateGenerator(
                program_facts_provider=lambda *_: caller, callee_facts_provider=lookup
            )
            impl = index.get_function_impl(name, file_path=str(source), include_context=False)
            # Use the physical lines from the compiler receipt, as the fast entry does.
            code = "\n".join(
                f"{i} | {value}"
                for i, value in enumerate(source.read_text().splitlines(), 1)
                if impl["start_line"] <= i <= impl["end_line"]
            )

            def detected():
                return [
                    i["source"]
                    for i in gen.generate_issues(name, code, str(source))
                    if i["rule"] == "error_probe_can_return_success"
                ]

            assert detected() == []  # Independent calls have no observable failure dependency.
            uid = next(e["callee"]["usr"] for e in caller["events"] if (e.get("callee") or {}).get("name") == "success")
            assert gen._callee_always_returns_zero(uid)
            gen.callee_facts_provider = lambda *_: caller
            assert not gen._callee_always_returns_zero(uid)
            gen.callee_facts_provider = lambda build, usr: {
                **targets.get((build, usr), {}), "build_context_id": "other",
            }
            assert not gen._callee_always_returns_zero(uid)

        ambiguous = StatusCalleeFacts([*snapshots, snapshots[0]])
        assert not ambiguous(snapshots[0].build_context_id, snapshots[0].usr)
        assert not lookup("another-build", snapshots[0].usr)
        caller_snapshot = FunctionFactSummary.create(
            analysis_unit_id="batch",
            build_context_id=snapshots[0].build_context_id,
            usr="batch",
            function="batch",
            file_path=str(source),
            source="",
            program_facts=facts("batch"),
        )
        assert lookup.dependencies(caller_snapshot) == {
            s.usr: {"scope": "same_tu", "build_context_id": s.build_context_id, "fact_digest": s.fact_digest}
            for s in snapshots
        }
        assert not lookup.used_target_ids(caller_snapshot)
        assert snapshots[0].usr not in ambiguous.dependencies(caller_snapshot)

        matches = clang_native_matcher_candidates_from_program_facts(
            "copy_record", str(source), facts("copy_record"), default_local_pattern_semantics()
        )
        copy = next(i for i in matches if i["rule"] == "clang_ast_copy_size_relation")
        assert copy["source"] == "count" and copy["sink"] == "memcpy(dst, ..., count)"
        assert copy["evidence_pack"]["clang_matcher_fact"]["copy_destination"] == "dst"
    finally:
        backend.close()


def test_copy_without_operand_spelling_keeps_callee():
    from zscope.core.candidates.adapters import clang_matcher_fact_to_candidate

    issue = clang_matcher_fact_to_candidate(
        "f",
        "f.c",
        {"rule_id": "clang_ast_copy_size_relation", "line": 11, "callee": "memcpy"},
        "bounds",
        {},
    )
    assert issue["source"] == issue["sink"] == "memcpy"


def mirror_candidate(uid, engine, rule, subject="lock_object"):
    from test_validation_runner import _issue

    issue = _issue(**finding(uid, subject, 20, "return -1;", category="deadlock"))
    issue.update(
        id=uid,
        rule=rule,
        rule_id=rule,
        candidate_source=engine,
        validation_cluster_uid="cluster-" + uid,
        sink="return -1;",
        rule_revision=10,
        positive_evidence=["evidence-" + uid],
        evidence_refs=["ref-" + uid],
        cwe="CWE-833" if engine == "regex" else "CWE-667",
        decision_fact_coverage="complete",
        missing_fact_kinds=[],
        decision_fact_slice={
            "fact_uids": ["FACT_LOCK"],
            "dependency_code_hashes": ["code"],
            "missing_fact_kinds": [],
            "coverage": "complete",
            "facts": [
                {
                    "fact_uid": "FACT_LOCK",
                    "fact_kind": "source_sink_reachability",
                    "summary": "mutex acquire reaches an early return without unlock",
                    "dependency_code_hash": "code",
                }
            ],
        },
    )
    issue.pop("candidate_disposition")
    return issue


@pytest.mark.parametrize(
    "mutation", ["single", "different_object", "different_build", "proof", "ambiguous", "graph"]
)
def test_no_validation_sharing_without_unique_proof_free_local_mirror(mutation):
    from zscope.core.validation.runner import _PreparedValidation, _fast_mirror_partners

    first = mirror_candidate("a", "clang_ast_cfg", "clang_cfg_return_with_lock_held")
    second = mirror_candidate("b", "regex", "return_while_lock_held")
    issues = [first, second]
    if mutation == "single":
        issues = [second]
    elif mutation == "different_object":
        second.update(resource_identity="other")
    elif mutation == "different_build":
        second.update(build_context_id="b")
    elif mutation == "proof":
        second.update(decision_proof={"completeness": "complete"})
    elif mutation == "ambiguous":
        issues.append(dict(second, candidate_uid="c"))
    elif mutation == "graph":
        second.update(candidate_source="graph_rule")
    assert not _fast_mirror_partners(
        [_PreparedValidation(n, i, "process", "", {}) for n, i in enumerate(issues)]
    )


@pytest.mark.parametrize(
    "graph_rule,clang_rule,has_proof",
    [
        (
            "published_before_member_initialization",
            "clang_cfg_object_published_before_initialization",
            True,
        ),
        (
            "caller_limit_indexes_fixed_local_array",
            "clang_cfg_unbounded_count_indexes_fixed_array",
            False,
        ),
    ],
)
def test_graph_decisions_remain_independent(graph_rule, clang_rule, has_proof, monkeypatch):
    from types import SimpleNamespace
    from test_validation_runner import _runner, _state

    runner = _runner(None, scan=SimpleNamespace(depth="fast"))
    graph = mirror_candidate("graph", "graph_rule", graph_rule)
    local = mirror_candidate("local", "clang_ast_cfg", clang_rule)
    if has_proof:
        graph["deterministic_proofs"] = [
            {
                "outcome": "confirm",
                "proof_kind": "deterministic_cfg_obligation_path",
                "producer_engine": "clang_ast_cfg_obligation_prover",
                "fact_ids": ["cfg:1", "cfg:2"],
                "code_hash": "code",
                "facts": ["source_to_sink_complete", "event_path_complete"],
                "completeness": "complete",
            }
        ]
    state = _state(graph)
    state["pending_new_issues"].append(local)
    calls = []

    def validate(item, **kwargs):
        calls.append(item.raw_issue["id"])
        return item

    def apply(state, item):
        item.raw_issue["candidate_disposition"] = (
            "confirmed" if item.raw_issue is graph else "needs_review"
        )

    monkeypatch.setattr(runner, "_validate_with_deadline", validate)
    monkeypatch.setattr(runner, "_apply_validation_worker_result", apply)
    runner.run(state)
    assert graph["candidate_disposition"] == "confirmed"
    assert ("graph" not in calls) == has_proof
    assert local["candidate_disposition"] == "needs_review"
    assert "local" in calls and "merged_rules" not in graph
    if has_proof:
        assert graph["attribution"]["decision_level"] == "V0"


@pytest.mark.parametrize(
    "primary_result,expected_calls",
    [("confirmed", 1), ("needs_review", 2), ("rejected_with_evidence", 2)],
)
def test_after_v0_mirrors_share_evidence_and_keep_confirmation_opportunity(
    primary_result, expected_calls, monkeypatch
):
    from types import SimpleNamespace
    from test_validation_runner import _runner, _state

    runner = _runner(None, scan=SimpleNamespace(depth="fast"))
    first = mirror_candidate("a", "clang_ast_cfg", "clang_cfg_return_with_lock_held")
    second = mirror_candidate("b", "regex", "return_while_lock_held")
    state = _state(first)
    state["pending_new_issues"].append(second)
    calls = []

    def validate(item, **kwargs):
        calls.append(item)
        return item

    def apply(state, item):
        item.raw_issue["candidate_disposition"] = (
            primary_result if item.raw_issue is first else "confirmed"
        )

    monkeypatch.setattr(runner, "_validate_with_deadline", validate)
    monkeypatch.setattr(runner, "_apply_validation_worker_result", apply)
    runner.run(state)
    assert len(calls) == expected_calls
    assert first["validator_decision_ready"] and second["validator_decision_ready"]
    assert calls[0].evidence_pack["positive_evidence"] == ["evidence-a", "evidence-b"]
    assert first["evidence_refs"] == ["ref-a", "ref-b"]
    assert first["merged_rules"] == [first["rule"], second["rule"]]
    assert first["duplicate_sources"][-1]["candidate_uid"] == "b"
    assert first["cwes"] == ["CWE-667", "CWE-833"]
    assert second["candidate_disposition"] == (
        "deduplicated_alias" if expected_calls == 1 else "confirmed"
    )


def test_native_return_proof_requires_matching_cfg_exits_and_sites():
    import copy

    gen = RegexCandidateGenerator()
    gen.program_facts = {"build_context_id": "a", "complete": True}
    body = {
        "complete": True,
        "callable": {"usr": "target"},
        "events": [{"event_kind": "return", "block": 1, "location": {"offset": 8}}],
        "cfg_exit": 0,
        "cfg_edges": [{"from": 1, "to": 0}],
        "memory_bounds": {
            "schema": "zscope.memory-bounds-facts.v1",
            "returns": [
                {
                    "block": 1,
                    "location": {"offset": 8},
                    "value": {"kind": "IntegerLiteral", "constant": "0"},
                }
            ],
        },
    }

    def prove(rows):
        gen.callee_facts_provider = lambda *_: {
            "complete": True,
            "build_context_id": "a",
            "functions": rows,
        }
        return gen._callee_always_returns_zero("target")

    assert prove([body])
    attributed = copy.deepcopy(body)
    attributed["callable"]["has_attributes"] = True
    assert not prove([attributed])
    assert not prove([]) and not prove([body, body])
    changed = copy.deepcopy(body)
    changed["memory_bounds"]["returns"] = []
    assert not prove([changed])
    changed = copy.deepcopy(body)
    changed["cfg_edges"].append({"from": 2, "to": 0})
    assert not prove([changed])
    changed = copy.deepcopy(body)
    changed["memory_bounds"]["returns_complete"] = False
    assert not prove([changed])
    changed = copy.deepcopy(body)
    changed["events"][0]["contains_macro"] = True
    assert not prove([changed])


def test_normalized_identity_keeps_exact_member_even_with_parent_resource():
    a = finding("a", "node->left", 20, "free(node)")
    b = finding("b", "node->right", 20, "free(node)")
    a["resource_identity"] = b["resource_identity"] = "node"
    assert project_issue_aggregation([a, b]).aggregation_count == 2


def test_shared_validator_request_reaches_only_one_model_and_finalizes_alias():
    from types import SimpleNamespace
    from test_validation_runner import _runner, _state
    from zscope.framework.base import AgentResponse

    requests = []

    class CitingAgent:
        def run(self, model_input):
            requests.append(model_input)
            evidence = model_input["evidence_slice"]["evidence_ref_catalog"]
            ref = next(k for k, v in evidence.items() if v.get("kind") == "decision_fact")
            return AgentResponse(
                success=True,
                data={
                    "schema_version": "zscope.validator-result.v3",
                    "pass": "initial",
                    "candidate_uid": model_input["finding_uid"],
                    "validation_cluster_uid": model_input["validation_cluster_uid"],
                    "verdict": "verified",
                    "reasoning": "the acquired lock reaches the return without unlock",
                    "positive_evidence": ["acquire reaches return"],
                    "negative_evidence": [],
                    "evidence_refs": [ref],
                    "blocking_negative_evidence": False,
                    "missing_fact_request": None,
                    "stop_reason": "decision_complete",
                },
            )

    a = mirror_candidate("a", "clang_ast_cfg", "clang_cfg_return_with_lock_held")
    b = mirror_candidate("b", "regex", "return_while_lock_held")
    for candidate in (a, b):
        candidate.pop("file")
        candidate.pop("line")
        candidate["location"] = "sample.c:20"
    b["evidence_pack"]["candidate_source"] = "regex_local_rule"
    state = _state(a)
    state["pending_new_issues"].append(b)
    _runner(CitingAgent(), scan=SimpleNamespace(depth="fast")).run(state)
    assert len(requests) == 1
    assert a["candidate_disposition"] == "confirmed"
    assert b["candidate_disposition"] == "deduplicated_alias"
    assert b["validation_mirror_primary_uid"] == a["candidate_uid"]
    assert state["validation_mirror_shared_count"] == 1

    from zscope.orchestration.parallel_analyzer import ParallelAnalyzer

    counts = ParallelAnalyzer._fast_validation_admission_counts(
        [a, b],
        dedup_count=2,
        validator_sessions=1,
        fast_deferred=0,
    )
    assert counts == {
        "decision_ready": 1,
        "validator_validated": 1,
        "validation_mirror_shared": 1,
        "decision_ready_equals_validated": True,
        "v0": 0,
    }


def test_source_only_candidate_retains_selected_partial_build():
    from zscope.semantics.build_scope import bind_candidate_build_scope

    partial = {
        "complete": False,
        "build_context_id": "a",
        "reason": "program_facts_incomplete",
        "function_identity": {"usr": "function", "build_context_id": "a"},
    }
    issue = {}
    bind_candidate_build_scope(
        [issue], {"program_facts": partial, "code": "#ifdef FLAG\ncall();\n#endif"}
    )
    assert issue["build_context_id"] == "a"
    stale = {}
    bind_candidate_build_scope(
        [stale], {"program_facts": {**partial, "reason": "stale_build_dependencies"}}
    )
    assert "build_context_id" not in stale


def test_mirror_needs_close_primary_lines_or_a_known_common_source():
    from zscope.reporting.issue_aggregation import same_repair_site

    first = finding("a", "value", 20, "memcpy", category="bounds")
    second = finding("b", "value", 20, "memcpy", category="bounds")
    first["line"], second["line"] = 12, 18
    assert not same_repair_site(first, second, mirror=True)
    for item in (first, second):
        item["security_obligation"]["source_uid"]["line"] = 5
    assert same_repair_site(first, second, mirror=True)


@pytest.mark.parametrize(
    "left,right,op_left,op_right,src_left,src_right,sink_line,category,check_mirror",
    [
        (
            "FlushJob job at line 247",
            "&job",
            "if (pthread_create(&tid, NULL, worker, &job) != 0) {",
            "if (pthread_create(&tid, NULL, worker, &job) != 0) {",
            247,
            256,
            256,
            "stack_escape",
            True,
        ),
        (
            "free(node->payload) at line 1225",
            "free",
            "free(node->payload)",
            "free(node->payload);",
            1225,
            1226,
            1226,
            "double_free",
            False,
        ),
        (
            "open(...) at line 3321",
            'fd = open("/dev/null", O_RDONLY);',
            "return -1;",
            "return -1;",
            3321,
            3325,
            3325,
            "memory_leak",
            False,
        ),
    ],
)
def test_echoed_sink_line_does_not_block_same_site_merge(
    left, right, op_left, op_right, src_left, src_right, sink_line, category, check_mirror
):
    from zscope.reporting.issue_aggregation import same_repair_site

    a = finding("a", left, sink_line, op_left, source=src_left, category=category)
    b = finding("b", right, sink_line, op_right, source=src_right, category=category)
    assert project_issue_aggregation([a, b]).aggregation_count == 1
    if check_mirror:
        assert same_repair_site(a, b, mirror=True)


def test_distinct_subject_stays_isolated_even_with_echoed_sink_line():
    parent = finding("a", "ServiceNode* node = alloc();", 40, "safe_free(node);", source=40)
    child = finding(
        "b",
        "node->children = alloc_child() at line 32",
        40,
        "safe_free(node);",
        source=32,
    )
    assert project_issue_aggregation([parent, child]).aggregation_count == 2



_STATUS_RULE = "error_probe_can_return_success"
_STATUS_DECL = "int status(int);"
_STATUS_CALLER = """int unrelated(int v) { return v; }
int main(void) {
    status(1);
    return 0;
}
"""
_STATUS_ZERO = "int status(int v) { return 0; }\n"


def _status_database(root, *, caller=None, callee=_STATUS_ZERO, variants=False):
    from cpp_memory_tools import compiler

    (root / "a.c").write_text(caller or (_STATUS_DECL + "\n" + _STATUS_CALLER))
    (root / "b.c").write_text(callee)
    rows = []
    for src, obj, flags in [
        ("a.c", "a.o", []),
        ("b.c", "b.o", ["-DVAL=0"] if variants else []),
        *([("b.c", "alt.o", ["-DVAL=-1"])] if variants else []),
    ]:
        rows.append({
            "directory": str(root),
            "file": str(root / src),
            "arguments": [compiler(), *flags, "-c", str(root / src), "-o", str(root / obj)],
        })
    db = root / "compile_commands.json"
    db.write_text(json.dumps(rows))
    return db


def _record_status(db, *, output="app", obj="b.o", shared=False):
    from cpp_memory_tools import compiler
    from zscope.retrieval.link_targets import record_link

    root = db.parent
    args = [compiler(), *(["-shared"] if shared else []), "a.o", obj, "-o", output]
    return record_link(root, db, args, directory=root)


@contextmanager
def _status_index(db):
    from test_single_slot_pool import native_index

    backend, index = native_index(db.parent, db.parent / "a.c", db)
    try:
        yield index
    finally:
        backend.close()


def _status_facts(index, db):
    from zscope.core.candidates.function_facts import FunctionFactSummary, StatusCalleeFacts
    from zscope.retrieval.link_targets import LinkedTargets

    summaries = []
    for ctx in index.get_build_contexts():
        build = ctx["build_context_id"]
        for row in index.get_compilation_facts(build, kinds=("program_function",)):
            owner = row["owner"]
            facts = index.get_function_program_facts(owner["usr"], owner["file"], build_context_id=build)
            assert facts["complete"], facts
            summaries.append(FunctionFactSummary.create(
                analysis_unit_id=owner["usr"], build_context_id=build, usr=owner["usr"],
                function=owner["name"], file_path=owner["file"], source="", program_facts=facts,
            ))
    caller = next(s for s in summaries if s.function == "main")
    linked = LinkedTargets(index)
    provider = StatusCalleeFacts(
        summaries, link_targets=linked.targets, link_diagnostics=linked.diagnostics,
        healthy_builds={s.build_context_id for s in summaries},
    )
    code = "\n".join(f"{n} | {line}" for n, line in enumerate((db.parent / "a.c").read_text().splitlines(), 1))
    generator = RegexCandidateGenerator(
        program_facts_provider=lambda *_: caller.program_facts, callee_facts_provider=provider
    )
    candidates = generator.generate_issues("main", code, caller.file_path)
    return caller, provider, linked, [row for row in candidates if row["rule"] == _STATUS_RULE]


@pytest.mark.parametrize(
    "case,kept,bound",
    [
        ("zero", False, True), ("can_fail", True, True), ("no_receipt", True, False),
        ("weak", True, False), ("shared", True, False), ("static", True, True),
        ("layout", True, True), ("stale", True, False),
    ],
)
def test_status_callee_real_link_boundaries(tmp_path, case, kept, bound):
    caller = None
    callee = _STATUS_ZERO
    if case == "can_fail":
        callee = "int status(int v) { if (v) return -1; return 0; }\n"
    elif case == "weak":
        callee = "__attribute__((weak)) " + callee
    elif case == "static":
        caller = "static int status(int v) { return -1; }\n" + _STATUS_CALLER
        callee = "static " + callee + "int invoke(void) { return status(0); }\n"
    elif case == "layout":
        record = "struct Payload { char tag; int value; };\n"
        caller = record + "int status(struct Payload *);\n" + _STATUS_CALLER.replace("status(1)", "status(0)")
        callee = "#pragma pack(1)\n" + record + "int status(struct Payload *p) { return 0; }\n"
    db = _status_database(tmp_path, caller=caller, callee=callee)
    receipt = None if case == "no_receipt" else _record_status(db, shared=case == "shared")
    with _status_index(db) as index:
        if case == "stale":
            (tmp_path / "app").write_bytes(b"changed after native indexing")
        caller, provider, linked, candidates = _status_facts(index, db)
        if case == "stale":
            assert {d["status"] for d in linked.diagnostics} == {"stale_link_output"}
        elif receipt:
            assert len(linked.targets) == 1, linked.diagnostics
        if case == "weak":
            assert receipt["symbols"]["status"] == "W"
        deps = provider.dependencies(caller)
        assert bool(deps) == bound
        assert not candidates  # The compiled caller has no output/state dependency in any variant.
        evidence = caller.program_facts
        callee = next(e["callee"] for e in evidence["events"] if (e.get("callee") or {}).get("name") == "status")
        detector = RegexCandidateGenerator(callee_facts_provider=provider)
        detector.program_facts = evidence
        assert detector._callee_always_returns_zero(callee["usr"], call_callee=callee) is (not kept)
        if case == "static":
            assert set(deps) == {"c:a.c@F@status"}
            assert not provider(caller.build_context_id, "c:b.c@F@status")
            assert not provider.used_target_ids(caller)
        elif bound:
            dep = deps["c:@F@status"]
            resolved = provider.resolve(caller.build_context_id, "c:@F@status")
            assert dep == {
                "scope": "observed_link_group", "build_context_id": resolved.callee_build_context_id,
                "fact_digest": resolved.summary.fact_digest, "target_ids": [receipt["target_id"]],
                "symbol": "status",
            }
            assert resolved.callee_build_context_id != caller.build_context_id
            assert "status_callee_link" not in resolved.summary.program_facts


def test_status_callee_multiple_real_executables(tmp_path):
    # The preprocessor selects a literal-return body. A return expression containing a macro
    # is deliberately outside the zero proof in either variant.
    db = _status_database(
        tmp_path, variants=True,
        callee="#if VAL == 0\n" + _STATUS_ZERO + "#else\nint status(int v) { return -1; }\n#endif\n",
    )
    first = _record_status(db)
    with _status_index(db) as index:
        caller, lookup, linked, issues = _status_facts(index, db)
        assert len(index.get_build_contexts(str(tmp_path / "b.c"))) == 2
        assert len(linked.targets) == 1 and not issues
        assert lookup.used_target_ids(caller) == {first["target_id"]}

    second = _record_status(db, output="app2")
    with _status_index(db) as index:
        caller, lookup, linked, issues = _status_facts(index, db)
        assert len(linked.targets) == 2, linked.diagnostics
        assert not issues
        ids = {first["target_id"], second["target_id"]}
        assert lookup.dependencies(caller)["c:@F@status"]["target_ids"] == sorted(ids)
        assert lookup.used_target_ids(caller) == ids

    _record_status(db, output="app2", obj="alt.o")
    with _status_index(db) as index:
        caller, lookup, linked, issues = _status_facts(index, db)
        assert len(linked.targets) == 2, linked.diagnostics
        assert not issues
        assert not lookup.dependencies(caller)
        assert not lookup.used_target_ids(caller)

        # Suspend the second receipt until after the proof has been prepared. The
        # original app and all its inputs remain current throughout the check.
        from zscope.orchestration.parallel_analyzer import _stale_status_callee_callers
        from pathlib import Path

        other = next(t for t in linked.targets if t["receipt"]["output"].endswith("/app2"))
        path = Path(other["path"])
        staged = path.with_suffix(".staged")
        path.rename(staged)
        caller, lookup, initial, issues = _status_facts(index, db)
        assert not issues
        ids = lookup.used_target_ids(caller)
        assert ids == {first["target_id"]}
        staged.rename(path)
        assert initial.current_many(ids)
        groups = [
            {"target_id": t["receipt"]["target_id"], "members": list(t["members"])}
            for t in initial.targets
        ]
        assert _stale_status_callee_callers(
            initial, {caller.build_context_id: ids}, set(), groups
        ) == {caller.build_context_id}


def _scan_status_cache(db):
    from test_instance_analysis import _native_config, _semantic_stub
    from zscope.config.function_entry import FunctionEntry
    from zscope.orchestration.entry_instances import plan_entry_instances
    from zscope.orchestration.parallel_analyzer import ParallelAnalyzer

    config = _native_config(db.parent, db)
    config.rules.enabled_ids = [_STATUS_RULE]
    with _status_index(db) as index:
        plan = plan_entry_instances(index, [FunctionEntry("main", file_path="a.c")])
        parallel = ParallelAnalyzer(config, code_index=index, semantic_result=_semantic_stub())
        try:
            batch = parallel.open_instance_batch(plan)
            try:
                state = parallel._fast_static_scan_state
                records = parallel._candidate_ledger.lifecycle_snapshot(include_triage=True)["records"]
                return state, records
            finally:
                parallel.abandon_instance_batch(batch)
        finally:
            parallel.close()


def test_status_callee_disk_cache_and_publish_barrier(tmp_path, monkeypatch):
    from zscope.retrieval.link_targets import LinkedTargets

    db = _status_database(tmp_path)

    def scan():
        state, records = _scan_status_cache(db)
        assert state["activated"] and not state["failures"], state["failures"]
        rows = {r["function"]: r for r in state["analysis_units"] if r.get("usr")}
        assert len(rows) == 3
        assert rows["main"]["candidate_count"] == 0
        assert not state["rule_execution"]["emitted_by_rule"].get(_STATUS_RULE)
        assert not any(r["build_context_id"] == rows["main"]["build_context_id"] for r in records)
        return rows

    _record_status(db)
    assert scan()["main"]["execution_status"] == "executed"
    assert scan()["main"]["execution_status"] == "cache_reused"

    (tmp_path / "b.c").write_text("int status(int v) { return -1; }\n")
    _record_status(db)
    negative = scan()
    assert negative["main"]["execution_status"] == "executed"
    assert negative["unrelated"]["execution_status"] == "cache_reused"
    assert scan()["main"]["execution_status"] == "cache_reused"

    # Change only the linked output after the hot local function has been read.
    original = LinkedTargets.current_many

    def stale_at_publish(linked, ids):
        (tmp_path / "app").write_bytes(b"mid-pass relink")
        return original(linked, ids)

    with monkeypatch.context() as patch:
        patch.setattr(LinkedTargets, "current_many", stale_at_publish)
        state, records = _scan_status_cache(db)
    caller_build = negative["main"]["build_context_id"]
    assert state["cache"]["local_hot_hits"] == 3
    assert {"build_context_id": caller_build, "reason": "stale_status_callee_link_target"} in state["failures"]
    assert caller_build not in state["completed_build_contexts"]
    assert not any(r["build_context_id"] == caller_build for r in records)

    (tmp_path / "b.c").write_text("int status(int v) { if (v) return 0; return 0; }\n")
    _record_status(db)
    restored = scan()
    assert restored["main"]["execution_status"] == "executed"
    assert restored["unrelated"]["execution_status"] == "cache_reused"


def test_status_callee_member_failure_revokes_only_dependent_callers():
    from types import SimpleNamespace
    from zscope.orchestration.parallel_analyzer import _stale_status_callee_callers

    groups = [
        {"target_id": "one", "members": ["a", "b"]},
        {"target_id": "two", "members": ["b", "c"]},
        {"target_id": "other", "members": ["d", "e"]},
    ]
    used = {"a": {"one"}, "b": {"two"}, "d": {"other"}}
    current = SimpleNamespace(current_many=lambda ids: True)
    current.refresh_if_receipts_changed = lambda: current
    assert _stale_status_callee_callers(current, used, {"c"}, groups) == {"a", "b"}
    stale = SimpleNamespace(current_many=lambda ids: "two" not in ids)
    stale.refresh_if_receipts_changed = lambda: stale
    assert _stale_status_callee_callers(stale, used, set(), groups) == {"a", "b"}

    def unavailable():
        raise OSError("link inventory unavailable")

    current.refresh_if_receipts_changed = unavailable
    assert _stale_status_callee_callers(current, used, set(), groups) == set(used)


@pytest.mark.parametrize("problem", [
    "gap_owner", "second_gap_owner", "duplicate_owner", "ambiguous_same_tu",
    "unhealthy_member", "invalid_other_receipt", "second_symbol", "missing_symbol_table",
    "indirect_output", "indirect_object", "static_usr", "overload_usr", "missing_target",
])
def test_status_link_needs_unique_healthy_definition_and_strong_symbol(problem):
    from dataclasses import replace
    from zscope.core.candidates.function_facts import FunctionFactSummary, StatusCalleeFacts

    usr = {"static_usr": "c:unit.c@F@status", "overload_usr": "c:@F@status#I#"}.get(
        problem, "c:@F@status"
    )
    summary = FunctionFactSummary.create(
        analysis_unit_id="def", build_context_id="b", usr=usr, function="status",
        file_path="b.c", source="", program_facts={"build_context_id": "b"},
    )
    definitions = [summary]
    receipt = {"arguments": ["clang"], "symbols": {"status": "T"}, "target_id": "app"}
    members = {"a": {"symbols": {}}, "b": {"symbols": {"status": "T"}}, "c": {"symbols": {}}}
    diagnostics = [{"status": "current"}]
    gaps = {}
    healthy = set(members)
    if problem == "gap_owner":
        gaps["b"] = {usr}
    elif problem == "second_gap_owner":
        gaps["c"] = {usr}
    elif problem == "duplicate_owner":
        definitions.append(summary)
    elif problem == "ambiguous_same_tu":
        local = replace(summary, build_context_id="a")
        definitions.extend([local, local])
    elif problem == "unhealthy_member":
        healthy.remove("c")
    elif problem == "invalid_other_receipt":
        diagnostics.append({"status": "invalid_link_receipt"})
    elif problem == "second_symbol":
        members["c"]["symbols"]["status"] = "t"
    elif problem == "missing_symbol_table":
        del members["c"]["symbols"]
    elif problem == "indirect_output":
        receipt["symbols"]["status"] = "I"
    elif problem == "indirect_object":
        members["b"]["symbols"]["status"] = "i"
    elif problem == "missing_target":
        del receipt["target_id"]
    lookup = StatusCalleeFacts(
        definitions, link_targets=[{"receipt": receipt, "members": members}],
        link_diagnostics=diagnostics, healthy_builds=healthy, gap_usrs_by_build=gaps,
    )
    assert lookup.resolve("a", usr) is None
    assert not lookup("a", usr)


def test_consumer_api_pattern_does_not_split_backslash_escape_sequences():
    import re
    from zscope.core.candidates.regex import _consumer_api_pattern
    from zscope.semantics.models import LocalPatternSemantics

    semantics = LocalPatternSemantics()
    semantics.contracts.shadowed_symbols.update({"s", "b", "bind"})

    # `\b` + `ind` must NOT match builtin `bind` across the backslash boundary.
    pat_bind = _consumer_api_pattern(
        r"\bind\s*=\s*strchr\s*\(", semantics, True, expand_slots=False
    )
    compiled = re.compile(pat_bind)
    assert compiled is not None
    assert r"\(?!" not in pat_bind
    assert r"\bind\s*=\s*" in pat_bind

    # Real `\bbind\s*\(` after `\b` still matches and is gated by shadowed_symbols.
    pat_real_bind = _consumer_api_pattern(
        r"\bbind\s*\(", semantics, True, expand_slots=False
    )
    assert re.compile(pat_real_bind) is not None
    assert "(?!)" in pat_real_bind

    # Single-letter shadowed symbol `s` must NOT rewrite `\s` inside regex escapes.
    pat_ws = _consumer_api_pattern(r"\bfoo\s*=\s*strchr\s*\(", semantics, True, expand_slots=False)
    assert re.compile(pat_ws) is not None
    assert r"\s*" in pat_ws


def test_consumer_pattern_cache_rechecks_build_and_same_size_contract_replacement():
    import re

    from zscope.core.candidates.regex import _consumer_api_pattern
    from zscope.semantics.build_scope import bind_build_scope
    from zscope.semantics.contracts import ApiContract, ObjectBinding, SymbolIdentity
    from zscope.semantics.models import LocalPatternSemantics

    semantics = LocalPatternSemantics()
    contract = ApiContract(
        SymbolIdentity("free", build_context_id="build-a"), "deallocator", ObjectBinding("parameter", 0)
    )
    semantics.contracts.add(contract)

    def allows_free():
        regex = _consumer_api_pattern(r"\bfree\s*\(", semantics, True, expand_slots=False)
        return bool(re.search(regex, "free("))

    with bind_build_scope({"build_context_id": "build-a"}):
        assert allows_free()
    with bind_build_scope({"build_context_id": "build-b"}):
        assert not allows_free()
    with bind_build_scope({"build_context_id": "build-a"}):
        assert allows_free()
        semantics.contracts.contracts[0] = ApiContract(
            SymbolIdentity("other_free", build_context_id="build-a"), contract.role, contract.carrier
        )
        assert not allows_free()
