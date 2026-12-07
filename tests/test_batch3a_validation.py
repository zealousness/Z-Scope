"""Compiled evidence and real policy boundaries for targeted validation."""
from __future__ import annotations

import json
import subprocess
from types import SimpleNamespace

import pytest

from test_validation_claims import _Config, _issue, _verified
from test_validation_runner import _runner, _validator_v3_result
from zscope.core.validation.evidence_completion import EvidenceCompletionQueue
from zscope.core.validation.indexed_evidence import indexed_facts
from zscope.core.validation.pipeline import ValidationPipeline
from zscope.core.validation.runner import _PreparedValidation
from zscope.rules.validation_obligations import attach_obligation_binding

SOURCE = """#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#define FORWARD va_list args; va_start(args, fmt); vfprintf(stderr, fmt, args); va_end(args)
static void literal(const char *fmt, ...) { FORWARD; }
void external(const char *fmt, ...) { FORWARD; }
static void variable(const char *fmt, ...) { FORWARD; }
static void indirect(const char *fmt, ...) { FORWARD; }
void (*hook)(const char *, ...) = indirect;
void invoke(const char *s) {
    literal("constant");
    external("constant");
    variable(s);
}
static int shared, protected, signaled;
static void handler(int number) { signaled = number; }
void setup_signal(void) { signal(SIGUSR1, handler); }
static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static void *observe(void *unused) {
    return (void *)(long)shared;
}
void publish(void) {
    pthread_t tid;
    pthread_create(&tid, NULL, observe, NULL);
    shared = 3;
    pthread_join(tid, NULL);
}
void protected_writer(void) {
    pthread_mutex_lock(&mutex);
    protected = 4;
    pthread_mutex_unlock(&mutex);
}
int protected_reader(void) {
    pthread_mutex_lock(&mutex);
    int result = protected;
    pthread_mutex_unlock(&mutex);
    return result;
}
static int negotiate(int declared, int detected, int strict) {
    if (declared != detected && !strict) return 0;
    return declared == detected ? 0 : -1;
}
int session(void) { return negotiate(1, 2, 0); }
static int allocate(char **buf, size_t n) {
    *buf = malloc(n);
    if (!*buf) return -1;
    return 0;
}
int open_buffer(char **out) { return allocate(out, 8); }
struct node { struct node *next; };
static struct node *borrowed, *private_head;
extern struct node *opaque_head;
void prepare_heads(void) {
    pthread_mutex_lock(&mutex);
    borrowed = calloc(1, sizeof(struct node));
    private_head = calloc(1, sizeof(struct node));
    pthread_mutex_unlock(&mutex);
}
struct node *borrow(void) { return borrowed; }
"""
for _slot in ("borrowed", "private_head", "opaque_head"):
    SOURCE += f"""void unlink_{_slot}(void) {{
    pthread_mutex_lock(&mutex);
    struct node *node = {_slot};
    if (!node) {{ pthread_mutex_unlock(&mutex); return; }}
    {_slot} = node->next;
    pthread_mutex_unlock(&mutex);
    free(node);
}}
"""


SOURCE += """struct registry { struct node *head; };
static struct registry owned;
void cleanup_locked(int repeat) {
    pthread_mutex_lock(&mutex);
    struct node *old = owned.head;
    owned.head = old->next;
    free(old);
    pthread_mutex_unlock(&mutex);
}
void unreachable_cleanup(void) {
    if (0) free(owned.head);
}
void cyclic_cleanup(int repeat) {
    while (repeat--) {
        free(owned.head);
        pthread_mutex_unlock(&mutex);
    }
}
"""

# Together with observe() and publish(), the compiler sees exactly 64 accesses.
for n in range(62):
    SOURCE += f"static void *reader_{n}(void *unused) {{ return (void *)(long)shared; }}\n"
    SOURCE += f"void launch_{n}(pthread_t *ids) {{\n"
    SOURCE += "".join(f"    pthread_create(&ids[{i}], NULL, reader_{n}, NULL);\n" for i in range(8))
    SOURCE += "}\n"


@pytest.fixture(scope="module")
def compiled(tmp_path_factory):
    from cpp_memory_tools import compiler
    from test_single_slot_pool import native_index

    root = tmp_path_factory.mktemp("indexed")
    source = root / "unit.c"
    # Expand this fixture shorthand so each forwarding sink has its own compiler location.
    source.write_text(SOURCE.replace(" { FORWARD; }", " {\n  va_list args;\n  va_start(args, fmt);\n  vfprintf(stderr, fmt, args);\n  va_end(args);\n}"))
    subprocess.run([compiler(), "-c", str(source), "-o", str(root / "unit.o")], check=True)
    database = root / "compile_commands.json"
    database.write_text(json.dumps([dict(directory=str(root), file=str(source),
                                         arguments=[compiler(), "-c", str(source)])]))
    backend, index = native_index(root, source, database)
    try:
        yield index, source
    finally:
        backend.close()


def candidate(compiled, function, anchor, rule, category):
    from zscope.config.function_entry import FunctionEntry
    from zscope.orchestration.entry_instances import plan_entry_instances
    from zscope.retrieval.instance_index import InstanceScope, ScopedCodeIndex

    index, source = compiled
    plan = plan_entry_instances(index, [FunctionEntry(function, file_path=source.name)])
    scope = InstanceScope.from_entry_instance(plan.instances[0])
    line = next(i for i, s in enumerate(source.read_text().splitlines(), 1) if anchor in s)
    issue = _issue()
    issue.update(function=function, function_usr=scope.usr, file=str(source), line=line,
                 location=f"{source}:{line}", build_context_id=scope.build_context_id,
                 rule=rule, rule_id=rule, category=category, defect_class=category, validation_mode="balanced")
    scoped = ScopedCodeIndex(index, scope)
    facts = scoped.get_function_program_facts(function, str(source))
    source_hash = facts["build_context"]["dependencies"][str(source)]
    statement = source.read_text().splitlines()[line - 1].strip()
    issue.update(source=statement, sink=statement)
    issue["decision_fact_slice"]["dependency_code_hashes"] = [source_hash]
    for fact in issue["decision_fact_slice"]["facts"]:
        fact.update(location={"file": str(source), "line": line}, expression=statement,
                    function_usr=scope.usr, dependency_code_hash=source_hash)
    attach_obligation_binding(issue)
    return issue, ScopedCodeIndex(index, scope)


@pytest.mark.parametrize("function,safe", [("literal", True), ("external", False), ("variable", False), ("indirect", False)])
def test_format_forwarding_uses_every_compiled_reference(compiled, function, safe):
    from test_clang_ast_cfg_candidates import configured_test_semantics
    from zscope.core.candidates.adapters import clang_native_matcher_candidates_from_program_facts
    from zscope.core.candidates.clang_ast_cfg import ClangAstCfgCandidateGenerator
    from zscope.core.candidates.regex import RegexCandidateGenerator

    index, source = compiled
    facts = index.get_function_program_facts(function, str(source))
    impl = index.get_function_impl(function, file_path=str(source), include_context=False)
    sem = configured_test_semantics()
    for generator, rule in [(ClangAstCfgCandidateGenerator, "clang_cfg_nonliteral_format_string"),
                            (RegexCandidateGenerator, "nonliteral_format_string")]:
        gen = generator(sem, program_facts_provider=lambda *_: facts)
        hits = gen.generate_issues(function, impl["code"], str(source))
        assert any(i["rule"] == rule for i in hits) is not safe
    hits = clang_native_matcher_candidates_from_program_facts(function, str(source), facts, sem)
    assert any(i["rule"] == "clang_ast_format_string_control" for i in hits) is not safe


@pytest.mark.parametrize("with_cfg", [False, True])
def test_format_mirrors_share_one_compiled_operand(compiled, with_cfg):
    from zscope.core.validation.indexed_evidence import format_call_site
    from zscope.core.validation.runner import _fast_mirror_partners

    _, source = compiled
    issue, index = candidate(compiled, "external", "void external",
                             "nonliteral_format_string", "format_string")
    lines = source.read_text().splitlines()
    line = next(n for n in range(issue["line"], len(lines)) if "vfprintf" in lines[n - 1])
    entries = [("nonliteral_format_string", "regex_local_rule"),
               ("clang_ast_format_string_control", "clang_native_fact")]
    if with_cfg:
        entries.append(("clang_cfg_nonliteral_format_string", "clang_ast_cfg"))
    items = []
    for i, (rule, engine) in enumerate(entries):
        row = dict(issue, candidate_uid=str(i), rule=rule, rule_id=rule, line=line,
                   location=f"{source}:{line}", source="fmt", candidate_source=engine, evidence_pack={})
        row["format_call_site"] = format_call_site(row, index)
        assert row["format_call_site"]
        items.append(_PreparedValidation(i, row, "external", "", {}))
    assert len(next(iter(_fast_mirror_partners(items).values()))) == len(items) - 1
    items[0].raw_issue["format_call_site"] = format_call_site(dict(row, source="args"), index)
    assert all(items[0] not in group for group in _fast_mirror_partners(items).values())


def test_cross_function_conflict_closes_current_obligation(compiled):
    rule = "clang_cfg_unsynchronized_shared_flag_or_counter"
    issue, index = candidate(compiled, "publish", "shared = 3", rule, "unsynchronized_shared_state")
    rows = indexed_facts(issue, index, "lockset")
    assert len(rows) == 1 and rows[0]["unordered_conflict"]
    issue.update(missing_fact_kinds=["happens_before", "lockset"])
    EvidenceCompletionQueue.bind_indexed_facts(issue, rows)
    assert issue["missing_fact_kinds"] == []
    runner = _runner(None, code_index=index, scan=SimpleNamespace(depth="balanced"))
    runner._validator_input(issue, "", {}, validation_pass="evidence_recheck", evidence_delta={"facts": rows})
    verified = {**_verified(), "pass": "evidence_recheck", "evidence_refs": [rows[0]["fact_uid"]]}
    outcome = runner.validation_pipeline.apply_validator_result(issue, verified, verdict="verified",
                                                                score_data={"final_score": 0.1})
    assert outcome.report_bucket == "issues", issue.get("validator_claim_replay")


@pytest.mark.parametrize("slot,closed,witness", [
    ("borrowed", True, True), ("private_head", True, False), ("opaque_head", False, False),
])
def test_unlink_requires_reader_of_the_removed_object(compiled, slot, closed, witness):
    issue, index = candidate(compiled, "unlink_" + slot, slot + " = node->next",
                             "clang_cfg_registry_unlink_free_after_unlock", "race")
    rows = indexed_facts(issue, index, "lockset")
    assert len(rows) == 1 and rows[0]["complete"] is closed
    assert rows[0]["borrow_witness"] is witness
    issue["object_access_evidence"] = [{**rows[0], "candidate_uid": issue["candidate_uid"]}]
    EvidenceCompletionQueue.bind_indexed_facts(issue, rows)
    _runner(None, code_index=index)._validator_input(issue, "", {}, evidence_delta={"facts": rows})
    result = {**_verified(), "evidence_refs": [rows[0]["fact_uid"]]}
    ValidationPipeline(_Config()).apply_validator_result(issue, result, verdict="verified",
                                                         score_data={"final_score": 1.0})
    assert (issue["candidate_disposition"] == "confirmed") is witness, issue.get("validator_claim_replay", {}).get("failures")


def test_exact_signal_registration(compiled):
    issue, index = candidate(compiled, "handler", "signaled = number",
                             "clang_cfg_unsynchronized_shared_flag_or_counter", "unsynchronized_shared_state")
    rows = indexed_facts(issue, index, "lockset")
    registrations = [reg for row in rows for site in row["key_sites"] for reg in site.get("registrations", ())]
    assert [(reg["api"], reg["owner"]) for reg in registrations] == [("signal", "setup_signal")]


def test_scoped_read_cache_and_copy_isolation(compiled, monkeypatch):
    backend, source = compiled
    issue, index = candidate(compiled, "protected_writer", "protected = 4",
                             "clang_cfg_unsynchronized_shared_flag_or_counter", "unsynchronized_shared_state")
    original = backend.get_function_program_facts
    calls = []

    def tracked(*args, **kwargs):
        calls.append(args)
        return original(*args, **kwargs)

    monkeypatch.setattr(backend, "get_function_program_facts", tracked)
    for _ in range(3):
        facts = index.get_function_program_facts("protected_writer", str(source))
        assert facts["functions"] and facts["build_context_id"] == issue["build_context_id"]
        facts["functions"].clear()
    assert len(calls) == 1
    assert not index.get_function_program_facts("protected_writer", str(source), build_context_id="other")["complete"]


def test_all_accessors_counter_requires_same_object_and_lock(compiled):
    from test_autonomous_validation import case
    from zscope.core.validation.claims import replay_semantic_counter_claim

    issue, index = candidate(compiled, "protected_writer", "protected = 4",
                             "clang_cfg_unsynchronized_shared_flag_or_counter", "unsynchronized_shared_state")
    historical, data = case()
    issue.update({k: v for k, v in historical.items() if k.startswith("v3_")})
    issue["source_identity"] = "base-object"
    issue["validator_evidence_ref_catalog"] = historical["validator_evidence_ref_catalog"]
    issue["v3_investigation_facts"][0]["build_context_id"] = issue["build_context_id"]
    issue["v3_investigation_facts"][0]["claim_scope"] = "all_accessors"
    issue["corpus_complete"] = True
    assert not replay_semantic_counter_claim(issue, data).accepted
    rows = indexed_facts(issue, index, "lockset")
    assert rows and rows[0]["same_lock_covers_all_accesses"]
    issue["object_access_evidence"] = [{**rows[0], "candidate_uid": issue["candidate_uid"]}]
    EvidenceCompletionQueue.bind_indexed_facts(issue, rows)
    ref = rows[0]["fact_uid"]
    issue["validator_evidence_ref_catalog"][ref] = {"kind": "evidence_delta_fact", "summary": rows[0]}
    data["evidence_refs"].append(ref)
    assert replay_semantic_counter_claim(issue, data).accepted


@pytest.mark.parametrize("depth,verdict,enters", [
    ("balanced", "verified", True), ("balanced", "rejected", True), ("fast", "verified", False),
    ("deep", "verified", True), ("deep", "rejected", True),
])
def test_indexed_recheck_respects_depth_and_policy(compiled, depth, verdict, enters):
    from test_validation_runner import FakeValidatorAgent
    from zscope.agents.base import AgentResponse

    rule = "protocol_mismatch_accepted_under_non_strict_auth"
    issue, index = candidate(compiled, "negotiate", "if (declared != detected", rule, "protocol_mixup")
    issue.update(impact_level="critical", validator_pre_llm_fact_resolution_done=True,
                 validator_pre_llm_fact_resolution={"statuses": [{"fact_kind": "caller_contract", "status": "unsupported"}]})
    attach_obligation_binding(issue)
    runner = _runner(None, code_index=index, scan=SimpleNamespace(depth=depth))
    item = _PreparedValidation(0, issue, "negotiate", "", {}, allow_v3=depth != "fast")
    rows = indexed_facts(issue, index, "caller_contract")
    assert rows
    prior = {**_validator_v3_result(missing_fact_request={"fact_kind": "caller_contract"}),
             "candidate_uid": issue["candidate_uid"], "validation_cluster_uid": issue["validation_cluster_uid"]}
    result = {**_verified(), "pass": "evidence_recheck", "verdict": verdict, "evidence_refs": [rows[0]["fact_uid"]]}
    class RecordingAgent(FakeValidatorAgent):
        def investigate(self, input_data, **kwargs):
            self.inputs.append(input_data)
            return AgentResponse(success=True, data={**prior, "pass": "investigation_synthesis"})

    agent = RecordingAgent([AgentResponse(success=True, data=result)])
    totals = {}
    revised = runner._run_v3_evidence_recheck(item, agent, prior, totals)
    assert totals.get("validator_evidence_recheck_count", 0) == int(enters)
    assert bool(agent.inputs) is enters
    if enters:
        assert revised["verdict"] == ("verified" if verdict == "verified" else "uncertain")
        assert runner._model_result_requires_review(item, revised) is (verdict != "verified")
        assert len(agent.inputs) == 1 and issue["validator_pass_history"][-1]["pass"] == "evidence_recheck"
        runner._run_v3_targeted_investigation(item, agent, revised, totals)
        if verdict == "rejected":
            assert len(agent.inputs) == 2
            forwarded = agent.inputs[-1]["evidence_slice"]["evidence_delta"]["facts"]
            assert [f["fact_uid"] for f in forwarded] == [f["fact_uid"] for f in rows]
            assert any(h.get("next_transition") == "V2->V3" for h in issue["validator_pass_history"])
        else:
            assert len(agent.inputs) == 1
        issue.pop("validator_indexed_delta")
        calls = len(agent.inputs)
        runner._run_v3_evidence_recheck(item, agent, prior, {})
        assert len(agent.inputs) == calls  # Every provider UID is already in the slice.



def test_v2_terminal_history_and_funnel_through_queue(compiled):
    from test_validation_runner import _state
    from zscope.agents.base import AgentResponse
    from zscope.benchmarking.protocol import candidate_funnel
    from zscope.common.validator_protocol import parse_validator_result_v3
    from zscope.framework.llm_usage import LLMUsageAttribution, ScanTokenUsageLedger

    issue, index = candidate(compiled, "negotiate", "if (declared != detected",
                             "protocol_mismatch_accepted_under_non_strict_auth", "protocol_mixup")
    issue.update(entry_function="session", confidence=1.0, rule_confidence=1.0,
                 security_obligation={"obligation_uid": issue["candidate_uid"], "subject_uid": issue["function_usr"]})
    passes = []
    ledger = ScanTokenUsageLedger(depth="balanced")

    class ScriptedTerminal:
        def run(self, request):
            sl = request["evidence_slice"]
            mode = sl["validation_pass"]
            passes.append(mode)
            data = {**_verified(), "pass": mode, "positive_evidence": [], "negative_evidence": [],
                    "reasoning": "需要调用者的协议和模式才能判断此分支是否可达。"}
            if mode == "initial":
                assert "caller_contract" in sl["allowed_missing_fact_kinds"]
                data.update(verdict="uncertain", stop_reason="missing_fact", evidence_refs=[],
                            missing_fact_request={"fact_kind": "caller_contract", "reason": "核对调用者传入的模式。"})
            else:
                facts = sl["evidence_delta"]["facts"]
                data.update(evidence_refs=[facts[0]["fact_uid"]], positive_evidence=["调用点传入 1、2、0。"],
                            reasoning="调用者传入不同协议并关闭严格检查，可以走到返回成功的分支。")
            parsed = parse_validator_result_v3(data, candidate_uid=issue["candidate_uid"],
                                               validation_cluster_uid=issue["validation_cluster_uid"],
                                               expected_pass=mode, allowed_evidence_refs=sl["evidence_ref_catalog"])
            assert parsed is not None
            prompt, completion = (11, 3) if mode == "initial" else (17, 5)
            ticket = ledger.reserve(prompt, completion, attribution=LLMUsageAttribution(
                agent="validator_agent", stage="validation", call_kind=mode))
            ledger.settle(ticket, prompt_tokens=prompt, completion_tokens=completion, provider_reported=True)
            return AgentResponse(success=True, data=parsed.to_dict(), metadata={
                "cumulative_prompt_tokens": prompt, "cumulative_completion_tokens": completion,
                "cumulative_total_tokens": prompt + completion})

    state = _state(issue)
    runner = _runner(ScriptedTerminal(), code_index=index, scan=SimpleNamespace(depth="balanced"))
    runner.run(state)
    assert passes == ["initial", "evidence_recheck"], (passes, issue.get("promotion_review_reason"))
    assert state["validation_queue_drained"] and issue["candidate_disposition"] == "confirmed"
    assert ledger.snapshot()["conservation_passed"]
    assert state["total_cumulative_total_tokens"] == ledger.snapshot()["consumed_tokens"] == 36
    assert issue["provider_validation_cost"]["tokens"] == 22
    stages = issue["validator_pass_history"]
    assert [(s.get("transition"), s.get("next_transition")) for s in stages if s.get("pass") == "evidence_recheck"] == [
        ("V1->V2", "V2->terminal:confirmed")]
    funnel = candidate_funnel({"candidate_terminal_states": [issue], "issues": [issue]})
    assert funnel["stages"]["v2_evidence_recheck"]["count"] == 1


def test_strict_v2_rejection_requires_compiled_local_refutation(compiled):
    from test_validation_claims import _rejected
    from test_validation_runner import FakeValidatorAgent
    from zscope.agents.base import AgentResponse
    from zscope.core.validation.claims import local_counterfact_ref, local_obligation_counterfact

    _, source = compiled
    issue, index = candidate(compiled, "allocate", "if (!*buf)", "clang_cfg_allocation_result_used_without_null_check", "unchecked_allocation")
    assign = next(i for i, line in enumerate(source.read_text().splitlines(), 1) if "*buf = malloc" in line)
    issue.update(evidence_pack={"ast_cfg": {"events": [
        {"kind": "allocation_result", "variable": "buf", "line": assign, "expression": "*buf = malloc(n);"},
        {"kind": "unchecked_allocation_use", "variable": "buf", "line": issue["line"]},
    ]}})
    witness = local_obligation_counterfact(issue, index)
    assert witness
    rows = indexed_facts(issue, index, "caller_contract")
    result = {**_rejected(), "pass": "evidence_recheck", "blocking_negative_evidence": True,
              "evidence_refs": [local_counterfact_ref(witness), rows[0]["fact_uid"]]}
    agent = FakeValidatorAgent([AgentResponse(success=True, data=result)])
    runner = _runner(agent, code_index=index, scan=SimpleNamespace(depth="balanced"))
    item = _PreparedValidation(0, issue, "allocate", "", {}, allow_v3=True)
    prior = {**_verified(), "verdict": "uncertain", "missing_fact_request": {"fact_kind": "caller_contract"}}
    revised = runner._run_v3_evidence_recheck(item, agent, prior, {})
    assert revised["verdict"] == "rejected"
    runner.validation_pipeline.apply_validator_result(issue, revised, verdict="rejected", score_data={"final_score": 0})
    assert issue["candidate_disposition"] == "rejected_with_evidence"


@pytest.mark.parametrize("first,second,source_line,build,family,merge", [
    ("item", "item", 9, "a", "resource_lifecycle", True),
    ("node->left", "node->right", 9, "a", "resource_lifecycle", False),
    ("table", "table->children", 9, "a", "resource_lifecycle", False),
    ("p1", "p2", 9, "a", "resource_lifecycle", False),
    ("", "", 9, "a", "resource_lifecycle", False),
    ("resource", "resource", 9, "a", "resource_lifecycle", False),
    ("item", "item", 0, "a", "resource_lifecycle", False),
    ("item", "item", 10, "a", "resource_lifecycle", False),
    ("item", "item", 9, "b", "resource_lifecycle", False),
    ("item", "item", 9, "", "resource_lifecycle", False),
    ("item", "item", 9, "a", "temporal_memory", False),
])
def test_cross_exit_projection(first, second, source_line, build, family, merge):
    from test_fast_precision_optimization import finding
    from zscope.reporting.issue_aggregation import project_issue_aggregation

    a = dict(finding("one", first, 20, source=9), build_context_id="a", obligation_mechanism_family=family)
    b = dict(finding("two", second, 50, source=source_line), build_context_id=build, obligation_mechanism_family=family)
    projection = project_issue_aggregation([a, b])
    assert projection.aggregation_alias_count == int(merge)
    if merge:
        primary = next(v for v in projection.items if v["candidate_disposition"] == "confirmed")
        assert {a["line"] for a in primary["aggregation_exit_sites"]} == {20, 50}


def test_cross_exit_keeps_distinct_overloads():
    from test_fast_precision_optimization import finding
    from zscope.reporting.issue_aggregation import project_issue_aggregation

    a = dict(finding("a", "item", 20, source=9), build_context_id="one",
             function_usr="overload-A", obligation_mechanism_family="resource_lifecycle")
    b = dict(finding("b", "item", 50, source=9), build_context_id="one",
             function_usr="overload-B", obligation_mechanism_family="resource_lifecycle")
    assert project_issue_aggregation([a, b]).aggregation_alias_count == 0


def test_64_accesses_fit_both_real_validator_passes(compiled, record_property):
    from zscope.agents.base import AgentResponse
    from zscope.common.validator_protocol import current_input_fact_records

    issue, index = candidate(compiled, "publish", "shared = 3",
                             "clang_cfg_unsynchronized_shared_flag_or_counter", "unsynchronized_shared_state")
    rows = indexed_facts(issue, index, "lockset")
    assert len(rows) == 1
    row = rows[0]
    issue["object_access_evidence"] = [dict(row, candidate_uid=issue["candidate_uid"])]
    item = _PreparedValidation(0, issue, "publish", "shared = 3;", {}, allow_v3=True)
    runner = _runner(None, code_index=index, scan=SimpleNamespace(depth="balanced"))
    slices = []

    class Capture:
        def run(self, request):
            slices.append(request["evidence_slice"])
            return AgentResponse(success=True, data={**_verified(), "pass": "evidence_recheck",
                                                      "verdict": "uncertain", "stop_reason": "no_evidence_gain"})

        def investigate(self, request, **kwargs):
            slices.append(request["evidence_slice"])
            return AgentResponse(success=True, data={**_verified(), "pass": "investigation_synthesis",
                                                      "verdict": "uncertain", "stop_reason": "no_evidence_gain"})

    agent = Capture()
    prior = {**_verified(), "verdict": "uncertain", "stop_reason": "missing_fact",
             "missing_fact_request": {"fact_kind": "lockset", "reason": "核对同一对象的锁集合。"}}
    v2 = runner._run_v3_evidence_recheck(item, agent, prior, {})
    runner._run_v3_targeted_investigation(item, agent, v2, {})
    assert [sl["validation_pass"] for sl in slices] == ["evidence_recheck", "investigation_synthesis"]
    for sl in slices:
        uid = row["fact_uid"]
        record_property(sl["validation_pass"] + "_estimated_tokens", sl["slice_estimated_tokens"])
        assert sl["slice_estimated_tokens"] <= 12_000
        assert sl["decision_critical_omissions"] == []
        fact, = [f for f in sl["decision_facts"]["facts"] if f.get("fact_uid") == uid]
        assert fact["site_count"] == fact["distinct_owner_count"] == 64
        assert (fact["writer_count"], fact["reader_count"]) == (1, 63)
        assert fact["unordered_conflict"] and fact["closes_race_obligation"]
        assert not fact["same_lock_covers_all_accesses"] and not fact["borrow_witness"]
        assert len(fact["key_sites"]) <= 8
        assert {"publish", "observe"} <= {site["owner"] for site in fact["key_sites"]}
        assert "sites" not in fact
        assert json.dumps(sl).count('"key_sites"') == 1
        assert sl["evidence_delta"]["facts"] == [{"fact_uid": uid, "fact_kind": fact["fact_kind"]}]
        assert uid in current_input_fact_records(sl["evidence_ref_catalog"], sl["decision_facts"],
                                                 issue["build_context_id"])


def test_legacy_indexed_sites_are_projected_once_without_hiding_unrelated_omissions():
    from zscope.core.validation.evidence import build_validator_evidence_slice_v3

    issue = _issue()
    decision = issue["decision_fact_slice"]
    uid = "FACT_INDEX_legacy"
    sites = [{"location": {"file": "demo.c", "line": i}, "owner": {"usr": f"usr{i}", "name": f"fn{i}"},
              "access": "read", "lockset": None} for i in range(1, 65)]
    raw = {"fact_uid": uid, "fact_kind": "indexed_lockset", "location": sites[0]["location"], "sites": sites,
           "build_context_id": issue["build_context_id"], "dependency_code_hash": decision["dependency_code_hashes"][0]}
    issue["decision_facts"] = list(decision["facts"])  # Older projection predates this binding.
    decision["facts"].append(raw)
    decision["fact_uids"].append(uid)
    sl = build_validator_evidence_slice_v3(issue, {}, "", evidence_delta={"facts": [raw]})
    projected = next(f for f in sl["decision_facts"]["facts"] if f["fact_uid"] == uid)
    assert projected["site_count"] == 64 and projected["known_lockset_count"] == 0
    assert all(site["lockset"] is None for site in projected["key_sites"])
    assert sl["evidence_delta"]["facts"] == [{"fact_uid": uid, "fact_kind": "indexed_lockset"}]
    assert sl["evidence_ref_catalog"][uid]["summary"] == {
        "fact_kind": "indexed_lockset", "location": sites[0]["location"], "site_count": 64,
    }
    assert sl.get("decision_critical_omissions", []) == []
    assert len(raw["sites"]) == 64 and "sites" not in projected
    issue["decision_facts"].append({"fact_uid": "FACT_OTHER", "records": list(range(40))})
    sl = build_validator_evidence_slice_v3(issue, {}, "", evidence_delta={"facts": [raw]})
    assert sl["decision_critical_omissions"]


@pytest.mark.parametrize("function,anchor,rule,category,signal", [
    ("protected_writer", "protected = 4", "clang_cfg_unsynchronized_shared_flag_or_counter",
     "unsynchronized_shared_state", "same_lock_covers_all_accesses"),
    ("unlink_borrowed", "borrowed = node->next", "clang_cfg_registry_unlink_free_after_unlock",
     "race", "borrow_witness"),
])
def test_positive_access_signals_remain_citable_in_both_passes(compiled, function, anchor, rule, category, signal):
    from zscope.common.validator_protocol import current_input_fact_records
    from zscope.core.validation.indexed_evidence import indexed_ref

    issue, index = candidate(compiled, function, anchor, rule, category)
    row, = indexed_facts(issue, index, "lockset")
    EvidenceCompletionQueue.bind_indexed_facts(issue, [row])
    runner = _runner(None, code_index=index)
    for stage in ("evidence_recheck", "investigation_synthesis"):
        sl = runner._validator_input(issue, "", {}, validation_pass=stage,
                                     evidence_delta={"facts": [indexed_ref(row)]})["evidence_slice"]
        records = current_input_fact_records(sl["evidence_ref_catalog"], sl["decision_facts"], issue["build_context_id"])
        assert row["fact_uid"] in records
        assert next(f for f in sl["decision_facts"]["facts"] if f["fact_uid"] == row["fact_uid"])[signal] is True
        assert sl["decision_critical_omissions"] == []


@pytest.mark.parametrize("function,release,reason", [
    ("cleanup_locked", "free(old)", "reported_unlock_precedes_release"),
    ("unreachable_cleanup", "free(owned.head)", "sink_reachable"),
    ("cyclic_cleanup", "free(owned.head)", None),
])
def test_local_premise_counterexample_is_independent_of_accessor_coverage(compiled, function, release, reason):
    from test_autonomous_validation import case
    from zscope.core.validation.claims import replay_semantic_counter_claim

    _, source = compiled
    issue, index = candidate(compiled, function, "void " + function,
                             "clang_cfg_registry_unlink_free_after_unlock", "race")
    start = issue["line"]
    lines = source.read_text().splitlines()
    release_line = next(n for n in range(start, len(lines)) if release in lines[n - 1])
    events = [{"kind": "post_unlock_release", "expression": release, "line": release_line}]
    if function != "unreachable_cleanup":
        unlock = "pthread_mutex_unlock(&mutex)"
        unlock_line = next(n for n in range(start, len(lines)) if unlock in lines[n - 1])
        events.append({"kind": "registry_unlock", "expression": unlock, "line": unlock_line})
    issue.update(line=release_line, sink=release, evidence_pack={"ast_cfg": {"events": events}})
    _, data = case()
    issue.update(source_identity="base-object", corpus_complete=True)
    rows = indexed_facts(issue, index, "local_premise")
    if reason is None:
        assert rows == []  # A later loop iteration can put the unlock before a release.
        return
    assert [r["refuted_premise"] for r in rows] == [reason]
    assert not indexed_facts({**issue, "sink": "another_operation()"}, index, "local_premise")
    EvidenceCompletionQueue.bind_indexed_facts(issue, rows)
    runner = _runner(None, code_index=index)
    sl = runner._validator_input(issue, "", {}, validation_pass="investigation_synthesis",
                                 evidence_delta={"facts": rows})["evidence_slice"]
    uid = rows[0]["fact_uid"]
    assert uid in sl["evidence_ref_catalog"]
    from test_validator_investigation_session import _session
    from zscope.tools.read_code import ReadCodeTool
    from zscope.tools.source_access import ProjectSourceAccess

    tool = ReadCodeTool(index, None, source_access=ProjectSourceAccess(source.parent))
    session = _session(execute=lambda name, args: tool.execute(args), autonomous_validation=True,
                       evidence_slice=sl, candidate_subject_uid="base-object",
                       candidate_build_context_id=issue["build_context_id"])
    read = session("read_code", {"file_path": source.name, "start_line": release_line, "end_line": release_line})
    assert read["validator_new_evidence"], read
    recorded = session(session.fact_tool_name, {
        "fact_kind": "counterexample", "evidence_refs": [uid, read["evidence_ref"]],
        "claim_scope": "candidate_premise", "subject_uid": "base-object", "summary": reason,
    })
    assert recorded["success"], recorded
    data["evidence_refs"] = ["FACT_SOURCE", recorded["fact"]["fact_uid"]]
    runner._apply_v3_investigation_facts(issue, data, {
        "validator_investigation_facts": session.investigation_facts,
        "validator_tool_fact_catalog": session.tool_fact_catalog,
    })
    assert replay_semantic_counter_claim(issue, data).accepted
    ValidationPipeline(_Config()).apply_validator_result(issue, data, verdict="rejected",
                                                         score_data={"final_score": 0.1})
    assert issue["candidate_disposition"] == "rejected_with_evidence"
    accepted = issue["v3_investigation_facts"][0]
    accepted["claim_scope"] = "all_accessors"
    assert not replay_semantic_counter_claim(issue, data).accepted
    accepted["claim_scope"] = "candidate_premise"
    accepted["evidence_refs"] = [read["evidence_ref"]]
    assert not replay_semantic_counter_claim(issue, data).accepted  # A local read or survey alone cannot close it.
