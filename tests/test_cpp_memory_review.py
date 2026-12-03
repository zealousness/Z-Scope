import json
from cpp_memory_tools import compiler as native_compiler

from test_single_slot_pool import native_index
from test_review_fact_checks import issue
from zscope.core.validation.review_checks import ReviewClaimChecker
from zscope.retrieval.validation_facts import CompleteFactStore
from zscope.reporting.issue_aggregation import project_issue_aggregation


def test_format_wrapper_requires_same_compiled_flow_and_a_direct_call():
    caller = {
        "function": "log_request",
        "category": "format_string",
        "candidate_uid": "site",
        "build_context_id": "build",
        "candidate_disposition": "confirmed",
        "source_location": "input.c:4",
        "sink_location": "log.c:8",
        "evidence_pack": {"ast_cfg": {"events": [{"kind": "format_sink", "api": "message"}]}},
    }
    wrapper = {
        **caller,
        "function": "message",
        "candidate_uid": "wrapper",
        "call_path": ["log_request", "message"],
        "candidate_disposition": "needs_review",
    }
    for items in ([caller, wrapper], [wrapper, caller]):
        result = project_issue_aggregation(items)
        assert result.aggregation_alias_count == 1
        primary = next(i for i in result.items if i["candidate_uid"] == "site")
        assert primary["duplicate_sources"][0]["function"] == "message"
        assert primary["alternate_evidence"]
    peers = [
        {
            **caller,
            "candidate_uid": fn,
            "function": fn,
            "location": site,
            "sink_location": site,
            "call_path": [fn, "message"],
        }
        for fn, site in [("a", "a.c:12"), ("b", "b.c:23")]
    ]
    result = project_issue_aggregation([*peers, wrapper])
    assert result.aggregation_alias_count == 1
    assert {i["function"] for i in result.items if i.get("duplicate_sources")} == {"a", "b"}
    for change in (
        {"build_context_id": "other"},
        {"sink_location": "log.c:10"},
        {"call_path": ["log_request", "intermediate", "message"]},
    ):
        assert (
            project_issue_aggregation([caller, {**wrapper, **change}]).aggregation_alias_count == 0
        )


def test_current_compilation_refutes_only_the_reported_memory_claim(tmp_path):
    source = tmp_path / "memory.c"
    code = """extern void *malloc(unsigned long);
extern void free(void *);
typedef struct Cell { char bytes[64]; struct Value { int size; } value; char *heap; } Cell;
void destroy(Cell *node) { free(node); }
static int bounded(unsigned long n) { if (n > 64) return 0; return 1; }
void *guarded(unsigned long n) {
    if (!bounded(n)) return 0;
    return malloc(n);
}
void *unguarded(unsigned long n) { return malloc(n); }
void *packet(void) {
    char *p = malloc(32);
    if (!p) return 0;
    return p + 8;
}
void leave(int stop) {
    char *p = malloc(32);
    if (!p) return;
    if (stop) return;
    free(p);
}
"""
    source.write_text(code)
    compiler = native_compiler()
    database = tmp_path / "compile_commands.json"
    database.write_text(
        json.dumps(
            [
                {
                    "directory": str(tmp_path),
                    "file": str(source),
                    "arguments": [compiler, "-c", str(source)],
                }
            ]
        )
    )
    store = CompleteFactStore(tmp_path, database, tmp_path / ".zscope_review_facts", clang=compiler)
    backend, index = native_index(tmp_path, source, database)
    try:
        checker = ReviewClaimChecker(store, program_facts_provider=index.get_function_program_facts)
        for function, rule, line, kwargs, expected in [
            (
                "destroy",
                "clang_cfg_parent_release_without_owned_member_cleanup",
                4,
                {"description": "common owned member node->bytes"},
                "supported",
            ),
            (
                "destroy",
                "clang_cfg_parent_release_without_owned_member_cleanup",
                4,
                {"description": "common owned member node->value"},
                "supported",
            ),
            (
                "destroy",
                "clang_cfg_parent_release_without_owned_member_cleanup",
                4,
                {"description": "common owned member node->heap"},
                "unknown",
            ),
            ("guarded", "clang_cfg_external_size_allocation_without_limit", 8, {}, "supported"),
            (
                "guarded",
                "clang_cfg_external_size_allocation_without_limit",
                8,
                {"invalid_revision": True},
                "unknown",
            ),
            ("unguarded", "clang_cfg_external_size_allocation_without_limit", 10, {}, "unknown"),
            (
                "packet",
                "clang_cfg_acquire_without_release_on_exit",
                14,
                {"source": "p allocated"},
                "supported",
            ),
            (
                "leave",
                "clang_cfg_acquire_without_release_on_exit",
                18,
                {"source": "p allocated"},
                "supported",
            ),
            (
                "leave",
                "clang_cfg_acquire_without_release_on_exit",
                19,
                {"source": "p allocated"},
                "unknown",
            ),
        ]:
            facts = index.get_function_program_facts(function, str(source))
            assert facts["complete"]
            candidate = issue(
                source,
                function,
                rule_id=rule,
                rule_revision=(
                    999
                    if kwargs.pop("invalid_revision", False)
                    else 12 if rule == "clang_cfg_external_size_allocation_without_limit" else 1
                ),
                line=line,
                location=f"{source}:{line}",
                build_context_id=facts["build_context_id"],
                **kwargs,
            )
            checker.prepare(candidate)
            result = checker.check(candidate)
            assert result["status"] == expected, (function, line, result)
    finally:
        backend.close()
