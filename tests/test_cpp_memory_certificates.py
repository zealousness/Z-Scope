import json
from cpp_memory_tools import compiler as native_compiler

from test_single_slot_pool import native_index
from zscope.core.candidates.clang_ast_cfg import ClangAstCfgCandidateGenerator
from zscope.core.validation.proofs import deterministic_decision_proof
from zscope.core.validation.review_checks import ReviewClaimChecker
from zscope.retrieval.validation_facts import CompleteFactStore
from zscope.rules.catalog import EffectiveRuleSet, RuleCatalog


def test_existing_ubsan_diagnostics_preserve_uncertain_access_direction():
    from zscope.core.validation.dynamic_reproduction import parse_ubsan_diagnostics

    rows = parse_ubsan_diagnostics(
        "a.c:3:14: runtime error: signed integer overflow: 1 + 2147483647\n"
        "a.c:5:8: runtime error: index 5 out of bounds for type 'int[5]'\n"
        "successful compilation"
    )
    assert [(r["kind"], r["line"], r["possible_cwes"]) for r in rows] == [
        ("signed_overflow", 3, ["CWE-190"]),
        ("bounds", 5, ["CWE-125", "CWE-787"]),
    ]


def test_existing_ubsan_log_requires_a_location_and_preserves_direction():
    from zscope.core.validation.dynamic_reproduction import parse_ubsan_diagnostics

    diagnostics = [
        ("load of null pointer of type 'int'", ["CWE-476"]),
        ("load of misaligned address 0x5 for type 'int'", ["CWE-704"]),
        ("load of address 0x5 with insufficient space for an object of type 'int'", ["CWE-125"]),
        ("store to address 0x5 with insufficient space for an object of type 'int'", ["CWE-787"]),
    ]
    for message, cwes in diagnostics:
        (row,) = parse_ubsan_diagnostics(f"module/a.c:12:3: runtime error: {message}")
        assert (row["file"], row["line"], row["column"], row["possible_cwes"]) == (
            "module/a.c",
            12,
            3,
            cwes,
        )
    assert not parse_ubsan_diagnostics(
        "a.c:3:7: runtime error: unsigned integer overflow: unsigned wrap"
    )
    assert not parse_ubsan_diagnostics("a.c:0:0: runtime error: load of null pointer of type 'int'")


def test_local_compiler_certificates_and_safe_neighbors(tmp_path):
    source = tmp_path / "owned.c"
    source.write_text(
        """#include <stdlib.h>
#include <stdio.h>
#include <string.h>
void leak(void) { void *p = malloc(8); }
void cleaned(void) { void *p = malloc(8); free(p); }
void twice(void) { void *p = malloc(8); free(p); free(p); }
void mismatch(void) { FILE *p = malloc(64); fclose(p); }
void over(void) { int x[2]; x[2] = 0; }
void fits(void) { int x[2]; x[1] = 0; }
void read_over(void) { volatile int a[2] = {0}; int n = a[3]; }
void copy_over(void) { char src[2] = {0}; char dst[3]; memcpy(dst,src,3); }
void copy_fits(void) { char src[2] = {0}; char dst[2]; memcpy(dst,src,2); }
void sized_leak(void) { int *p=(int*)malloc(sizeof(int)*4); }
void guard_leak(void) { void *p=malloc(8); if(!p) return; }
void unknown_effect(void *);
void guard_escaped(void) { void *p=malloc(8); if(!p) return; unknown_effect(p); }
void volatile_bound(int n) { char b[n]; void *p=malloc(sizeof b); }
void effect_size(void) { int n=1; void *p=malloc(sizeof(n++)); }
void guard_free(void) { void *p=malloc(8); if(!p) return; free(p); }
void *return_owner(void) { void *p=malloc(8); return p; }
void out_owner(void **out) { void *p=malloc(8); *out=p; }
void alias_free(void) { void *p=malloc(8); void *q=p; free(q); }
void end_ptr(void) { int a[4]; int *p=&a[4]; }
void dead_copy(void) { char a[2], b[4]={0}; return; memcpy(a,b,4); }
void sized_copy(void) { char a[2], b[4]={0}; memcpy(a,b,sizeof(b)); }
void file_leak(void) { FILE *p=tmpfile(); }
void file_closed(void) { FILE *p=tmpfile(); fclose(p); }
void handoff(void *);
void opaque(void) { void *p = malloc(8); handoff(p); }
"""
    )
    cc = native_compiler()
    database = tmp_path / "compile_commands.json"
    database.write_text(
        json.dumps(
            [
                {
                    "directory": str(tmp_path),
                    "file": str(source),
                    "arguments": [cc, "-c", str(source)],
                }
            ]
        )
    )
    catalog = RuleCatalog.builtin()
    explicit = [
        "clang_cfg_acquire_without_release_on_exit",
        "clang_cfg_same_object_released_twice",
        "zscope.c_cpp.cpp_clang_cfg.resource_family_release_mismatch",
        "zscope.c_cpp.cpp_clang_cfg.typed_resource_leak",
        "zscope.c_cpp.cpp_clang_cfg.constant_array_bounds_violation",
    ]
    policy = EffectiveRuleSet.build(
        catalog, backend="unified", language="c_cpp", enabled_ids=explicit
    )
    backend, index = native_index(tmp_path, source, database)
    try:
        store = CompleteFactStore(tmp_path, database, tmp_path / ".zscope_review_facts", clang=cc)
        checker = ReviewClaimChecker(store, program_facts_provider=index.get_function_program_facts)
        engine = ClangAstCfgCandidateGenerator(
            program_facts_provider=index.get_function_program_facts, rule_policy=policy.policy
        )
        for fn, expected in [
            ("leak", "native_cfg_exit_leak"),
            ("cleaned", ""),
            ("twice", "native_same_object_double_or_nonheap_free"),
            ("mismatch", "native_resource_family_mismatch"),
            ("over", "native_constant_bounds_violation"),
            ("fits", ""),
            ("sized_leak", "native_cfg_exit_leak"),
            ("guard_leak", "native_cfg_exit_leak"),
            ("guard_free", ""),
            ("guard_escaped", ""),
            ("volatile_bound", ""),
            ("effect_size", ""),
            ("return_owner", ""),
            ("out_owner", ""),
            ("alias_free", ""),
            ("end_ptr", ""),
            ("sized_copy", "native_constant_bounds_violation"),
            ("dead_copy", ""),
            ("opaque", ""),
            ("read_over", "native_constant_bounds_violation"),
            ("copy_over", "native_constant_bounds_violation"),
            ("copy_fits", ""),
            ("file_leak", "native_cfg_exit_leak"),
            ("file_closed", ""),
        ]:
            code = index.get_function_impl(fn, file_path=str(source), include_context=False)["code"]
            issues = engine.generate_issues(fn, code, str(source))
            if fn == "dead_copy":
                assert not any(i["evidence_pack"].get("native_memory_witness") for i in issues)
            actual = set()
            for item in issues:
                if not item["evidence_pack"].get("native_memory_witness"):
                    continue
                checker.check_native_confirmation(item)
                proof = deterministic_decision_proof(item, outcome="confirm")
                if proof:
                    actual.add(proof.proof_kind)
                    assert not deterministic_decision_proof(
                        {**item, "build_context_id": "old"}, outcome="confirm"
                    )
                    assert not deterministic_decision_proof(
                        {
                            **item,
                            "native_memory_confirmation": dict(item["native_memory_confirmation"]),
                        },
                        outcome="confirm",
                    )
            assert actual == ({expected} if expected else set()), (fn, issues)
    finally:
        backend.close()
