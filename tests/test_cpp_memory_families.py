import json
from cpp_memory_tools import compiler as native_compiler

from test_single_slot_pool import native_index
from zscope.core.candidates.clang_ast_cfg import ClangAstCfgCandidateGenerator
from zscope.core.candidates.graph import GraphCandidateGenerator
from zscope.core.validation.proofs import deterministic_decision_proof
from zscope.core.validation.review_checks import ReviewClaimChecker
from zscope.retrieval.validation_facts import CompleteFactStore
from zscope.rules.catalog import EffectiveRuleSet, RuleCatalog


def test_compiled_cpp_resource_families(tmp_path):
    path = tmp_path / "families.cpp"
    path.write_text(
        """#include <cstdio>
#include <cstdlib>
#include <dirent.h>
#include <sys/mman.h>
#define DISPOSE(x) free(x)
void new_uaf() { int *p=new int; delete p; *p=1; }
void new_double_delete() { int *p=new int; delete p; delete p; }
void two_objects(int *x,int *y) { delete x; delete x; delete y; delete y; }
void exclusive_delete(int *p, int c) { if (c) delete[] p; else delete[] p; }
void branch_new(int n) { int *p=new int; if(n) return; delete p; }
void bad_array() { int *items = new int[8]; delete items; }
void good_array() { int *items = new int[8]; delete[] items; }
void bad_scalar() { int *x = new int; DISPOSE(x); }
void bad_file() { FILE *stream = fopen("x","r"); free(stream); }
void good_file() { FILE *stream = fopen("x","r"); fclose(stream); }
void leak_file() { FILE *stream=fopen("x","r"); }
void leak_dir() { DIR *d = opendir("."); }
void good_dir() { DIR *d = opendir("."); closedir(d); }
void bad_map() { void *p = mmap(0,64,3,0x22,-1,0); free(p); }
void good_map() { void *p = mmap(0,64,3,0x22,-1,0); munmap(p,64); }
"""
    )
    database = tmp_path / "compile_commands.json"
    database.write_text(
        json.dumps(
            [
                {
                    "directory": str(tmp_path),
                    "file": str(path),
                    "arguments": [native_compiler(cxx=True), "-c", str(path)],
                }
            ]
        )
    )
    mismatch, leak = [
        "zscope.c_cpp.cpp_clang_cfg." + suffix
        for suffix in ("resource_family_release_mismatch", "typed_resource_leak")
    ]
    policy = EffectiveRuleSet.build(
        RuleCatalog.builtin(), language="c_cpp", backend="unified", enabled_ids=[mismatch, leak]
    )
    backend, index = native_index(tmp_path, path, database)
    try:
        clang = ClangAstCfgCandidateGenerator(
            program_facts_provider=index.get_function_program_facts, rule_policy=policy.policy
        )
        graph = GraphCandidateGenerator(index, rule_policy=policy.policy)
        store = CompleteFactStore(
            tmp_path, database, tmp_path / ".zscope_review_facts", clang=native_compiler(cxx=True)
        )
        checker = ReviewClaimChecker(store, program_facts_provider=index.get_function_program_facts)
        for fn, rule, count in [
            ("new_uaf", "clang_cfg_use_after_release", 1),
            ("new_double_delete", "clang_cfg_same_object_released_twice", 1),
            ("exclusive_delete", "clang_cfg_same_object_released_twice", 0),
            ("branch_new", "clang_cfg_acquire_without_release_on_exit", 1),
        ]:
            impl = index.get_function_impl(fn, file_path=str(path), include_context=False)
            hits = [
                i for i in clang.generate_issues(fn, impl["code"], str(path)) if i["rule"] == rule
            ]
            assert len(hits) == count, (fn, [i["evidence_pack"].get("ast_cfg") for i in hits])
            assert all(i["evidence_pack"].get("native_memory_candidate") for i in hits), fn
        impl = index.get_function_impl("two_objects", file_path=str(path), include_context=False)
        hits = [
            i
            for i in clang.generate_issues("two_objects", impl["code"], str(path))
            if i["rule"] == "clang_cfg_same_object_released_twice"
        ]
        assert len(hits) == len({i["candidate_id"] for i in hits}) == 2
        assert len({tuple(i["evidence_pack"]["lifetime_subject"]) for i in hits}) == 2
        assert len({i["evidence_pack"]["sink"]["column"] for i in hits}) == 2
        prepared = []
        for fn, expected in [
            ("bad_array", mismatch),
            ("good_array", ""),
            ("bad_scalar", mismatch),
            ("bad_file", mismatch),
            ("good_file", ""),
            ("leak_file", leak),
            ("leak_dir", leak),
            ("good_dir", ""),
            ("bad_map", mismatch),
            ("good_map", ""),
        ]:
            impl = index.get_function_impl(fn, file_path=str(path), include_context=False)
            facts = index.get_function_program_facts(fn, str(path))
            rows = clang.generate_issues(fn, impl["code"], str(path))
            observed = {r["rule"] for r in rows if r["evidence_pack"].get("native_memory_witness")}
            assert observed & {mismatch, leak} == ({expected} if expected else set()), fn
            if fn in {"bad_array", "bad_scalar", "good_array"}:
                proofs = []
                for candidate in rows:
                    if candidate["rule"] == mismatch:
                        checker.check_native_confirmation(candidate)
                        proof = deterministic_decision_proof(candidate, outcome="confirm")
                        if proof:
                            proofs.append(proof.proof_kind)
                assert proofs == (["native_resource_family_mismatch"] if expected else []), fn
            prepared.append((graph.prepare_function_view(fn, impl, program_facts=facts), facts))
        rows = graph.generate_for_prepared_views(prepared)
        assert {
            r["function"] for r in rows if r["rule"] == "callback_allocator_pair_not_enforced"
        } == {"bad_array", "bad_scalar", "bad_file", "bad_map"}
    finally:
        backend.close()
