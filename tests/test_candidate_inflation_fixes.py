"""Targeted positive and negative regression tests for P0-P3 candidate inflation & dedup fixes."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from zscope.core.candidates.adapters import (
    clang_native_matcher_candidates_from_program_facts,
    dedupe_rule_candidates,
)
from zscope.core.candidates.clang_ast_cfg import ClangAstCfgCandidateGenerator
from zscope.core.candidates.cpp_domains.models import FunctionView, GraphLine
from zscope.core.candidates.graph import GraphCandidateGenerator
from zscope.core.candidates.regex import RegexCandidateGenerator
from zscope.orchestration.candidates import CandidateLedger
from zscope.orchestration.parallel_analyzer import ParallelAnalyzer
from zscope.retrieval.build_context import BuildContext, semantic_build_context_id
from zscope.retrieval.indexing_identity import (
    semantic_command_identity,
    strip_non_semantic_compiler_arguments,
)
from zscope.rules.catalog import EffectiveRuleSet, RuleCatalog
from zscope.semantics.defaults import default_local_pattern_semantics


def _clang_issues(code: str, func_name: str = "demo", *, program_facts=None):
    gen = ClangAstCfgCandidateGenerator(
        default_local_pattern_semantics(),
        program_facts_provider=(lambda *_: program_facts) if program_facts is not None else None,
    )
    return gen.generate_issues(func_name, code, "src/demo.c")


def _regex_issues(code: str, func_name: str = "demo", *, program_facts=None):
    gen = RegexCandidateGenerator(
        default_local_pattern_semantics(),
        program_facts_provider=(lambda *_: program_facts) if program_facts is not None else None,
    )
    return gen.generate_issues(func_name, code, "src/demo.c")


# --- P0: clang_cfg_pointer_may_be_uninitialized_before_use ---


def test_p0_uninit_pointer_fallback_rejects_multiplication_for_init_and_conditional_assign() -> None:
    # Negative 1: multiplication expression mistaken for pointer decl (`D_POW_31 * D_POW_31;`).
    mul_code = """
1230 | void OSSL_PARAM_set_double(double d) {
1234 |     const double d_pow_63 = 2.0 * D_POW_31 * D_POW_31;
1235 |     const double d_pow_64 = 4.0 * D_POW_31 * D_POW_31;
1236 | }
"""
    assert not any(
        i["rule"] == "clang_cfg_pointer_may_be_uninitialized_before_use"
        for i in _clang_issues(mul_code, "OSSL_PARAM_set_double")
    )

    # Negative 2: same-line for-loop initialization (`for (p = points; *p != NULL; p++)`).
    for_code = """
960 | void scan_points(void **points) {
962 |     void **p;
964 |     for (p = points; *p != NULL; p++) {
965 |         consume(*p);
966 |     }
967 | }
"""
    assert not any(
        i["rule"] == "clang_cfg_pointer_may_be_uninitialized_before_use"
        for i in _clang_issues(for_code, "scan_points")
    )

    # Negative 3: unconditional assignment inside `if ((sub = alloc()) == NULL) return 0;`.
    cond_assign_code = """
368 | int start_sub(void) {
369 |     Sub *sub;
370 |     if ((sub = alloc_sub()) == NULL)
371 |         return 0;
383 |     sub->parent = NULL;
389 |     sub->len = 0;
390 |     return 1;
391 | }
"""
    assert not any(
        i["rule"] == "clang_cfg_pointer_may_be_uninitialized_before_use"
        for i in _clang_issues(cond_assign_code, "start_sub")
    )

    # Positive: genuine conditional-body assignment still fires, collapsed to ONE candidate per variable.
    bad_code = """
10 | void bad_multi_deref(int flag, Sub *src) {
11 |     Sub *sub;
12 |     if (flag) sub = src;
13 |     sub->a = 1;
14 |     sub->b = 2;
15 |     sub->c = 3;
16 | }
"""
    hits = [
        i
        for i in _clang_issues(bad_code, "bad_multi_deref")
        if i["rule"] == "clang_cfg_pointer_may_be_uninitialized_before_use"
    ]
    assert len(hits) == 1
    assert hits[0]["location"].endswith(":13")


def test_p0_complete_native_memory_facts_gate_text_fallback_for_uninit_pointer() -> None:
    # When complete compiled memory_bounds facts exist and prove no uninit deref,
    # the text fallback must NOT fire even if the source looks suspicious to regex.
    code = """
10 | void demo(int flag, char *src) {
11 |     char *cursor;
12 |     if (flag) cursor = src;
13 |     cursor[0] = 1;
14 | }
"""
    complete_clean_facts = {
        "complete": True,
        "build_context_id": "build-clean",
        "functions": [
            {
                "complete": True,
                "cfg_entry": 0,
                "cfg_exit": 1,
                "cfg_edges": [],
                "events": [],
                "memory_bounds": {
                    "schema": "zscope.memory-bounds-facts.v1",
                    "layouts": {},
                    "scalar_effects": [],
                    "status_uses": [],
                    "array_decls": {},
                    "sizeof": [],
                    "arith_ops": [],
                    "casts": [],
                    "derefs": [],
                    "pointer_offsets": [],
                    "uninit_decls": {},
                    "calls": [],
                    "returns": [],
                    "null_exits": [],
                    "comparisons": [],
                    "assignments": [],
                },
            }
        ],
    }
    hits = [
        i
        for i in _clang_issues(code, "demo", program_facts=complete_clean_facts)
        if i["rule"] == "clang_cfg_pointer_may_be_uninitialized_before_use"
    ]
    assert hits == []


# --- P1: semantic_build_context_id & header static inline coalescing ---


def test_p1_semantic_build_context_strips_output_flags_and_preserves_macro_variants(tmp_path: Path) -> None:
    src = tmp_path / "foo.c"
    src.write_text("int f(void) { return 0; }\n", encoding="utf-8")

    args_static = [
        "clang", "-Iinclude", "-fPIC", "-O2", "-MMD", "-MF", "libcrypto-lib-foo.d",
        "-MT", "libcrypto-lib-foo.o", "-c", "-o", "libcrypto-lib-foo.o", str(src),
    ]
    args_shared = [
        "clang", "-Iinclude", "-fPIC", "-O2", "-MMD", "-MF", "libcrypto-shlib-foo.d",
        "-MT", "libcrypto-shlib-foo.o", "-c", "-o", "libcrypto-shlib-foo.o", str(src),
    ]
    args_fips = [
        "clang", "-Iinclude", "-DFIPS_MODULE", "-fPIC", "-O2", "-c", "-o", "libfips-foo.o", str(src),
    ]
    assert strip_non_semantic_compiler_arguments(args_static) == strip_non_semantic_compiler_arguments(args_shared)
    assert strip_non_semantic_compiler_arguments(args_static) != strip_non_semantic_compiler_arguments(args_fips)

    cmd_a = semantic_command_identity({"directory": str(tmp_path), "file": str(src), "arguments": args_static}, tmp_path)
    cmd_b = semantic_command_identity({"directory": str(tmp_path), "file": str(src), "arguments": args_shared}, tmp_path)
    cmd_f = semantic_command_identity({"directory": str(tmp_path), "file": str(src), "arguments": args_fips}, tmp_path)
    assert cmd_a == cmd_b
    assert cmd_a != cmd_f

    tool = {"path": "/usr/bin/clang", "sha256": "abc"}
    deps = {str(src): "deadbeef"}
    ctx_a = BuildContext.create(
        {"directory": str(tmp_path), "source": str(src), "arguments": args_static, "response_files": {}, "environment": {}},
        tool=tool, dependencies=deps, dependencies_complete=True, target={"triple": "x86_64"},
    )
    ctx_b = BuildContext.create(
        {"directory": str(tmp_path), "source": str(src), "arguments": args_shared, "response_files": {}, "environment": {}},
        tool=tool, dependencies=deps, dependencies_complete=True, target={"triple": "x86_64"},
    )
    ctx_f = BuildContext.create(
        {"directory": str(tmp_path), "source": str(src), "arguments": args_fips, "response_files": {}, "environment": {}},
        tool=tool, dependencies=deps, dependencies_complete=True, target={"triple": "x86_64"},
    )
    # BuildContext.context_id stays strictly distinct for provenance, while semantic_context_id matches for -o-only pairs.
    assert ctx_a.context_id != ctx_b.context_id
    assert ctx_a.semantic_context_id == ctx_b.semantic_context_id
    assert ctx_a.semantic_context_id != ctx_f.semantic_context_id
    # Incomplete / unknown context never produces a semantic ID.
    assert semantic_build_context_id({**ctx_a.to_dict(), "dependencies_complete": False}) == ""
    assert semantic_build_context_id({}) == ""


def test_p1_validation_queue_coalesces_equivalent_builds_and_header_fingerprints() -> None:
    analyzer = object.__new__(ParallelAnalyzer)
    analyzer.code_index = SimpleNamespace(get_build_contexts=lambda: {})
    # Snapshots carry distinct per-build `.digest` values (because `.digest` includes
    # scope.build_context_id), while sharing the same workbook_sha256 & authority_policy.
    analyzer._instance_semantics_context = SimpleNamespace(
        snapshots={
            "scope-lib": SimpleNamespace(
                digest="snap-digest-lib",
                workbook_sha256="wb-1",
                authority_policy="policy-v3",
            ),
            "scope-shlib": SimpleNamespace(
                digest="snap-digest-shlib",
                workbook_sha256="wb-1",
                authority_policy="policy-v3",
            ),
        }
    )
    analyzer._candidate_ledger = CandidateLedger()

    def _ob(
        uid: str,
        bid: str,
        loc: str,
        *,
        sem_ctx: str = "",
        fn_fp: str = "",
        is_hdr: bool = False,
        scope_id: str = "",
    ):
        return {
            "obligation_uid": uid,
            "build_context_id": bid,
            "validation_scope_identity": scope_id,
            "location": loc,
            "function": "helper",
            "defect_class": "bounds",
            "rule": "clang_ast_copy_size_relation",
            "source": "n",
            "sink": "memcpy(dst, ..., n)",
            "evidence_completeness": "complete",
            "evidence_pack": {
                "build_context_id": bid,
                "semantic_context_id": sem_ctx,
                "semantic_function_fingerprint": fn_fp,
                "is_header_function": is_hdr,
            },
        }

    # Same semantic_context_id -> coalesced even with distinct per-build snapshot.digest;
    # different semantic_context_id (FIPS) -> kept distinct;
    # empty build_context_id -> never coalesced; identical header fingerprint across TUs -> coalesced;
    # distinct header fingerprint (macro variant) -> kept distinct.
    pending = [
        _ob("OB_1", "build-lib", "crypto/foo.c:20", sem_ctx="sem-foo", scope_id="scope-lib"),
        _ob("OB_2", "build-shlib", "crypto/foo.c:20", sem_ctx="sem-foo", scope_id="scope-shlib"),
        _ob("OB_3", "build-fips", "crypto/foo.c:20", sem_ctx="sem-foo-fips"),
        _ob("OB_4", "", "crypto/foo.c:20", sem_ctx="sem-foo"),
        _ob("OB_5", "build-tu1", "include/poly.h:42", fn_fp="hdr-fp-v1", is_hdr=True),
        _ob("OB_6", "build-tu2", "include/poly.h:42", fn_fp="hdr-fp-v1", is_hdr=True),
        _ob("OB_7", "build-tu3-fips", "include/poly.h:42", fn_fp="hdr-fp-fips", is_hdr=True),
    ]
    deduped, aliases = analyzer._coalesce_semantic_equivalent_obligations(pending)
    assert len(deduped) == 5
    assert len(aliases) == 2
    assert all(a["validation_status"] == "deduplicated_alias" for a in aliases)
    by_uid = {item["obligation_uid"]: item for item in deduped}
    assert by_uid["OB_1"]["affected_build_context_ids"] == ["build-lib", "build-shlib"]
    assert by_uid["OB_5"]["affected_build_context_ids"] == ["build-tu1", "build-tu2"]
    assert "OB_3" in by_uid and "OB_4" in by_uid and "OB_7" in by_uid


# --- P2: Compound guards, array_index decoupling, member-array layouts, wire cast, companion merge ---


def test_p2_member_array_filters_macro_limits_heap_pointers_and_fams() -> None:
    def _run(code: str, *, params=(), layouts=None, array_decls=None):
        lines = tuple(
            GraphLine(idx + 1, ln, ln, idx)
            for idx, ln in enumerate(code.strip().splitlines())
        )
        view = FunctionView(
            name="demo",
            file_path="src/demo.c",
            signature="void demo()",
            lines=lines,
            callees=(),
            parameter_names=tuple(params),
        )
        gen = GraphCandidateGenerator(object(), default_local_pattern_semantics())
        if layouts is not None:
            gen._current_program_facts = {
                "complete": True,
                "functions": [
                    {
                        "complete": True,
                        "memory_bounds": {
                            "schema": "zscope.memory-bounds-facts.v1",
                            "layouts": layouts,
                            "array_decls": array_decls or {},
                        },
                    }
                ],
            }
        issues = []
        gen._emit_index_bound_candidate(view, issues)
        return [i["rule"] for i in issues]

    # Negative 1: compile-time ALL_CAPS macro constant (`QUIC_PN_SPACE_NUM`).
    macro_loop = """
void demo(Rec *dst, Rec *src) {
    for (int i = 0; i < QUIC_PN_SPACE_NUM; i++) {
        dst->largest_pn[i] = src->largest_pn[i];
    }
}
"""
    assert "caller_limit_indexes_fixed_member_array" not in _run(macro_loop, params=("dst", "src"))

    # Negative 2: heap pointer field (`s->d[i] = 0;`, layout kind == "pointer").
    ptr_loop = """
void demo(BIGNUM *s, int zlen) {
    for (int i = 0; i < zlen; i++) {
        s->d[i] = 0;
    }
}
"""
    ptr_layout = {
        "c:@S@BIGNUM": {
            "is_complete": True,
            "fields": [{"name": "d", "usr": "c:@S@BIGNUM@FI@d", "kind": "pointer"}],
        }
    }
    assert "caller_limit_indexes_fixed_member_array" not in _run(
        ptr_loop, params=("s", "zlen"), layouts=ptr_layout
    )

    # Negative 3: C99 flexible array member (`properties[1]`, count <= 1).
    fam_loop = """
void demo(PropList *r, int n) {
    for (int i = 0; i < n; i++) {
        r->properties[i] = 0;
    }
}
"""
    fam_layout = {
        "c:@S@PropList": {
            "is_complete": True,
            "fields": [{"name": "properties", "usr": "c:@S@PropList@FI@properties", "kind": "fixed_array"}],
        }
    }
    fam_arrays = {"c:@S@PropList@FI@properties": {"name": "properties", "count": 1}}
    assert "caller_limit_indexes_fixed_member_array" not in _run(
        fam_loop, params=("r", "n"), layouts=fam_layout, array_decls=fam_arrays
    )

    # Positive: genuine fixed member array (`values[8]`) with caller limit still fires!
    fixed_loop = """
void demo(Obj *obj, int limit) {
    for (int i = 0; i < limit; i++) {
        obj->values[i] = 1;
    }
}
"""
    fixed_layout = {
        "c:@S@Obj": {
            "is_complete": True,
            "fields": [{"name": "values", "usr": "c:@S@Obj@FI@values", "kind": "fixed_array"}],
        }
    }
    fixed_arrays = {"c:@S@Obj@FI@values": {"name": "values", "count": 8}}
    assert "caller_limit_indexes_fixed_member_array" in _run(
        fixed_loop, params=("obj", "limit"), layouts=fixed_layout, array_decls=fixed_arrays
    )


def test_p2_wire_integer_pointer_cast_ignores_rhs_integer_cast() -> None:
    # Negative: `*(uint32_t *)p->data = (uint32_t)val;` casts void* to uint32_t*, NOT an integer to pointer!
    safe_code = """
810 | void OSSL_PARAM_set_int64(Param *p, long val) {
815 |     *(uint32_t *)p->data = (uint32_t)val;
816 | }
"""
    assert not any(
        i["rule"] == "clang_cfg_wire_integer_cast_to_pointer_deref"
        for i in _clang_issues(safe_code, "OSSL_PARAM_set_int64")
    )

    # Positive: genuine integer-to-pointer cast dereference still fires.
    bad_code = """
10 | void bad_wire(Header *hdr) {
11 |     *(uint32_t *)(uintptr_t)hdr->addr = 1;
12 | }
"""
    assert any(
        i["rule"] == "clang_cfg_wire_integer_cast_to_pointer_deref"
        for i in _clang_issues(bad_code, "bad_wire")
    )


def test_p2_deref_out_param_null_failure_return_not_flagged_as_leak() -> None:
    # Negative: `*freeptr = malloc(sz); if (*freeptr == NULL) return NULL;`
    safe_code = """
275 | void *aligned_alloc_demo(size_t num, void **freeptr) {
279 |     *freeptr = malloc(num);
280 |     if (*freeptr == NULL)
281 |         return NULL;
282 |     return *freeptr;
283 | }
"""
    assert not any(
        i["rule"] == "clang_cfg_acquire_without_release_on_exit"
        for i in _clang_issues(safe_code, "aligned_alloc_demo")
    )

    # Positive: genuine leak on early error return still fires.
    bad_code = """
10 | int leak_demo(int err) {
11 |     char *p = malloc(64);
12 |     if (p == NULL) return -1;
13 |     if (err) return -2;
14 |     free(p);
15 |     return 0;
16 | }
"""
    assert any(
        i["rule"] == "clang_cfg_acquire_without_release_on_exit"
        for i in _clang_issues(bad_code, "leak_demo")
    )


def test_p2_and_p3_companion_copy_length_and_cross_engine_same_site_merge() -> None:
    copy_issue = {
        "id": "COPY_1",
        "rule": "clang_ast_copy_size_relation",
        "function": "UI_set_result_ex",
        "location": "crypto/ui/ui_lib.c:918",
        "build_context_id": "b1",
        "category": "bounds",
        "source": "len",
        "sink": "memcpy(uis->result_buf, ..., len)",
        "positive_evidence": ["copy size relation"],
        "evidence_pack": {"build_context_id": "b1"},
    }
    neg_issue = {
        "id": "NEG_1",
        "rule": "clang_cfg_negative_length_cast_to_size_t",
        "function": "UI_set_result_ex",
        "location": "crypto/ui/ui_lib.c:918",
        "build_context_id": "b1",
        "category": "signed_unsigned",
        "source": "len",
        "sink": "memcpy(uis->result_buf, result, len);",
        "positive_evidence": ["signed int cast to size_t"],
        "evidence_pack": {
            "build_context_id": "b1",
            "ast_cfg": {"events": [{"kind": "cast", "line": 918}]},
            "native_memory_witness": {"kind": "signed_length"},
        },
    }
    # Distinct build must NOT merge!
    other_build_neg = {**neg_issue, "id": "NEG_2", "build_context_id": "b2", "evidence_pack": {"build_context_id": "b2"}}

    merged = dedupe_rule_candidates([copy_issue, neg_issue, other_build_neg])
    assert len(merged) == 2
    primary = next(i for i in merged if i["id"] == "COPY_1")
    assert "clang_cfg_negative_length_cast_to_size_t" in primary["companion_rules"]
    assert primary["evidence_pack"]["companion_native_memory_witness"] == {"kind": "signed_length"}

    # Cross-engine same-site overlap (clang_cfg_* absorbs regex duplicate).
    clang_vla = {
        "id": "CVLA",
        "rule": "clang_cfg_unbounded_vla_or_stack_array",
        "function": "f",
        "location": "src/a.c:12",
        "build_context_id": "b1",
        "evidence_pack": {"build_context_id": "b1"},
    }
    regex_vla = {
        "id": "RVLA",
        "rule": "unbounded_vla_or_stack_array",
        "function": "f",
        "location": "src/a.c:12",
        "build_context_id": "b1",
        "evidence_pack": {"build_context_id": "b1"},
    }
    merged_vla = dedupe_rule_candidates([regex_vla, clang_vla])
    assert len(merged_vla) == 1
    assert merged_vla[0]["rule"] == "clang_cfg_unbounded_vla_or_stack_array"
    assert "unbounded_vla_or_stack_array" in merged_vla[0]["companion_rules"]


# --- P3: stack_address_to_retaining_api, lock wrappers, strchr, VLA compile-time constants ---


def test_p3_stack_address_to_retaining_api_filters_noun_collisions_and_keeps_real_escapes() -> None:
    # Negative: OpenSSL noun/sync calls (`init_ctx`, `X509_STORE_CTX_set0_param`, `bio_call_callback`).
    safe_code = """
10 | int safe_calls(void *libctx, void *b, void *param) {
11 |     int keysize = 0;
12 |     StoreCtx crl_ctx;
13 |     Args args;
14 |     init_ctx(&keysize);
15 |     X509_STORE_CTX_set0_param(&crl_ctx, param);
16 |     bio_call_callback(b, 1, (void *)&args);
17 |     return 0;
18 | }
"""
    assert not any(
        i["rule"] == "stack_address_to_retaining_api"
        for i in _regex_issues(safe_code, "safe_calls")
    )

    # Positive: genuine retaining/async registration still fires.
    bad_code = """
10 | int bad_call(void) {
11 |     int local = 0;
12 |     enqueue_worker_job(&local);
13 |     return 0;
14 | }
"""
    assert any(
        i["rule"] == "stack_address_to_retaining_api"
        for i in _regex_issues(bad_code, "bad_call")
    )


def test_p3_lock_acquisition_wrappers_exempt_while_real_missing_unlock_fires() -> None:
    # Negative: lock primitive implementation returning with lock held by design.
    wrapper_code = """
630 | int CRYPTO_THREAD_read_lock(pthread_rwlock_t *lock) {
631 |     if (pthread_rwlock_rdlock(lock) != 0)
632 |         return 0;
633 |     return 1;
634 | }
"""
    assert not any(
        i["rule"] == "clang_cfg_return_with_lock_held"
        for i in _clang_issues(wrapper_code, "CRYPTO_THREAD_read_lock")
    )
    assert not any(
        i["rule"] == "return_while_lock_held"
        for i in _regex_issues(wrapper_code, "CRYPTO_THREAD_read_lock")
    )

    # Positive: ordinary business function leaking a lock still fires.
    bad_code = """
10 | int update_state(pthread_mutex_t *mu, int bad) {
11 |     pthread_mutex_lock(mu);
12 |     if (bad) return -1;
13 |     pthread_mutex_unlock(mu);
14 |     return 0;
15 | }
"""
    assert any(
        i["rule"] == "clang_cfg_return_with_lock_held"
        for i in _clang_issues(bad_code, "update_state")
    )
    assert any(
        i["rule"] == "return_while_lock_held"
        for i in _regex_issues(bad_code, "update_state")
    )


def test_p3_strchr_ternary_inside_call_and_multiline_and_guard() -> None:
    # Negative 1: ternary inside multi-arg call (`ssl/d1_srtp.c:111`).
    ternary_call = """
108 | int ssl_ctx_make_profiles(const char *ptr) {
109 |     const char *col = strchr(ptr, ':');
110 |     void *p = NULL;
111 |     if (!find_profile_by_name(ptr, &p, col ? (size_t)(col - ptr) : strlen(ptr))) {
112 |         return 1;
113 |     }
114 |     return 0;
115 | }
"""
    assert not any(
        i["rule"] == "clang_cfg_unchecked_strchr_result"
        for i in _clang_issues(ternary_call, "ssl_ctx_make_profiles")
    )
    assert not any(
        i["rule"] == "unchecked_strchr_result"
        for i in _regex_issues(ternary_call, "ssl_ctx_make_profiles")
    )

    # Negative 2: multi-line `if ((q = strchr(...)) != NULL && ... && q[1])` (`apps/lib/engine_loader.c:82`).
    multiline_and = """
78 | int engine_open(const char *p) {
79 |     const char *q;
80 |     if ((q = strchr(p, ':')) != NULL
81 |         && q != p
82 |         && q[1] != '\\0') {
83 |         return 1;
84 |     }
85 |     return 0;
86 | }
"""
    assert not any(
        i["rule"] == "clang_cfg_unchecked_strchr_result"
        for i in _clang_issues(multiline_and, "engine_open")
    )
    assert not any(
        i["rule"] == "unchecked_strchr_result"
        for i in _regex_issues(multiline_and, "engine_open")
    )

    # Positive: unguarded strchr deref still fires in both engines.
    bad_strchr = """
10 | int bad_parse(const char *p) {
11 |     const char *q = strchr(p, ':');
12 |     return q[1];
13 | }
"""
    assert any(
        i["rule"] == "clang_cfg_unchecked_strchr_result"
        for i in _clang_issues(bad_strchr, "bad_parse")
    )
    assert any(
        i["rule"] == "unchecked_strchr_result"
        for i in _regex_issues(bad_strchr, "bad_parse")
    )


def test_p3_vla_filters_macro_arithmetic_and_clang_constant_arrays() -> None:
    # Negative: multi-macro arithmetic, DECIMAL_SIZE macro, and ALL_CAPS-prefixed enum.
    const_arrays = """
10 | void keygen_internal(int eline) {
11 |     char btmp[DECIMAL_SIZE(eline) + 1];
12 |     int already_set[TLSEXT_comp_cert_limit];
13 |     uint8_t expanded_seed[ML_DSA_RHO_BYTES + ML_DSA_PRIV_SEED_BYTES + ML_DSA_K_BYTES];
14 |     uint8_t tmp[SLH_WOTS_LEN_MAX * SLH_MAX_N];
15 |     char genTime_str[17 + TS_MAX_CLOCK_PRECISION_DIGITS];
16 | }
"""
    assert not any(
        i["rule"] == "clang_cfg_unbounded_vla_or_stack_array"
        for i in _clang_issues(const_arrays, "keygen_internal")
    )
    assert not any(
        i["rule"] == "unbounded_vla_or_stack_array"
        for i in _regex_issues(const_arrays, "keygen_internal")
    )

    # Positive: genuine runtime-sized VLA still fires.
    real_vla = """
10 | void bad_vla(size_t user_len) {
11 |     char buf[user_len + 8];
12 |     buf[0] = 0;
13 | }
"""
    assert any(
        i["rule"] == "clang_cfg_unbounded_vla_or_stack_array"
        for i in _clang_issues(real_vla, "bad_vla")
    )
    assert any(
        i["rule"] == "unbounded_vla_or_stack_array"
        for i in _regex_issues(real_vla, "bad_vla")
    )


# --- Native Clang compiled integration for P2 compound &&/|| guards & array_index decoupling ---


def test_p2_native_compound_guards_array_index_and_sbox_narrowing(tmp_path: Path) -> None:
    from cpp_memory_tools import compiler as native_compiler
    from test_single_slot_pool import native_index

    src = tmp_path / "p2_native.c"
    src.write_text(
        """#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static const uint32_t SS0[256] = { 0 };

void copy_or_guarded(const char *s, int len) {
    char buf[64];
    if (len < 0 || len > 64) return;
    memcpy(buf, s, len);
}

void copy_and_guarded(const char *s, int len) {
    char buf[64];
    if (len >= 0 && len <= 64) {
        memcpy(buf, s, len);
    }
}

void copy_bad_or_guard(const char *s, int len) {
    char buf[64];
    if (len >= 0 || len <= 64) {
        memcpy(buf, s, len);
    }
}

void index_plus_one_not_alloc(void **wNAF, size_t n) {
    for (size_t i = 0; i < n; i++) {
        wNAF[i + 1] = NULL;
    }
}

uint32_t sbox_lookup_safe(uint32_t x) {
    return SS0[(unsigned char)x] ^ SS0[(unsigned char)(x >> 8)];
}

int multi_uninit_deref(int flag, int *src) {
    int *p;
    if (flag) p = src;
    int a = p[0];
    int b = p[1];
    return a + b;
}
""",
        encoding="utf-8",
    )
    db = tmp_path / "compile_commands.json"
    db.write_text(
        json.dumps(
            [
                {
                    "directory": str(tmp_path),
                    "file": str(src),
                    "arguments": [native_compiler(), "-c", str(src)],
                }
            ]
        ),
        encoding="utf-8",
    )
    backend, index = native_index(tmp_path, src, db)
    try:
        semantics = default_local_pattern_semantics()
        defaults = EffectiveRuleSet.build(
            RuleCatalog.builtin(), language="c_cpp", backend="unified"
        )
        ast = ClangAstCfgCandidateGenerator(
            semantics,
            program_facts_provider=index.get_function_program_facts,
            rule_policy=defaults.policy,
        )

        def _all_rules(fn: str):
            code = index.get_function_impl(fn, file_path=str(src), include_context=False)["code"]
            facts = index.get_function_program_facts(fn, str(src))
            got = ast.generate_issues(fn, code, str(src))
            got.extend(
                clang_native_matcher_candidates_from_program_facts(
                    fn, str(src), facts, semantics, rule_policy=defaults.policy
                )
            )
            return got

        # Compound `||` and `&&` guards eliminate BOTH negative-length cast and copy-size relation!
        for safe_fn in ("copy_or_guarded", "copy_and_guarded"):
            rules = {i["rule"] for i in _all_rules(safe_fn)}
            assert "clang_cfg_negative_length_cast_to_size_t" not in rules, (safe_fn, rules)
            assert "clang_ast_copy_size_relation" not in rules, (safe_fn, rules)

        # Ineffective `||` guard (`len >= 0 || len <= 64`) is NOT falsely suppressed!
        bad_rules = {i["rule"] for i in _all_rules("copy_bad_or_guard")}
        assert "clang_cfg_negative_length_cast_to_size_t" in bad_rules

        # `wNAF[i + 1]` is an array subscript, NOT allocation-size overflow!
        idx_rules = {i["rule"] for i in _all_rules("index_plus_one_not_alloc")}
        assert "clang_cfg_allocation_size_arithmetic_without_overflow_guard" not in idx_rules

        # `SS0[(unsigned char)x]` into 256-entry table is safe narrowing!
        sbox_rules = {i["rule"] for i in _all_rules("sbox_lookup_safe")}
        assert "zscope.c_cpp.cpp_clang_cfg.integer_truncation_before_sink" not in sbox_rules

        # Multiple uninitialized derefs of `p` collapse into 1 canonical candidate with additional_deref_lines!
        uninit_hits = [
            i
            for i in _all_rules("multi_uninit_deref")
            if i["rule"] == "clang_cfg_pointer_may_be_uninitialized_before_use"
        ]
        assert len(uninit_hits) == 1
        assert uninit_hits[0]["evidence_pack"].get("additional_deref_lines")
    finally:
        backend.close()


# --- F1-F5: FFmpeg-discovered obvious bug fixes ---


def test_f2_cross_engine_precedence_rules_all_exist_in_builtin_catalog() -> None:
    from zscope.core.candidates.adapters import _CROSS_ENGINE_SAME_SITE_PRECEDENCE

    catalog_ids = {desc.id for desc in RuleCatalog.builtin().descriptors}
    for primary, secondaries in _CROSS_ENGINE_SAME_SITE_PRECEDENCE:
        assert primary in catalog_ids, f"Unknown primary rule in precedence table: {primary}"
        for secondary in secondaries:
            assert secondary in catalog_ids, (
                f"Unknown secondary rule in precedence table: {secondary} (under {primary})"
            )


def test_f2_multiline_companion_copy_length_and_memset_merge() -> None:
    # Multi-line `memcpy(dst,\n src,\n len * sizeof(int))`: copy_size_relation sits on line 100
    # while negative_length and allocation_size_arithmetic sit on line 101, linked by native_call_site.
    copy_issue = {
        "id": "COPY_ML",
        "rule": "clang_ast_copy_size_relation",
        "function": "decode_frame",
        "location": "libavcodec/demo.c:100",
        "build_context_id": "b1",
        "category": "bounds",
        "source": "len * sizeof(int)",
        "sink": "memcpy(dst, ..., len * sizeof(int))",
        "positive_evidence": ["copy size relation"],
        "evidence_pack": {
            "build_context_id": "b1",
            "clang_matcher_fact": {
                "line": 100,
                "call_offset": 4096,
                "callee_usr": "c:@F@memcpy",
            },
        },
    }
    neg_issue = {
        "id": "NEG_ML",
        "rule": "clang_cfg_negative_length_cast_to_size_t",
        "function": "decode_frame",
        "location": "libavcodec/demo.c:101",
        "build_context_id": "b1",
        "category": "signed_unsigned",
        "source": "len",
        "sink": "memcpy",
        "positive_evidence": ["signed cast"],
        "evidence_pack": {
            "build_context_id": "b1",
            "native_call_site": {"line": 100, "offset": 4096, "callee_usr": "c:@F@memcpy"},
            "native_memory_witness": {"kind": "signed_length"},
        },
    }
    alloc_issue = {
        "id": "ALLOC_ML",
        "rule": "clang_cfg_allocation_size_arithmetic_without_overflow_guard",
        "function": "decode_frame",
        "location": "libavcodec/demo.c:101",
        "build_context_id": "b1",
        "category": "integer_overflow",
        "source": "len * sizeof(int)",
        "sink": "memcpy",
        "positive_evidence": ["size mul"],
        "evidence_pack": {
            "build_context_id": "b1",
            "native_call_site": {"line": 100, "offset": 4096, "callee_usr": "c:@F@memcpy"},
        },
    }
    # Distinct call offset in the same function must NOT merge.
    other_call_neg = {
        **neg_issue,
        "id": "NEG_OTHER",
        "location": "libavcodec/demo.c:105",
        "evidence_pack": {
            "build_context_id": "b1",
            "native_call_site": {"line": 105, "offset": 5000, "callee_usr": "c:@F@memcpy"},
        },
    }
    merged = dedupe_rule_candidates([copy_issue, neg_issue, alloc_issue, other_call_neg])
    assert len(merged) == 2
    primary = next(i for i in merged if i["id"] == "COPY_ML")
    assert set(primary["companion_rules"]) == {
        "clang_cfg_negative_length_cast_to_size_t",
        "clang_cfg_allocation_size_arithmetic_without_overflow_guard",
    }

    # Pass 2: `memset(p, 0, len * sizeof(int))` without copy_size_relation merges alloc_size into neg_length.
    memset_neg = {
        **neg_issue,
        "id": "MSET_NEG",
        "location": "libavcodec/demo.c:201",
        "evidence_pack": {
            "build_context_id": "b1",
            "native_call_site": {"line": 200, "offset": 8000, "callee_usr": "c:@F@memset"},
        },
    }
    memset_alloc = {
        **alloc_issue,
        "id": "MSET_ALLOC",
        "location": "libavcodec/demo.c:201",
        "evidence_pack": {
            "build_context_id": "b1",
            "native_call_site": {"line": 200, "offset": 8000, "callee_usr": "c:@F@memset"},
        },
    }
    merged_memset = dedupe_rule_candidates([memset_neg, memset_alloc])
    assert len(merged_memset) == 1
    assert merged_memset[0]["rule"] == "clang_cfg_negative_length_cast_to_size_t"
    assert "clang_cfg_allocation_size_arithmetic_without_overflow_guard" in merged_memset[0]["companion_rules"]


def test_f3_unchecked_object_offset_deref_fixes_and_folding() -> None:
    # Negative 1: array element address (`&lut3d->lut[k * s2 + j * s + i]`), NOT raw object byte offset.
    arr_elem_code = """
500 | void apply_lut(Lut3D *lut3d, int i, int j, int k, int s, int s2) {
501 |     RgbVec *vec = &lut3d->lut[k * s2 + j * s + i];
502 |     vec->r = 0.0f;
503 |     vec->g = 0.0f;
504 |     vec->b = 0.0f;
505 | }
"""
    assert not any(
        i["rule"] == "clang_cfg_unchecked_object_offset_deref"
        for i in _clang_issues(arr_elem_code, "apply_lut")
    )

    # Negative 2: function call argument `&ctx->q` followed by unrelated `+ len` arg (ff_lrc style).
    call_arg_code = """
200 | int parse_line(LrcCtx *lrc, Sub *sub, Str line, int len) {
201 |     int ret = append_text(&lrc->q, line.str + len);
202 |     sub->pts = 0;
203 |     return ret;
204 | }
"""
    assert not any(
        i["rule"] == "clang_cfg_unchecked_object_offset_deref"
        for i in _clang_issues(call_arg_code, "parse_line")
    )

    # Negative 3: binary multiplication `x * s10` is NOT unary dereference `*s10`!
    mul_code = """
300 | int decode_sample(const uint8_t *src, int a, int b, int x) {
301 |     int s10 = read_val(&src[a + b]);
302 |     int s1 = x * s10;
303 |     return s1;
304 | }
"""
    assert not any(
        i["rule"] == "clang_cfg_unchecked_object_offset_deref"
        for i in _clang_issues(mul_code, "decode_sample")
    )

    # Negative 4: complete Clang memory_bounds facts with no pointer offset or deref gate off fallback.
    clean_facts = {
        "complete": True,
        "build_context_id": "b1",
        "functions": [
            {
                "complete": True,
                "cfg_entry": 0,
                "cfg_exit": 1,
                "cfg_edges": [],
                "events": [],
                "memory_bounds": {
                    "schema": "zscope.memory-bounds-facts.v1",
                    "layouts": {},
                    "scalar_effects": [],
                    "status_uses": [],
                    "array_decls": {},
                    "sizeof": [],
                    "arith_ops": [],
                    "casts": [],
                    "derefs": [],
                    "pointer_offsets": [],
                    "uninit_decls": {},
                    "calls": [],
                    "returns": [],
                    "null_exits": [],
                    "comparisons": [],
                    "assignments": [],
                },
            }
        ],
    }
    suspicious_code = """
10 | void demo(Ctx *ctx, size_t off) {
11 |     int *count = (int *)((uint8_t *)&ctx->ass + off);
12 |     *count = 0;
13 |     *count = 1;
14 | }
"""
    assert not any(
        i["rule"] == "clang_cfg_unchecked_object_offset_deref"
        for i in _clang_issues(suspicious_code, "demo", program_facts=clean_facts)
    )

    # Positive: genuine unchecked pointer offset + multiple derefs fires ONCE with additional_deref_lines.
    hits = [
        i
        for i in _clang_issues(suspicious_code, "demo")
        if i["rule"] == "clang_cfg_unchecked_object_offset_deref"
    ]
    assert len(hits) == 1
    assert hits[0]["location"].endswith(":12")
    assert 13 in hits[0]["evidence_pack"].get("additional_deref_lines", [])


def test_f4_fixed_array_count_and_caller_limit_fixes() -> None:
    # Negative 1: `==` comparison is a read, NOT an array write (`smcenc.c` style).
    eq_read_code = """
100 | int find_pixel(uint8_t pixel, int n) {
101 |     uint8_t quad[4] = {0};
102 |     for (int w = 0; w < n; w++) {
103 |         if (quad[w] == pixel) return w;
104 |     }
105 |     return -1;
106 | }
"""
    assert not any(
        i["rule"] == "clang_cfg_unbounded_count_indexes_fixed_array"
        for i in _clang_issues(eq_read_code, "find_pixel")
    )

    # Negative 2: macro constant loop limit matching array size (`g728dec.c` `IDIM` style).
    macro_same_code = """
200 | void zero_vec(void) {
201 |     float cby[IDIM];
202 |     for (int j = 0; j < IDIM; j++) {
203 |         cby[j] = 0.0f;
204 |     }
205 | }
"""
    assert not any(
        i["rule"] == "clang_cfg_unbounded_count_indexes_fixed_array"
        for i in _clang_issues(macro_same_code, "zero_vec")
    )

    # Negative 3: `FF_ARRAY_ELEMS` and `FFMIN` guards suppress fixed-array OOB in both Clang CFG & Graph rules.
    guarded_code = """
300 | void fill_guarded(int count) {
301 |     int arr[8];
302 |     count = FFMIN(count, 8);
303 |     for (int i = 0; i < count; i++) {
304 |         arr[i] = i;
305 |     }
306 |     for (int j = 0; j < FF_ARRAY_ELEMS(arr); j++) {
307 |         arr[j] = 0;
308 |     }
309 | }
"""
    assert not any(
        i["rule"] == "clang_cfg_unbounded_count_indexes_fixed_array"
        for i in _clang_issues(guarded_code, "fill_guarded")
    )

    # Negative 4: Clang `array_decls` + `comparisons` proves macro loop limit `BANDS == 32 <= 32`.
    clang_const_code = """
400 | void clear_bands(void) {
401 |     float workT[32];
402 |     for (int i = 0; i < BANDS; i++) {
403 |         workT[i] = 0.0f;
404 |     }
405 | }
"""
    clang_const_facts = {
        "complete": True,
        "build_context_id": "b1",
        "functions": [
            {
                "complete": True,
                "cfg_entry": 0,
                "cfg_exit": 1,
                "cfg_edges": [],
                "events": [],
                "memory_bounds": {
                    "schema": "zscope.memory-bounds-facts.v1",
                    "layouts": {},
                    "scalar_effects": [],
                    "status_uses": [],
                    "array_decls": {"c:@F@clear_bands@workT": {"name": "workT", "count": 32}},
                    "sizeof": [],
                    "arith_ops": [],
                    "casts": [],
                    "derefs": [],
                    "pointer_offsets": [],
                    "uninit_decls": {},
                    "calls": [],
                    "returns": [],
                    "null_exits": [],
                    "comparisons": [
                        {
                            "op": "<",
                            "location": {"line": 402},
                            "left": {"name": "i"},
                            "right": {"constant": "32"},
                        }
                    ],
                    "assignments": [],
                },
            }
        ],
    }
    assert not any(
        i["rule"] == "clang_cfg_unbounded_count_indexes_fixed_array"
        for i in _clang_issues(clang_const_code, "clear_bands", program_facts=clang_const_facts)
    )

    # Graph rule checks: ALL_CAPS macro bound & FFMIN/FF_ARRAY_ELEMS exempt, genuine caller limit still fires.
    def _graph_index_rules(code: str, params=()):
        lines = tuple(GraphLine(idx + 1, ln, ln, idx) for idx, ln in enumerate(code.strip().splitlines()))
        view = FunctionView(
            name="demo", file_path="src/demo.c", signature="void demo()", lines=lines,
            callees=(), parameter_names=tuple(params),
        )
        gen = GraphCandidateGenerator(object(), default_local_pattern_semantics())
        issues = []
        gen._emit_index_bound_candidate(view, issues)
        return [i["rule"] for i in issues]

    assert "caller_limit_indexes_fixed_local_array" not in _graph_index_rules(
        "void demo(void) {\n    int tab[ITEM_MAX];\n    for (int i = 0; i < HASH_SIZE; i++) {\n        tab[i] = 0;\n    }\n}"
    )
    assert "caller_limit_indexes_fixed_local_array" not in _graph_index_rules(
        "void demo(int n) {\n    int tab[ITEM_MAX];\n    n = FFMIN(n, ITEM_MAX);\n    for (int i = 0; i < n; i++) {\n        tab[i] = 0;\n    }\n}",
        params=("n",),
    )
    assert "caller_limit_indexes_fixed_local_array" in _graph_index_rules(
        "void demo(int n) {\n    int tab[ITEM_MAX];\n    for (int i = 0; i < n; i++) {\n        tab[i] = 0;\n    }\n}",
        params=("n",),
    )

    # Positive 1: genuine unbounded writes in the same loop fold into 1 candidate with additional_write_lines.
    bad_writes = """
500 | void fill_bad(int count) {
501 |     uint8_t buf[16];
502 |     for (int i = 0; i < count; i++) {
503 |         buf[i] = 1;
504 |         buf[i] = 2;
505 |     }
506 | }
"""
    hits = [
        i
        for i in _clang_issues(bad_writes, "fill_bad")
        if i["rule"] == "clang_cfg_unbounded_count_indexes_fixed_array"
    ]
    assert len(hits) == 1
    assert hits[0]["location"].endswith(":503")
    assert 504 in hits[0]["evidence_pack"].get("additional_write_lines", [])

    # Positive 2: cross-engine overlap collapses graph `caller_limit_indexes_fixed_local_array` into clang_cfg.
    merged_overlap = dedupe_rule_candidates(
        [
            {
                "id": "G1",
                "rule": "caller_limit_indexes_fixed_local_array",
                "function": "fill_bad",
                "location": "src/demo.c:503",
                "build_context_id": "b1",
                "evidence_pack": {"build_context_id": "b1"},
            },
            {
                "id": "C1",
                "rule": "clang_cfg_unbounded_count_indexes_fixed_array",
                "function": "fill_bad",
                "location": "src/demo.c:503",
                "build_context_id": "b1",
                "evidence_pack": {"build_context_id": "b1"},
            },
        ]
    )
    assert len(merged_overlap) == 1
    assert merged_overlap[0]["rule"] == "clang_cfg_unbounded_count_indexes_fixed_array"
    assert "caller_limit_indexes_fixed_local_array" in merged_overlap[0]["companion_rules"]


def test_f5_format_string_pri_macros_and_literal_ternary() -> None:
    from zscope.semantics.call_operands import is_literal_string

    assert is_literal_string('"%" PRId64')
    assert is_literal_string('"0x%" PRIx64 "\\n"')
    assert is_literal_string('cond ? "%c" : "[%d]"')
    assert is_literal_string('flag ? "%" PRId64 : "%" PRIu64')
    assert not is_literal_string("fmt")
    assert not is_literal_string('cond ? fmt : "%s"')
    assert not is_literal_string("get_fmt()")

    safe_fmt = """
10 | void format_ts(char *buf, size_t n, int64_t ts, int flag) {
11 |     snprintf(buf, n, "%" PRId64, ts);
12 |     snprintf(buf, n, flag ? "%d" : "%u", (int)ts);
13 | }
"""
    assert not any(
        i["rule"] in {"clang_cfg_nonliteral_format_string", "nonliteral_format_string"}
        for i in _clang_issues(safe_fmt, "format_ts") + _regex_issues(safe_fmt, "format_ts")
    )

    bad_fmt = """
20 | void format_user(char *buf, size_t n, const char *user_fmt) {
21 |     snprintf(buf, n, user_fmt);
22 | }
"""
    assert any(
        i["rule"] == "clang_cfg_nonliteral_format_string"
        for i in _clang_issues(bad_fmt, "format_user")
    )
    assert any(
        i["rule"] == "nonliteral_format_string"
        for i in _regex_issues(bad_fmt, "format_user")
    )


def test_f5_header_semantic_fingerprint_ignores_incoming_calls_and_unrelated_contracts() -> None:
    from zscope.core.candidates.function_facts import FunctionFactSummary
    from zscope.orchestration.fast_static_build import (
        _build_agnostic_contracts_digest,
        _referenced_callee_identities,
        _semantic_function_fingerprint,
    )

    def _make_summary(incoming_calls, *, cast_to_type: str = "int"):
        facts = {
            "complete": True,
            "functions": [
                {
                    "complete": True,
                    "owner": {"name": "bytestream2_get_buffer", "usr": "c:bytestream.h@271@F@bytestream2_get_buffer"},
                    "incoming_calls": incoming_calls,
                    "events": [
                        {
                            "event_kind": "call",
                            "callee": {"name": "memcpy", "usr": "c:@F@memcpy"},
                        }
                    ],
                    "memory_bounds": {
                        "schema": "zscope.memory-bounds-facts.v1",
                        "calls": [{"callee": "memcpy", "callee_usr": "c:@F@memcpy"}],
                        "casts": [{"to_type": cast_to_type}],
                    },
                }
            ],
            "accesses": [],
            "events": [],
            "object_scopes": [],
        }
        return FunctionFactSummary.create(
            analysis_unit_id="unit-bytestream",
            build_context_id="build-x",
            usr="c:bytestream.h@271@F@bytestream2_get_buffer",
            function="bytestream2_get_buffer",
            file_path="libavcodec/bytestream.h",
            source="static inline unsigned int bytestream2_get_buffer(void) { return 0; }",
            program_facts=facts,
        )

    class _FakeContract:
        def __init__(self, name: str, usr: str, build_id: str, role: str):
            self._data = {
                "symbol": {"name": name, "usr": usr, "build_context_id": build_id},
                "role": role,
            }

        def structural(self):
            return dict(self._data)

    sum_tu1 = _make_summary([{"caller": "hap_decode", "line": 40}])
    sum_tu2 = _make_summary([{"caller": "pgs_decode", "line": 120}, {"caller": "pgs_init", "line": 15}])
    sum_diff_macro = _make_summary([{"caller": "hap_decode", "line": 40}], cast_to_type="short")

    reg_tu1 = SimpleNamespace(
        contracts=[
            _FakeContract("memcpy", "c:@F@memcpy", "tu1", "copy_sink"),
            _FakeContract("hap_alloc_local", "c:@F@hap_alloc_local", "tu1", "allocator"),
        ]
    )
    reg_tu2 = SimpleNamespace(
        contracts=[
            _FakeContract("memcpy", "c:@F@memcpy", "tu2", "copy_sink"),
            _FakeContract("pgs_alloc_local", "c:@F@pgs_alloc_local", "tu2", "allocator"),
        ]
    )

    names1, usrs1 = _referenced_callee_identities(sum_tu1)
    names2, usrs2 = _referenced_callee_identities(sum_tu2)
    d1 = _build_agnostic_contracts_digest(reg_tu1, referenced_names=names1, referenced_usrs=usrs1)
    d2 = _build_agnostic_contracts_digest(reg_tu2, referenced_names=names2, referenced_usrs=usrs2)
    assert d1 == d2

    bctx = {"target": {"triple": "x86_64-pc-linux-gnu"}}
    fp1 = _semantic_function_fingerprint(sum_tu1, bctx, d1)
    fp2 = _semantic_function_fingerprint(sum_tu2, bctx, d2)
    fp_diff = _semantic_function_fingerprint(sum_diff_macro, bctx, d1)
    assert fp1 and fp1 == fp2
    assert fp1 != fp_diff


def test_f1_f2_f5_native_inline_status_check_ffmin_clamp_widened_mul_and_multiline_copy(
    tmp_path: Path,
) -> None:
    from cpp_memory_tools import compiler as native_compiler
    from test_single_slot_pool import native_index

    src = tmp_path / "f1_f2_f5_native.c"
    src.write_text(
        """#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdio.h>
#include <inttypes.h>

#define FFMIN(a, b) ((a) > (b) ? (b) : (a))

static int step_a(int x) { if (x < 0) return -1; return 0; }
static int step_b(int x) { if (x > 10) return -2; return 0; }
static void log_err(void) { }

int status_inline_checked_ok(int x) {
    int ret;
    if ((ret = step_a(x)) < 0)
        return ret;
    if ((ret = step_b(x)) < 0)
        return ret;
    return 0;
}

int status_compound_or_checked_ok(int x) {
    int ret;
    if ((ret = step_a(x)) < 0 || (ret = step_b(x)) < 0)
        return ret;
    return 0;
}

int status_inline_log_fallthrough_bug(int x) {
    int ret;
    if ((ret = step_a(x)) < 0) {
        log_err();
    }
    ret = step_b(x);
    return ret;
}

int status_unchecked_overwrite_bug(int x) {
    int ret = step_a(x);
    ret = step_b(x);
    return ret;
}

unsigned int ffmin_clamp_safe(const uint8_t *buf, const uint8_t *end, uint8_t *dst, unsigned int size) {
    unsigned int size2 = FFMIN(end - buf, size);
    memcpy(dst, buf, size2);
    return size2;
}

void real_trunc_copy_bug(const uint8_t *src, uint8_t *dst, size_t n) {
    unsigned int small_n = (unsigned int)n;
    memcpy(dst, src, small_n);
}

void *widened_uint32_alloc_safe(uint32_t count) {
    return malloc((size_t)count * sizeof(float));
}

void *real_size_t_mul_alloc_bug(size_t count) {
    return malloc(count * sizeof(float));
}

void multiline_copy_companion(int *dst, const int *src, int len) {
    memcpy(
        dst,
        src,
        len * sizeof(int)
    );
}

void format_pri_safe(char *buf, size_t n, int64_t ts, int flag) {
    snprintf(buf, n, "%" PRId64, ts);
    snprintf(buf, n, flag ? "%d" : "%u", (int)ts);
}
""",
        encoding="utf-8",
    )
    db = tmp_path / "compile_commands.json"
    db.write_text(
        json.dumps(
            [
                {
                    "directory": str(tmp_path),
                    "file": str(src),
                    "arguments": [native_compiler(), "-c", str(src)],
                }
            ]
        ),
        encoding="utf-8",
    )
    backend, index = native_index(tmp_path, src, db)
    try:
        semantics = default_local_pattern_semantics()
        defaults = EffectiveRuleSet.build(
            RuleCatalog.builtin(), language="c_cpp", backend="unified"
        )
        ast = ClangAstCfgCandidateGenerator(
            semantics,
            program_facts_provider=index.get_function_program_facts,
            rule_policy=defaults.policy,
        )
        callee_by_usr = {}
        for cname in ("step_a", "step_b", "log_err"):
            cf = index.get_function_program_facts(cname, str(src))
            for b in cf.get("functions") or []:
                usr = (b.get("callable") or {}).get("usr") or (b.get("owner") or {}).get("usr")
                if usr:
                    callee_by_usr[usr] = cf
        rx = RegexCandidateGenerator(
            semantics,
            program_facts_provider=index.get_function_program_facts,
            rule_policy=defaults.policy,
            callee_facts_provider=lambda _build, usr: callee_by_usr.get(usr, {}),
        )

        def _all_issues(fn: str):
            code = index.get_function_impl(fn, file_path=str(src), include_context=False)["code"]
            facts = index.get_function_program_facts(fn, str(src))
            got = ast.generate_issues(fn, code, str(src))
            got.extend(rx.generate_issues(fn, code, str(src)))
            got.extend(
                clang_native_matcher_candidates_from_program_facts(
                    fn, str(src), facts, semantics, rule_policy=defaults.policy
                )
            )
            return dedupe_rule_candidates(got)

        # F1: inline checked status returns are safe; failure fallthrough & unchecked overwrite STILL fire!
        for safe_fn in ("status_inline_checked_ok", "status_compound_or_checked_ok"):
            rules = {i["rule"] for i in _all_issues(safe_fn)}
            assert "error_probe_can_return_success" not in rules, (safe_fn, rules)

        for bug_fn in ("status_inline_log_fallthrough_bug", "status_unchecked_overwrite_bug"):
            rules = {i["rule"] for i in _all_issues(bug_fn)}
            assert "error_probe_can_return_success" in rules, (bug_fn, rules)

        # F5: FFMIN clamp suppresses impossible truncation; real 64->32 truncation STILL fires!
        clamp_rules = {i["rule"] for i in _all_issues("ffmin_clamp_safe")}
        assert "zscope.c_cpp.cpp_clang_cfg.integer_truncation_before_sink" not in clamp_rules
        trunc_rules = {i["rule"] for i in _all_issues("real_trunc_copy_bug")}
        assert "zscope.c_cpp.cpp_clang_cfg.integer_truncation_before_sink" in trunc_rules

        # F2: uint32_t * sizeof(float) widened to 64-bit size_t cannot overflow; size_t * sizeof(float) can!
        wide_rules = {i["rule"] for i in _all_issues("widened_uint32_alloc_safe")}
        assert "clang_cfg_allocation_size_arithmetic_without_overflow_guard" not in wide_rules
        mul_rules = {i["rule"] for i in _all_issues("real_size_t_mul_alloc_bug")}
        assert "clang_cfg_allocation_size_arithmetic_without_overflow_guard" in mul_rules

        # F2: multi-line memcpy collapses copy_size + negative_length + alloc_size into ONE candidate!
        ml_issues = _all_issues("multiline_copy_companion")
        copy_hits = [
            i for i in ml_issues
            if i["rule"] in {
                "clang_ast_copy_size_relation",
                "clang_cfg_negative_length_cast_to_size_t",
                "clang_cfg_allocation_size_arithmetic_without_overflow_guard",
            }
        ]
        assert len(copy_hits) == 1, copy_hits
        assert copy_hits[0]["rule"] == "clang_ast_copy_size_relation"
        assert "clang_cfg_negative_length_cast_to_size_t" in copy_hits[0].get("companion_rules", [])

        # F5: PRI* macro & ternary literal formats emit NO format string warnings across all 3 engines!
        fmt_rules = {i["rule"] for i in _all_issues("format_pri_safe")}
        assert not (
            fmt_rules
            & {
                "nonliteral_format_string",
                "clang_cfg_nonliteral_format_string",
                "clang_ast_format_string_control",
            }
        ), fmt_rules
    finally:
        backend.close()


def test_p2_container_unlink_requires_intrusive_link_field_and_no_transfer() -> None:
    """Graph `container_unlink_without_release` must ignore scalar field copies and ownership transfers."""
    gen = GraphCandidateGenerator(object(), default_local_pattern_semantics())

    def _run(code: str, *, layouts=None):
        facts = (
            {
                "complete": True,
                "functions": [
                    {"complete": True, "memory_bounds": {"layouts": layouts or {}}}
                ],
            }
            if layouts is not None
            else {}
        )
        view = gen.prepare_function_view("demo", {"file": "demo.c", "code": code}, program_facts=facts)
        gen._current_program_facts = facts
        issues = []
        gen._rule_global_container_lifecycle(view, issues)
        return [i["rule"] for i in issues]

    # Negative 1: media/scalar field copy (`s->pts = pkt->pts; pkt->duration = 0;`), not a link!
    scalar_copy = """
void copy_pkt(Ctx *s, Pkt *pkt) {
    s->pts = pkt->pts;
    pkt->duration = 0;
}
"""
    assert "container_unlink_without_release" not in _run(scalar_copy)

    # Negative 2: compiled layout proves `link` field is an `int` (non-pointer).
    non_ptr_layout = {
        "c:@S@Item": {
            "is_complete": True,
            "fields": [{"name": "next", "usr": "c:@S@Item@FI@next", "kind": "scalar"}],
        }
    }
    int_next = """
void step(Item *a, Item *b) {
    a->next = b->next;
    b->next = 0;
}
"""
    assert "container_unlink_without_release" not in _run(int_next, layouts=non_ptr_layout)

    # Negative 3: detached node is returned (ownership transfer), not leaked!
    transferred = """
Node *pop(List *head, Node *node) {
    head->next = node->next;
    node->next = NULL;
    return node;
}
"""
    assert "container_unlink_without_release" not in _run(transferred)

    # Positive: genuine intrusive-list detach without release or transfer still fires!
    real_leak = """
void detach(List *head, Node *node) {
    head->next = node->next;
    node->next = NULL;
}
"""
    assert "container_unlink_without_release" in _run(real_leak)

    # Cross-engine overlap: clang_cfg_container_unlink_without_release absorbs graph duplicate.
    merged = dedupe_rule_candidates(
        [
            {
                "id": "G1",
                "rule": "container_unlink_without_release",
                "location": "demo.c:2",
                "function": "detach",
                "build_context_id": "B1",
                "evidence_pack": {"build_context_id": "B1"},
            },
            {
                "id": "C1",
                "rule": "clang_cfg_container_unlink_without_release",
                "location": "demo.c:2",
                "function": "detach",
                "build_context_id": "B1",
                "evidence_pack": {"build_context_id": "B1"},
            },
        ]
    )
    assert len(merged) == 1
    assert merged[0]["rule"] == "clang_cfg_container_unlink_without_release"
    assert "container_unlink_without_release" in merged[0]["companion_rules"]


def test_p2_fixed_array_bounds_refinements_suppress_proven_fps_and_keep_real_bugs() -> None:
    """Verify P2 refinements across local_array, member_array, and clang_cfg_unbounded_count."""
    sem = default_local_pattern_semantics()
    graph = GraphCandidateGenerator(object(), sem)

    def _run_graph(code: str, *, params=(), layouts=None, array_decls=None, comparisons=None, assignments=None):
        facts = {
            "complete": True,
            "functions": [
                {
                    "complete": True,
                    "parameters": [{"name": p} for p in params],
                    "memory_bounds": {
                        "layouts": layouts or {},
                        "array_decls": array_decls or {},
                        "comparisons": comparisons or [],
                        "assignments": assignments or [],
                    },
                }
            ],
        }
        view = graph.prepare_function_view("demo", {"file": "demo.c", "code": code}, program_facts=facts)
        graph._current_program_facts = facts
        issues = []
        graph._emit_index_bound_candidate(view, issues)
        return [i["rule"] for i in issues]

    fixed_layout = {
        "c:@S@Obj": {
            "is_complete": True,
            "fields": [{"name": "values", "usr": "c:@S@Obj@FI@values", "kind": "fixed_array"}],
        }
    }
    fixed_arrays = {"c:@S@Obj@FI@values": {"name": "values", "count": 4}}

    # Negative 1 (local_array): array-decayed function parameter is NOT a local stack array.
    param_arr = """
void demo(uint32_t udata[FLAC_MAX_BLOCKSIZE], int n) {
    for (int i = 0; i < n; i++) {
        udata[i] = 0;
    }
}
"""
    assert "caller_limit_indexes_fixed_local_array" not in _run_graph(param_arr, params=("udata", "n"))

    # Negative 2 (member_array): macro constant early-exit guard resolved via Clang comparisons (`MAX_STREAMS == 4`).
    macro_exit_guard = """
1 | int demo(Obj *obj, int count) {
2 |     if (count == 0 || count > MAX_STREAMS)
3 |         return -1;
4 |     for (int i = 0; i < count; i++) {
5 |         obj->values[i] = 1;
6 |     }
7 |     return 0;
8 | }
"""
    cmp_fact = [
        {
            "location": {"line": 2},
            "op": ">",
            "left": {"kind": "DeclRefExpr", "name": "count"},
            "right": {"kind": "IntegerLiteral", "constant": "4"},
        }
    ]
    assert "caller_limit_indexes_fixed_member_array" not in _run_graph(
        macro_exit_guard,
        params=("obj", "count"),
        layouts=fixed_layout,
        array_decls=fixed_arrays,
        comparisons=cmp_fact,
    )

    # Negative 3 (member_array): outer constant loop bound (`for (i = 0; i < 4; i++) for (j = 0; j < i; j++)`).
    triangular = """
1 | void demo(Obj *obj) {
2 |     for (int i = 0; i < 4; i++) {
3 |         for (int j = 0; j < i; j++) {
4 |             obj->values[j] += 1;
5 |         }
6 |     }
7 | }
"""
    assert "caller_limit_indexes_fixed_member_array" not in _run_graph(
        triangular, params=("obj",), layouts=fixed_layout, array_decls=fixed_arrays
    )

    # Negative 4 (member_array): caching unmodified count field from the SAME owner struct.
    same_owner_cache = """
1 | void demo(Obj *s) {
2 |     const int nb = s->nb_values;
3 |     for (int i = 0; i < nb; i++) {
4 |         s->values[i] = 0;
5 |     }
6 | }
"""
    assert "caller_limit_indexes_fixed_member_array" not in _run_graph(
        same_owner_cache, params=("s",), layouts=fixed_layout, array_decls=fixed_arrays
    )

    # Negative 5 (member_array): locally bounded `get_bits(gb, 2)` (max 3 <= 4) & `FFMIN(x, 4)`.
    bit_bounded = """
1 | void demo(Obj *s, GetBitContext *gb) {
2 |     int n = get_bits(gb, 2) + 1;
3 |     for (int i = 0; i < n; i++) {
4 |         s->values[i] = 0;
5 |     }
6 | }
"""
    assert "caller_limit_indexes_fixed_member_array" not in _run_graph(
        bit_bounded, params=("s", "gb"), layouts=fixed_layout, array_decls=fixed_arrays
    )

    # Positive 1 (member_array): lower-bound-only guard `if (limit > 0)` MUST still fire!
    lower_only = """
1 | void demo(Obj *obj, int limit) {
2 |     if (limit > 0) {
3 |         for (int i = 0; i < limit; i++) {
4 |             obj->values[i] = 1;
5 |         }
6 |     }
7 | }
"""
    assert "caller_limit_indexes_fixed_member_array" in _run_graph(
        lower_only,
        params=("obj", "limit"),
        layouts=fixed_layout,
        array_decls=fixed_arrays,
        comparisons=[
            {
                "location": {"line": 2},
                "op": ">",
                "left": {"kind": "DeclRefExpr", "name": "limit"},
                "right": {"kind": "IntegerLiteral", "constant": "0"},
            }
        ],
    )

    # Positive 2 (member_array): conditional `&&` guard (`if (flag && limit > 4) return;`) MUST still fire!
    conj_guard = """
1 | int demo(Obj *obj, int limit, int flag) {
2 |     if (flag && limit > 4)
3 |         return -1;
4 |     for (int i = 0; i < limit; i++) {
5 |         obj->values[i] = 1;
6 |     }
7 |     return 0;
8 | }
"""
    assert "caller_limit_indexes_fixed_member_array" in _run_graph(
        conj_guard, params=("obj", "limit", "flag"), layouts=fixed_layout, array_decls=fixed_arrays
    )

    # Positive 3 (member_array): same-owner field freshly populated from input MUST still fire!
    mutated_owner = """
1 | void demo(Obj *s, GetBitContext *gb) {
2 |     s->nb_values = get_bits(gb, 8);
3 |     int nb = s->nb_values;
4 |     for (int i = 0; i < nb; i++) {
5 |         s->values[i] = 0;
6 |     }
7 | }
"""
    assert "caller_limit_indexes_fixed_member_array" in _run_graph(
        mutated_owner, params=("s", "gb"), layouts=fixed_layout, array_decls=fixed_arrays
    )

    # Positive 4 (member_array): variable mutated AFTER guard MUST still fire!
    reassigned_after_guard = """
1 | int demo(Obj *obj, int limit) {
2 |     if (limit > 4)
3 |         return -1;
4 |     limit = read_more();
5 |     for (int i = 0; i < limit; i++) {
6 |         obj->values[i] = 1;
7 |     }
8 |     return 0;
9 | }
"""
    assert "caller_limit_indexes_fixed_member_array" in _run_graph(
        reassigned_after_guard, params=("obj", "limit"), layouts=fixed_layout, array_decls=fixed_arrays
    )

    # --- Clang CFG `clang_cfg_unbounded_count_indexes_fixed_array` ---
    def _run_clang(code: str, facts=None):
        gen = ClangAstCfgCandidateGenerator(
            sem,
            program_facts_provider=(lambda _f, _p: facts) if facts is not None else None,
        )
        return [
            i
            for i in gen.generate_issues("demo", code, "demo.c")
            if i["rule"] == "clang_cfg_unbounded_count_indexes_fixed_array"
        ]

    # Negative 6: closed earlier loop `for (int i = 2; i < n; i++)` must NOT bleed into `for (int i = 0; i < 4; i++)`.
    closed_prev_loop = """
10 | void demo(int n) {
11 |     uint64_t sum[4] = {0};
12 |     for (int i = 2; i < n; i++) {
13 |         sum[0] += i;
14 |     }
15 |     for (int i = 0; i < 4; i++) {
16 |         sum[i] = compute(sum[i]);
17 |     }
18 | }
"""
    assert _run_clang(closed_prev_loop) == []

    # Negative 7: multi-level member chain + multi-line `if (...) { ... break; }` guard.
    chain_guarded = """
10 | void demo(Stream *st) {
11 |     uint32_t dsd_layout[6];
12 |     while (1) {
13 |         if (st->codecpar->ch_layout.nb_channels > FF_ARRAY_ELEMS(dsd_layout)) {
14 |             log_err();
15 |             break;
16 |         }
17 |         for (int i = 0; i < st->codecpar->ch_layout.nb_channels; i++)
18 |             dsd_layout[i] = read32();
19 |         break;
20 |     }
21 | }
"""
    assert _run_clang(chain_guarded) == []

    # Negative 8: locally provably bounded ternary & boolean sum (`1 + (a && b)` into `seed[2]`).
    local_bounded = """
10 | void demo(int flag, int row) {
11 |     unsigned seed[2];
12 |     int rows = 1 + (flag && row > 0);
13 |     for (int i = 0; i < rows; i++) {
14 |         seed[i] = 42;
15 |     }
16 |     int chans = flag ? 2 : 1;
17 |     float coeffs[2];
18 |     for (int ch = 0; ch < chans; ch++) {
19 |         coeffs[ch] = 0.0f;
20 |     }
21 | }
"""
    assert _run_clang(local_bounded) == []

    # Positive 5: same-loop multi-array writes fold into ONE obligation keeping the smaller-capacity array!
    multi_arr = """
10 | void demo(int n) {
11 |     int big_arr[8];
12 |     int small_arr[2];
13 |     for (int i = 0; i < n; i++) {
14 |         big_arr[i] = 1;
15 |         small_arr[i] = 2;
16 |     }
17 | }
"""
    multi_hits = _run_clang(multi_arr)
    assert len(multi_hits) == 1
    assert "small_arr[2]" in multi_hits[0]["description"]
    assert multi_hits[0]["evidence_pack"].get("additional_arrays") == ["small_arr[2]@15"]


# --- Low-level FP fixes: member-owner transfer, variadic format forwarders, closed caller alloc bounds ---


def test_member_allocation_owner_transfer_negatives_and_leak_recall_positives() -> None:
    """`same_function_allocation_not_released` must recognize member ownership transfer
    through escaped/caller-owned owners while preserving all real leak shapes."""
    from semantic_fixtures import configured_test_semantics

    gen = RegexCandidateGenerator(configured_test_semantics())

    def _leak_issues(code: str, fn: str = "demo"):
        return [
            issue
            for issue in gen.generate_issues(fn, code, "src/demo.c")
            if issue.get("rule") == "same_function_allocation_not_released"
        ]

    # --- NEGATIVES (safe ownership transfer — MUST NOT emit) ---

    # Negative 1: Constructor allocates struct + member and returns owner.
    ctor_return = """
1 | static NodeItem* alloc_item(const char* label, int fd) {
2 |     NodeItem* item = (NodeItem*)_safe_calloc(1, sizeof(NodeItem));
3 |     if (!item) {
4 |         return NULL;
5 |     }
6 |     item->label = _str_dup(label ? label : "default");
7 |     item->fd = fd;
8 |     return item;
9 | }
"""
    assert _leak_issues(ctor_return, "alloc_item") == []

    # Negative 2: Metamorphic/renamed constructor with clean NULL-failure cleanup of parent.
    ctor_null_guard_cleanup = """
1 | static RecordEntry* build_record(const char* tag) {
2 |     RecordEntry* rec = (RecordEntry*)calloc(1, sizeof(RecordEntry));
3 |     if (!rec) return NULL;
4 |     rec->title = strdup(tag ? tag : "none");
5 |     if (!rec->title) {
6 |         free(rec);
7 |         return NULL;
8 |     }
9 |     return rec;
10 | }
"""
    assert _leak_issues(ctor_null_guard_cleanup, "build_record") == []

    # Negative 3: Out-parameter ownership transfer with NULL-failure cleanup.
    out_param_transfer = """
1 | int make_record(const char* tag, RecordEntry** out_rec) {
2 |     RecordEntry* rec = (RecordEntry*)calloc(1, sizeof(RecordEntry));
3 |     if (!rec) return -1;
4 |     rec->title = strdup(tag ? tag : "none");
5 |     if (rec->title == NULL) {
6 |         free(rec);
7 |         return -1;
8 |     }
9 |     *out_rec = rec;
10 |     return 0;
11 | }
"""
    assert _leak_issues(out_param_transfer, "make_record") == []

    # Negative 4: Pointer-parameter struct initialization (`reg->slots = calloc(...)`).
    param_struct_init = """
1 | int init_table(TableCtx* tbl, size_t capacity) {
2 |     if (!tbl || capacity == 0) return -1;
3 |     tbl->slots = (Slot*)_safe_calloc(capacity, sizeof(Slot));
4 |     if (!tbl->slots) return -1;
5 |     tbl->capacity = capacity;
6 |     return 0;
7 | }
"""
    assert _leak_issues(param_struct_init, "init_table") == []

    # Negative 5: Multi-level nested member path with escaped owner (compiled structure_body).
    nested_member = """
1 | Packet* create_packet(const char* tag) {
2 |     Packet* pkt = (Packet*)calloc(1, sizeof(Packet));
3 |     if (!pkt) return NULL;
4 |     pkt->hdr.tag = strdup(tag);
5 |     return pkt;
6 | }
"""
    compiled_pkt_facts = {
        "complete": True,
        "build_context_id": "test-build-pkt",
        "functions": [{"complete": True, "memory_bounds": {"calls": [], "assignments": []}}],
    }
    compiled_gen = RegexCandidateGenerator(
        configured_test_semantics(),
        program_facts_provider=lambda *_: compiled_pkt_facts,
    )
    assert [
        i
        for i in compiled_gen.generate_issues("create_packet", nested_member, "src/demo.c")
        if i.get("rule") == "same_function_allocation_not_released"
    ] == []
    # Also verify a non-escaping nested member leak STILL fires under compiled structure_body!
    nested_member_leak = """
1 | int drop_packet(const char* tag) {
2 |     Packet* pkt = (Packet*)calloc(1, sizeof(Packet));
3 |     if (!pkt) return -1;
4 |     pkt->hdr.tag = strdup(tag);
5 |     free(pkt);
6 |     return 0;
7 | }
"""
    nested_leak_hits = [
        i
        for i in compiled_gen.generate_issues("drop_packet", nested_member_leak, "src/demo.c")
        if i.get("rule") == "same_function_allocation_not_released"
    ]
    assert nested_leak_hits and "pkt->hdr.tag" in nested_leak_hits[0]["source"]

    # Negative 6: Local owner stored into caller-owned container param or global.
    stored_in_param = """
1 | int attach_child(ParentBox* parent, const char* name) {
2 |     NodeItem* item = (NodeItem*)calloc(1, sizeof(NodeItem));
3 |     if (!item) return -1;
4 |     item->label = strdup(name);
5 |     parent->child = item;
6 |     return 0;
7 | }
"""
    assert _leak_issues(stored_in_param, "attach_child") == []

    stored_in_global = """
1 | int publish_item(const char* name) {
2 |     NodeItem* item = (NodeItem*)calloc(1, sizeof(NodeItem));
3 |     if (!item) return -1;
4 |     item->label = strdup(name);
5 |     g_active_item = item;
6 |     return 0;
7 | }
"""
    assert _leak_issues(stored_in_global, "publish_item") == []

    # Negative 7: Local alias of owner returned.
    alias_return = """
1 | NodeItem* make_alias(const char* name) {
2 |     NodeItem* item = (NodeItem*)calloc(1, sizeof(NodeItem));
3 |     if (!item) return NULL;
4 |     item->label = strdup(name);
5 |     NodeItem* result = item;
6 |     return result;
7 | }
"""
    assert _leak_issues(alias_return, "make_alias") == []

    # --- POSITIVES (real leaks & near-misses — MUST STILL emit) ---

    # Positive 1: Plain local allocation never released or escaped.
    plain_local_leak = """
1 | int handle_err(int code) {
2 |     char* msg = (char*)_safe_malloc(256);
3 |     if (!msg) return -1;
4 |     return code;
5 | }
"""
    hits = _leak_issues(plain_local_leak, "handle_err")
    assert hits and "msg" in hits[0]["source"]

    # Positive 2: Local value-struct member never escapes (mirrors local-struct leak).
    local_struct_leak = """
1 | int cleanup_reserve(size_t reserve_size, int ready) {
2 |     ReserveInfo info;
3 |     memset(&info, 0, sizeof(info));
4 |     info.reserved_base = _safe_malloc(reserve_size ? reserve_size : 4096);
5 |     if (!ready) {
6 |         return 0;
7 |     }
8 |     return 0;
9 | }
"""
    hits = _leak_issues(local_struct_leak, "cleanup_reserve")
    assert hits and "info.reserved_base" in hits[0]["source"]

    # Positive 3: Local owner freed without freeing allocated member.
    owner_freed_without_member = """
1 | int drop_item(const char* name) {
2 |     NodeItem* item = (NodeItem*)calloc(1, sizeof(NodeItem));
3 |     if (!item) return -1;
4 |     item->label = strdup(name);
5 |     free(item);
6 |     return 0;
7 | }
"""
    hits = _leak_issues(owner_freed_without_member, "drop_item")
    assert hits and "item->label" in hits[0]["source"]

    # Positive 4: Constructor frees owner on an unrelated error branch without freeing member.
    ctor_other_err_frees_owner = """
1 | NodeItem* build_broken_cleanup(const char* name, int bad_cfg) {
2 |     NodeItem* item = (NodeItem*)calloc(1, sizeof(NodeItem));
3 |     if (!item) return NULL;
4 |     item->label = strdup(name);
5 |     if (bad_cfg) {
6 |         free(item);
7 |         return NULL;
8 |     }
9 |     return item;
10 | }
"""
    hits = _leak_issues(ctor_other_err_frees_owner, "build_broken_cleanup")
    assert hits and "item->label" in hits[0]["source"]

    # Positive 5: Constructor returns NULL on a later error path without freeing earlier member.
    ctor_early_return_leaks_first_member = """
1 | NodeItem* build_two_members(const char* name) {
2 |     NodeItem* item = (NodeItem*)calloc(1, sizeof(NodeItem));
3 |     if (!item) return NULL;
4 |     item->label = strdup(name);
5 |     item->extra = malloc(64);
6 |     if (!item->extra) {
7 |         return NULL;
8 |     }
9 |     return item;
10 | }
"""
    hits = _leak_issues(ctor_early_return_leaks_first_member, "build_two_members")
    assert hits and "item->label" in hits[0]["source"]

    # Positive 6: Compound `||` condition is NOT a pure NULL guard (leaks when `bad_flag` is true).
    compound_or_guard_leak = """
1 | NodeItem* build_or_guard(const char* name, int bad_flag) {
2 |     NodeItem* item = (NodeItem*)calloc(1, sizeof(NodeItem));
3 |     if (!item) return NULL;
4 |     item->label = strdup(name);
5 |     if (!item->label || bad_flag) {
6 |         free(item);
7 |         return NULL;
8 |     }
9 |     return item;
10 | }
"""
    hits = _leak_issues(compound_or_guard_leak, "build_or_guard")
    assert hits and "item->label" in hits[0]["source"]

    # Positive 7: Sequential overwrite of member before returning owner leaks first allocation.
    member_overwrite = """
1 | NodeItem* build_overwrite(const char* a, const char* b) {
2 |     NodeItem* item = (NodeItem*)calloc(1, sizeof(NodeItem));
3 |     if (!item) return NULL;
4 |     item->label = strdup(a);
5 |     item->label = strdup(b);
6 |     return item;
7 | }
"""
    hits = _leak_issues(member_overwrite, "build_overwrite")
    assert hits and "item->label" in hits[0]["source"]

    # Positive 8: Unrelated local allocation inside a constructor that returns `item`.
    unrelated_local_in_ctor = """
1 | NodeItem* build_with_scratch(const char* name) {
2 |     NodeItem* item = (NodeItem*)calloc(1, sizeof(NodeItem));
3 |     if (!item) return NULL;
4 |     char* scratch = (char*)malloc(32);
5 |     item->label = strdup(name);
6 |     return item;
7 | }
"""
    hits = _leak_issues(unrelated_local_in_ctor, "build_with_scratch")
    assert hits and "scratch" in hits[0]["source"]
    assert "item->label" not in hits[0]["source"]

    # Positive 9: By-value struct parameter (`Holder h`) does NOT escape to caller.
    by_value_param = """
1 | void bad_by_value(Holder h) {
2 |     h.buf = (char*)malloc(32);
3 | }
"""
    hits = _leak_issues(by_value_param, "bad_by_value")
    assert hits and "h.buf" in hits[0]["source"]

    # Positive 10: Owner stored into local non-escaping struct (`LocalBox box; return 0;`).
    stored_in_local_struct = """
1 | int drop_box(const char* name) {
2 |     LocalBox box;
3 |     NodeItem* item = (NodeItem*)calloc(1, sizeof(NodeItem));
4 |     if (!item) return -1;
5 |     item->label = strdup(name);
6 |     box.item = item;
7 |     return 0;
8 | }
"""
    hits = _leak_issues(stored_in_local_struct, "drop_box")
    assert hits and "item->label" in hits[0]["source"]

    # Positive 11: Pointer-parameter member allocated, then parameter itself locally freed.
    param_freed_locally = """
1 | void free_param_leak(NodeItem* item, const char* name) {
2 |     item->label = strdup(name);
3 |     free(item);
4 | }
"""
    hits = _leak_issues(param_freed_locally, "free_param_leak")
    assert hits and "item->label" in hits[0]["source"]


def test_variadic_and_valist_format_wrappers_native_across_all_engines(tmp_path: Path) -> None:
    """Variadic and `va_list`-forwarding `v*printf` wrappers must NOT trigger format-string
    candidates across any engine, while non-forwarding sinks, mutated `fmt`, mismatched
    parameters, and untrusted callers MUST still be detected."""
    from cpp_memory_tools import compiler as native_compiler
    from test_single_slot_pool import native_index
    from zscope.core.candidates.adapters import (
        clang_tooling_matcher_candidates_from_evidence,
        variadic_format_forward,
    )

    src = tmp_path / "variadic_format_cases.c"
    src.write_text(
        """#include <stdarg.h>
#include <stdio.h>
#include <stddef.h>

static char g_msg_buf[256];
static void mutate_fmt(const char **slot) { *slot = "%x%x"; }

/* --- NEGATIVES (safe variadic / va_list wrappers) --- */
void emit_log_wrapper(int level, const char *file, int line, const char *fmt, ...) {
    if (level < 0) return;
    fprintf(stderr, "[%d] %s:%d: ", level, file, line);
    va_list args;
    va_start(args, fmt);
    vfprintf(stderr, fmt, args);
    va_end(args);
}

int format_buf_wrapper(char *dst, size_t n, const char *pattern, ...) {
    va_list ap;
    va_start(ap, pattern);
    int written = vsnprintf(dst, n, pattern, ap);
    va_end(ap);
    return written;
}

void emit_log_vacopy(const char *fmt, ...) {
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    vfprintf(stderr, fmt, ap2);
    va_end(ap2);
    va_end(ap);
}

void emit_vlog_helper(FILE *out, const char *fmt, va_list ap) {
    vfprintf(out, fmt, ap);
}

int emit_vlog_vacopy(char *dst, size_t n, const char *fmt, va_list ap) {
    va_list dup;
    va_copy(dup, ap);
    int r = vsnprintf(dst, n, fmt, dup);
    va_end(dup);
    return r;
}

/* --- POSITIVES (vulnerable sinks & near-misses — MUST STILL emit) --- */
void direct_printf_global_bug(void) {
    printf(g_msg_buf);
}

void direct_fprintf_param_bug(const char *user_msg) {
    fprintf(stderr, user_msg);
}

void variadic_calls_non_v_printf_bug(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    printf(fmt);
    va_end(ap);
}

void variadic_wrong_fmt_arg_bug(const char *user_buf, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, user_buf, ap);
    va_end(ap);
}

void variadic_mutated_fmt_assign_bug(const char *user_buf, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fmt = user_buf;
    vfprintf(stderr, fmt, ap);
    va_end(ap);
}

void variadic_mutated_fmt_addr_bug(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    mutate_fmt(&fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
}

void variadic_mixed_safe_and_unsafe_bug(const char *extra, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    printf(extra);
}

void caller_passes_untrusted_to_wrapper_bug(const char *user_input) {
    emit_log_wrapper(1, "caller.c", 10, user_input);
}

void unmodeled_variadic_wrapper_keeps_candidate(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
}

void wrong_slot_contract_wrapper_keeps_candidate(const char *tag, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
}
""",
        encoding="utf-8",
    )
    db = tmp_path / "compile_commands.json"
    db.write_text(
        json.dumps(
            [
                {
                    "directory": str(tmp_path),
                    "file": str(src),
                    "arguments": [native_compiler(), "-c", str(src)],
                }
            ]
        ),
        encoding="utf-8",
    )
    backend, index = native_index(tmp_path, src, db)
    try:
        semantics = default_local_pattern_semantics()
        # Register trusted `format_sink` contracts on the modeled wrappers (as project
        # semantics preparation does). Callers of these wrappers are checked at call sites,
        # while unmodeled or wrong-slot wrappers MUST keep their own candidates.
        from zscope.semantics.contracts import ApiContract

        for wrapper_name, fmt_slot in (
            ("emit_log_wrapper", 3),
            ("format_buf_wrapper", 2),
            ("emit_log_vacopy", 0),
            ("emit_vlog_helper", 1),
            ("emit_vlog_vacopy", 2),
            ("variadic_calls_non_v_printf_bug", 0),
            ("variadic_wrong_fmt_arg_bug", 1),
            ("variadic_mutated_fmt_assign_bug", 1),
            ("variadic_mutated_fmt_addr_bug", 0),
            ("variadic_mixed_safe_and_unsafe_bug", 1),
            # Deliberately register slot 0 (`tag`) instead of slot 1 (`fmt`) to prove
            # delegation requires matching the exact forwarded format parameter index!
            ("wrong_slot_contract_wrapper_keeps_candidate", 0),
        ):
            wrapper_contract = ApiContract.from_row(
                {
                    "kind": "format_sink",
                    "source": "project_semantics:test",
                    "contract": {
                        "verification": {
                            "identity_verified": True,
                            "authority": "explicit_user_assumption",
                        },
                        "symbol": {"name": wrapper_name, "usr": f"c:@F@{wrapper_name}"},
                        "carrier": {"kind": "argument", "argument_index": fmt_slot},
                    },
                }
            )
            assert wrapper_contract is not None
            semantics.contracts.add(wrapper_contract)

        defaults = EffectiveRuleSet.build(
            RuleCatalog.builtin(), language="c_cpp", backend="unified"
        )
        ast = ClangAstCfgCandidateGenerator(
            semantics,
            program_facts_provider=index.get_function_program_facts,
            rule_policy=defaults.policy,
        )
        rx = RegexCandidateGenerator(
            semantics,
            program_facts_provider=index.get_function_program_facts,
            rule_policy=defaults.policy,
        )
        fmt_rule_ids = {
            "nonliteral_format_string",
            "clang_cfg_nonliteral_format_string",
            "clang_ast_format_string_control",
        }

        def _fmt_issues(fn: str):
            code = index.get_function_impl(fn, file_path=str(src), include_context=False)["code"]
            facts = index.get_function_program_facts(fn, str(src))
            got = ast.generate_issues(fn, code, str(src))
            got.extend(rx.generate_issues(fn, code, str(src)))
            got.extend(
                clang_native_matcher_candidates_from_program_facts(
                    fn, str(src), facts, semantics, rule_policy=defaults.policy
                )
            )
            return [i for i in dedupe_rule_candidates(got) if i["rule"] in fmt_rule_ids]

        # Negatives: ZERO format-string candidates across all 3 engines!
        for safe_fn in (
            "emit_log_wrapper",
            "format_buf_wrapper",
            "emit_log_vacopy",
            "emit_vlog_helper",
            "emit_vlog_vacopy",
        ):
            assert _fmt_issues(safe_fn) == [], (safe_fn, _fmt_issues(safe_fn))

        # Verify clang_tooling_matcher_candidates_from_evidence also suppresses the variadic wrapper
        wrapper_facts = index.get_function_program_facts("emit_log_wrapper", str(src))
        vfprintf_line = next(
            e["location"]["line"]
            for e in wrapper_facts["events"]
            if e.get("event_kind") == "call" and (e.get("callee") or {}).get("name") == "vfprintf"
        )
        tooling_ev = {
            "ast_dump": {
                "summary": {
                    "target_function": {
                        "matcher_facts": [
                            {
                                "rule_id": "clang_ast_format_string_control",
                                "category": "format_string",
                                "callee": "vfprintf",
                                "line": vfprintf_line,
                            }
                        ]
                    }
                }
            }
        }
        assert (
            clang_tooling_matcher_candidates_from_evidence(
                "emit_log_wrapper",
                str(src),
                tooling_ev,
                rule_policy=defaults.policy,
                program_facts=wrapper_facts,
                contracts=semantics.contracts,
            )
            == []
        )
        # Without contracts, build_context_id, or complete=True, variadic_format_forward MUST NOT suppress!
        assert not variadic_format_forward(
            wrapper_facts, vfprintf_line, "vfprintf", 1, "fmt", contracts=None
        )
        assert not variadic_format_forward(
            {**wrapper_facts, "build_context_id": ""},
            vfprintf_line,
            "vfprintf",
            1,
            "fmt",
            contracts=semantics.contracts,
        )
        assert not variadic_format_forward(
            {**wrapper_facts, "complete": False},
            vfprintf_line,
            "vfprintf",
            1,
            "fmt",
            contracts=semantics.contracts,
        )

        # Positives: ALL vulnerable functions, near-misses, and unmodeled/wrong-slot wrappers MUST STILL emit!
        for bug_fn in (
            "direct_printf_global_bug",
            "direct_fprintf_param_bug",
            "variadic_calls_non_v_printf_bug",
            "variadic_wrong_fmt_arg_bug",
            "variadic_mutated_fmt_assign_bug",
            "variadic_mutated_fmt_addr_bug",
            "caller_passes_untrusted_to_wrapper_bug",
            "unmodeled_variadic_wrapper_keeps_candidate",
            "wrong_slot_contract_wrapper_keeps_candidate",
        ):
            hits = _fmt_issues(bug_fn)
            assert hits, f"Expected format-string candidate for {bug_fn}"

        # Mixed function: safe `vfprintf(stderr, fmt, ap)` is suppressed, unsafe `printf(extra)` emits!
        mixed_hits = _fmt_issues("variadic_mixed_safe_and_unsafe_bug")
        assert len(mixed_hits) == 1, mixed_hits
        assert "extra" in str(mixed_hits[0].get("source") or "")
    finally:
        backend.close()


def test_external_size_alloc_closed_caller_bounds_and_recall_native(tmp_path: Path) -> None:
    """`clang_cfg_external_size_allocation_without_limit` suppresses a static helper only when
    compiled facts prove every caller in a closed caller set bounds the allocation extent."""
    from cpp_memory_tools import compiler as native_compiler
    from test_single_slot_pool import native_index

    src = tmp_path / "closed_caller_alloc_bounds.c"
    src.write_text(
        """#include <stdlib.h>
#include <stdint.h>
#include <string.h>

typedef struct Entry {
    uint32_t id;
    uint32_t flags;
} Entry;

/* Negative 1: static helper called only with small compile-time constants (64, 128). */
static int init_fixed_table(Entry **out, size_t count) {
    Entry *tbl = (Entry *)calloc(count, sizeof(Entry));
    if (!tbl) return -1;
    *out = tbl;
    return 0;
}

int setup_tables(Entry **a, Entry **b) {
    if (init_fixed_table(a, 64) != 0) return -1;
    return init_fixed_table(b, 128);
}

/* Negative 2: static helper where every caller dominates with an upper bound <= 4096 bytes. */
static void *alloc_guarded_helper(size_t n) {
    char *buf = (char *)malloc(n);
    if (!buf) return NULL;
    buf[0] = 0;
    return buf;
}

void *caller_guarded_a(size_t n) {
    if (n > 256) return NULL;
    return alloc_guarded_helper(n);
}

void *caller_guarded_b(size_t n) {
    if (n > 512) return NULL;
    return alloc_guarded_helper(n);
}

/* Positive 1: static helper with one constant caller and one unbounded caller MUST still emit. */
static int init_mixed_table(Entry **out, size_t count) {
    Entry *tbl = (Entry *)calloc(count, sizeof(Entry));
    if (!tbl) return -1;
    *out = tbl;
    return 0;
}

int caller_mixed_const(Entry **out) {
    return init_mixed_table(out, 32);
}

int caller_mixed_unbounded(Entry **out, size_t user_count) {
    return init_mixed_table(out, user_count);
}

/* Positive 2: static helper called with huge constant (> 65536 bytes) MUST still emit. */
static int init_huge_table(Entry **out, size_t count) {
    Entry *tbl = (Entry *)calloc(count, sizeof(Entry));
    if (!tbl) return -1;
    *out = tbl;
    return 0;
}

int caller_huge_const(Entry **out) {
    return init_huge_table(out, 20000);
}

/* Positive 3: external-linkage function called only with constant in TU still has unknown external callers. */
int public_init_table(Entry **out, size_t count) {
    Entry *tbl = (Entry *)calloc(count, sizeof(Entry));
    if (!tbl) return -1;
    *out = tbl;
    return 0;
}

int caller_of_public(Entry **out) {
    return public_init_table(out, 32);
}

/* Positive 4: static helper whose address is taken cannot close incoming_calls -> MUST emit. */
typedef int (*init_fn_t)(Entry **, size_t);
static int addr_taken_table(Entry **out, size_t count) {
    Entry *tbl = (Entry *)calloc(count, sizeof(Entry));
    if (!tbl) return -1;
    *out = tbl;
    return 0;
}

init_fn_t expose_init_cb(Entry **out) {
    (void)addr_taken_table(out, 16);
    return &addr_taken_table;
}

/* Positive 5: direct external-linkage parameter-driven batch allocation MUST emit. */
int reserve_stream_batch(uint32_t batch_size) {
    size_t bytes = (size_t)batch_size * sizeof(Entry);
    Entry *batch = (Entry *)malloc(bytes);
    if (!batch) return -1;
    memset(batch, 0, sizeof(Entry));
    free(batch);
    return 0;
}
""",
        encoding="utf-8",
    )
    db = tmp_path / "compile_commands.json"
    db.write_text(
        json.dumps(
            [
                {
                    "directory": str(tmp_path),
                    "file": str(src),
                    "arguments": [native_compiler(), "-c", str(src)],
                }
            ]
        ),
        encoding="utf-8",
    )
    backend, index = native_index(tmp_path, src, db)
    try:
        semantics = default_local_pattern_semantics()
        defaults = EffectiveRuleSet.build(
            RuleCatalog.builtin(), language="c_cpp", backend="unified"
        )
        ast = ClangAstCfgCandidateGenerator(
            semantics,
            program_facts_provider=index.get_function_program_facts,
            rule_policy=defaults.policy,
        )

        def _alloc_issues(fn: str):
            code = index.get_function_impl(fn, file_path=str(src), include_context=False)["code"]
            return [
                i
                for i in ast.generate_issues(fn, code, str(src))
                if i["rule"] == "clang_cfg_external_size_allocation_without_limit"
            ]

        # Negatives: closed static helpers bounded at every caller -> suppressed!
        assert _alloc_issues("init_fixed_table") == []
        assert _alloc_issues("alloc_guarded_helper") == []

        # Positives: mixed caller, huge constant, external linkage, address-taken, direct param -> ALL emit!
        for bug_fn in (
            "init_mixed_table",
            "init_huge_table",
            "public_init_table",
            "addr_taken_table",
            "reserve_stream_batch",
        ):
            assert _alloc_issues(bug_fn), f"Expected unbounded-alloc candidate for {bug_fn}"
    finally:
        backend.close()
