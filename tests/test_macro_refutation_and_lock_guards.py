"""Regression tests for macro-expanded double-free, lock/resource error guards, and V3 refutations."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from cpp_memory_tools import compiler as native_compiler
from test_single_slot_pool import native_index
from test_validation_claims import _Config, _issue, _rejected
from zscope.agents.validator_agent.investigation import InvestigationSession
from zscope.core.candidates.clang_ast_cfg import ClangAstCfgCandidateGenerator
from zscope.core.candidates.cpp_domains.models import ClangCfgLine
from zscope.core.candidates.cpp_domains.source_events import ordered_lines
from zscope.core.candidates.regex import RegexCandidateGenerator
from zscope.core.validation.claims import _site_local_refutation, replay_semantic_counter_claim
from zscope.core.validation.pipeline import ValidationPipeline
from zscope.core.validation.runner import ValidationRunner
from zscope.orchestration.candidate_envelope import infer_candidate_disposition
from zscope.semantics.contracts import ApiContract, ApiPair, ObjectBinding, SymbolIdentity
from zscope.semantics.defaults import default_local_pattern_semantics
from zscope.tools.read_code import ReadCodeTool
from zscope.tools.source_access import ProjectSourceAccess


def _dopra_semantics(*, native_usrs: bool = False):
    semantics = default_local_pattern_semantics()
    alloc_id = SymbolIdentity("VOS_MemAlloc", usr="c:@F@VOS_MemAlloc" if native_usrs else "")
    free_id = SymbolIdentity("VOS_MemFree", usr="c:@F@VOS_MemFree" if native_usrs else "")

    vos_alloc = ApiContract(
        symbol=alloc_id,
        role="allocator",
        carrier=ObjectBinding("return"),
        pairs=(free_id,),
        source="user",
    )
    load_malloc = ApiContract(
        symbol=SymbolIdentity("LOAD_MALLOC"),
        role="allocator",
        carrier=ObjectBinding("return"),
        pairs=(free_id,),
        source="user",
    )
    vos_out_alloc = ApiContract(
        symbol=SymbolIdentity("VOS_Alloc"),
        role="allocator",
        carrier=ObjectBinding("output_argument", argument_index=1),
        pairs=(free_id,),
        source="user",
    )
    vos_free = ApiContract(
        symbol=free_id,
        role="deallocator",
        carrier=ObjectBinding("argument", argument_index=1),
        source="user",
    )
    vos_lock = ApiContract(
        symbol=SymbolIdentity("VOS_SmP"),
        role="lock",
        carrier=ObjectBinding("argument", argument_index=0),
        pairs=(SymbolIdentity("VOS_SmV"),),
        source="user",
    )
    vos_unlock = ApiContract(
        symbol=SymbolIdentity("VOS_SmV"),
        role="unlock",
        carrier=ObjectBinding("argument", argument_index=0),
        source="user",
    )
    spin_trylock = ApiContract(
        symbol=SymbolIdentity("spin_trylock"),
        role="lock",
        carrier=ObjectBinding("argument", argument_index=0),
        pairs=(SymbolIdentity("spin_unlock"),),
        source="user",
    )
    spin_unlock = ApiContract(
        symbol=SymbolIdentity("spin_unlock"),
        role="unlock",
        carrier=ObjectBinding("argument", argument_index=0),
        source="user",
    )
    acq_lock = ApiContract(
        symbol=SymbolIdentity("AcquireLock"),
        role="lock",
        carrier=ObjectBinding("argument", argument_index=0),
        pairs=(SymbolIdentity("ReleaseLock"),),
        source="user",
    )
    rel_lock = ApiContract(
        symbol=SymbolIdentity("ReleaseLock"),
        role="unlock",
        carrier=ObjectBinding("argument", argument_index=0),
        source="user",
    )
    for contract in (
        vos_alloc,
        load_malloc,
        vos_out_alloc,
        vos_free,
        vos_lock,
        vos_unlock,
        spin_trylock,
        spin_unlock,
        acq_lock,
        rel_lock,
    ):
        semantics.contracts.add(contract)
    for acq, rel in (
        (alloc_id, free_id),
        (SymbolIdentity("LOAD_MALLOC"), free_id),
        (SymbolIdentity("VOS_Alloc"), free_id),
        (SymbolIdentity("VOS_SmP"), SymbolIdentity("VOS_SmV")),
        (SymbolIdentity("spin_trylock"), SymbolIdentity("spin_unlock")),
        (SymbolIdentity("AcquireLock"), SymbolIdentity("ReleaseLock")),
    ):
        semantics.contracts.pairs.append(ApiPair(acq, rel, source="user"))
    semantics.add_api("allocator", "VOS_MemAlloc", "project_semantics")
    semantics.add_api("allocator", "LOAD_MALLOC", "project_semantics")
    semantics.add_api("deallocator", "VOS_MemFree", "project_semantics")
    semantics.add_api("lock", "VOS_SmP", "project_semantics")
    semantics.add_api("unlock", "VOS_SmV", "project_semantics")
    semantics.add_api("lock", "spin_trylock", "project_semantics")
    semantics.add_api("unlock", "spin_unlock", "project_semantics")
    semantics.add_api("lock", "AcquireLock", "project_semantics")
    semantics.add_api("unlock", "ReleaseLock", "project_semantics")
    semantics.add_api("allocator", "VOS_Alloc", "project_semantics")
    return semantics


def test_native_macro_return_and_ternary_safe_free_do_not_false_positive(tmp_path):
    """Reproduce GitHub issue #2 Cases A & B with the rebuilt native clang-indexer."""
    inc_path = tmp_path / "comm_maccheck_dbg.inc"
    # Keep this macro > 25 lines (29 lines) to match the real Case A shape.
    inc_path.write_text(
        "\n".join(
            [
                "#define COMM_LOG_ERROR_TEXT(fmt, v) do { log_err(fmt, v); log_flush(); } while (0)",
                "#define COMM_GET_QUAL_FROM_HEAD_AND_MEM_FREE_WITH_RETURN_AND_BREAK(q, info, end) \\",
                "    do { \\",
                "        int sitempRetError = format_item(q, info, end); \\",
                "        int padding_1 = sitempRetError; \\",
                "        int padding_2 = padding_1; \\",
                "        int padding_3 = padding_2; \\",
                "        int padding_4 = padding_3; \\",
                "        int padding_5 = padding_4; \\",
                "        int padding_6 = padding_5; \\",
                "        int padding_7 = padding_6; \\",
                "        int padding_8 = padding_7; \\",
                "        int padding_9 = padding_8; \\",
                "        int padding_10 = padding_9; \\",
                "        int padding_11 = padding_10; \\",
                "        int padding_12 = padding_11; \\",
                "        int padding_13 = padding_12; \\",
                "        int padding_14 = padding_13; \\",
                "        int padding_15 = padding_14; \\",
                "        int padding_16 = padding_15; \\",
                "        int padding_17 = padding_16; \\",
                "        (void)padding_17; \\",
                "        if (sitempRetError < VOS_OK) { \\",
                '            COMM_LOG_ERROR_TEXT("SNPRINTF_S Failed: %d", sitempRetError); \\',
                "            (void)VOS_MemFree(VOS_PID_COMM, (info)); \\",
                "            return; \\",
                "        } \\",
                '        COMM_LOG_ERROR_TEXT("OK: %d", sitempRetError); \\',
                "    } while (0)",
                "",
            ]
        ),
        encoding="utf-8",
    )
    header_path = tmp_path / "load_main.h"
    header_path.write_text(
        "\n".join(
            [
                "#define VOS_OK 0",
                "#define VOS_ERR 1",
                "#define VOS_NULL_PTR ((void *)0)",
                "#define VOS_PID_COMM 1",
                "extern void *VOS_MemAlloc(int pid, unsigned size);",
                "extern void VOS_MemFree(int pid, void *ptr);",
                "extern int format_item(void *q, void *info, void *end);",
                "extern void log_err(const char *fmt, int v);",
                "extern void log_flush(void);",
                "extern int LOADGetProcListSafe(void *p);",
                "extern void LOADBoardPreProc(void *p);",
                "#define LOAD_MALLOC(sz) VOS_MemAlloc(VOS_PID_COMM, (sz))",
                "#define LOAD_FREE(pAddr) do { \\",
                "    (((pAddr) != VOS_NULL_PTR) \\",
                "        ? (void)VOS_MemFree(VOS_PID_COMM, (pAddr)) \\",
                "        : (void)0); \\",
                "    ((pAddr) = VOS_NULL_PTR); \\",
                "} while (0)",
                "#define UNSAFE_DOUBLE_FREE(pAddr) do { \\",
                "    (void)VOS_MemFree(VOS_PID_COMM, (pAddr)); \\",
                "    (void)VOS_MemFree(VOS_PID_COMM, (pAddr)); \\",
                "} while (0)",
                "",
            ]
        ),
        encoding="utf-8",
    )
    src_path = tmp_path / "cases.c"
    src_path.write_text(
        "\n".join(
            [
                '#include "load_main.h"',
                '#include "comm_maccheck_dbg.inc"',
                "",
                "void COMM_MAC_OutputQualQue(void *pstCycQual, void *pscEnd) {",
                "    void *pscQualInfo = VOS_MemAlloc(VOS_PID_COMM, 64);",
                "    if (pscQualInfo == VOS_NULL_PTR) { return; }",
                "    COMM_GET_QUAL_FROM_HEAD_AND_MEM_FREE_WITH_RETURN_AND_BREAK(pstCycQual, pscQualInfo, pscEnd);",
                "    (void)VOS_MemFree(VOS_PID_COMM, pscQualInfo);",
                "    return;",
                "}",
                "",
                "int LOADCreateBoardList(void) {",
                "    void *pstProcInfo = LOAD_MALLOC(64);",
                "    if (pstProcInfo == VOS_NULL_PTR) { return VOS_ERR; }",
                "    int ulRet = LOADGetProcListSafe(pstProcInfo);",
                "    if (ulRet != VOS_OK) {",
                "        LOAD_FREE(pstProcInfo);",
                '        COMM_LOG_ERROR_TEXT("fail %d", ulRet);',
                "        return ulRet;",
                "    }",
                "    LOADBoardPreProc(pstProcInfo);",
                "    LOAD_FREE(pstProcInfo);",
                "    return VOS_OK;",
                "}",
                "",
                "void safe_sequential_load_free(void *p) {",
                "    LOAD_FREE(p);",
                "    LOAD_FREE(p);",
                "}",
                "",
                "void real_macro_double_free(void *p) {",
                "    UNSAFE_DOUBLE_FREE(p);",
                "}",
                "",
            ]
        ),
        encoding="utf-8",
    )
    db_path = tmp_path / "compile_commands.json"
    db_path.write_text(
        json.dumps(
            [
                {
                    "directory": str(tmp_path),
                    "file": str(src_path),
                    "arguments": [native_compiler(), "-c", str(src_path)],
                }
            ]
        ),
        encoding="utf-8",
    )

    backend, index = native_index(tmp_path, src_path, db_path)
    try:
        semantics = _dopra_semantics(native_usrs=True)
        detector = ClangAstCfgCandidateGenerator(
            semantics,
            program_facts_provider=index.get_function_program_facts,
        )

        # Case B: verify ProgramEvents emits exactly one VOS_MemFree per LOAD_FREE call (no merge-block duplicate).
        load_facts = index.get_function_program_facts("LOADCreateBoardList", str(src_path))
        load_free_events = [
            e
            for e in load_facts.get("events", [])
            if e.get("event_kind") == "call" and (e.get("callee") or {}).get("name") == "VOS_MemFree"
        ]
        assert len(load_free_events) == 2  # line 17 and line 22, one each (NOT 2 at line 17!)
        assert len({e["location"]["line"] for e in load_free_events}) == 2
        assert all(e.get("spelling_location") for e in load_free_events)

        for fn_name in ("COMM_MAC_OutputQualQue", "LOADCreateBoardList", "safe_sequential_load_free"):
            impl = index.get_function_impl(fn_name, file_path=str(src_path), include_context=False)
            issues = detector.generate_issues(fn_name, impl["code"], str(src_path))
            rules = {i["rule"] for i in issues}
            assert "clang_cfg_same_object_released_twice" not in rules, (fn_name, issues)
            assert "clang_cfg_acquire_without_release_on_exit" not in rules, (fn_name, issues)

        # Positive control: genuine double-free inside a macro MUST still be detected,
        # and its Relevant Code snippet must not repeat the macro call line.
        impl = index.get_function_impl("real_macro_double_free", file_path=str(src_path), include_context=False)
        bad_issues = [
            i
            for i in detector.generate_issues("real_macro_double_free", impl["code"], str(src_path))
            if i["rule"] == "clang_cfg_same_object_released_twice"
        ]
        assert bad_issues, "real double-free inside a macro must still be detected"
        snippet_lines = bad_issues[0]["code_snippet"].splitlines()
        assert snippet_lines.count("UNSAFE_DOUBLE_FREE(p);") <= 1
    finally:
        backend.close()


def test_legacy_duplicate_macro_events_and_snippet_dedup():
    """Even without spelling_location (legacy DB), same-site macro duplicates cannot emit double-free."""
    semantics = _dopra_semantics()
    dup_event = {
        "event_kind": "call",
        "ast_kind": "CallExpr",
        "operation": "VOS_MemFree(1, pstProcInfo)",
        "callee": {"usr": "c:@F@VOS_MemFree", "name": "VOS_MemFree"},
        "location": {"file": "load_board.c", "line": 4, "column": 5, "offset": 90},
        "end": {"offset": 112},
        "macro_expansion": True,
        "ordinal": 0,
    }
    facts = {
        "complete": True,
        "events": [
            {**dup_event, "block": 3},
            {**dup_event, "block": 1},
        ],
    }
    code = (
        "1 | void demo(void *pstProcInfo) {\n"
        "2 |     if (err) {\n"
        "3 |         log_a();\n"
        "4 |         LOAD_FREE(pstProcInfo);\n"
        "5 |         return;\n"
        "6 |     }\n"
        "7 | }\n"
    )
    gen = ClangAstCfgCandidateGenerator(semantics, program_facts_provider=lambda *_: facts)
    issues = gen.generate_issues("demo", code, "load_board.c")
    assert not any(i["rule"] == "clang_cfg_same_object_released_twice" for i in issues)

    # _context deduplicates consecutive repeated physical lines expanded from one macro line.
    expanded = ordered_lines(gen._parse_lines(code), ClangCfgLine, facts)
    snippet = gen._context(expanded, 0, len(expanded))
    assert snippet.count("LOAD_FREE(pstProcInfo);") == 1


@pytest.mark.parametrize(
    "body",
    [
        # Project status constant VOS_OK with nested if/log inside error branch
        """
        unsigned ulRet = VOS_SmP(g_sem, 0);
        if (ulRet != VOS_OK) {
            if (g_dbg) {
                log_err();
            }
            return ulRet;
        }
        do_work();
        VOS_SmV(g_sem);
        """,
        # Reversed comparison with C cast and callback on failure path
        """
        unsigned ulRet;
        if (VOS_OK != (ulRet = (unsigned)VOS_SmP(g_sem, 0))) {
            on_lock_error_callback();
            return VOS_ERR;
        }
        do_work();
        VOS_SmV(g_sem);
        """,
        # Multi-line if header
        """
        unsigned ulRet = VOS_SmP(g_sem, 0);
        if (
            ulRet
            != VOS_OK
        ) {
            return ulRet;
        }
        VOS_SmV(g_sem);
        """,
        # Success if-branch + else failure return
        """
        unsigned ulRet = VOS_SmP(g_sem, 0);
        if (ulRet == VOS_OK) {
            do_work();
            VOS_SmV(g_sem);
            return VOS_OK;
        } else {
            return ulRet;
        }
        """,
        # Success if-branch + fall-through failure return (no else)
        """
        unsigned ulRet = VOS_SmP(g_sem, 0);
        if (ulRet == VOS_OK) {
            do_work();
            VOS_SmV(g_sem);
            return VOS_OK;
        }
        return ulRet;
        """,
        # POSIX / Linux-kernel negative errno constants with ||
        """
        int rc = pthread_mutex_lock(&mu);
        if (rc == EBUSY || rc == ETIMEDOUT) {
            return rc;
        }
        pthread_mutex_unlock(&mu);
        """,
        """
        int rc = pthread_mutex_lock(&mu);
        if (rc == -EBUSY || rc == -EINTR) {
            return rc;
        }
        pthread_mutex_unlock(&mu);
        """,
        # Boolean-return trylock API
        """
        if (!spin_trylock(&lk)) {
            return -1;
        }
        spin_unlock(&lk);
        """,
        # FAILED(ret) macro
        """
        int hr = AcquireLock(&lk);
        if (FAILED(hr)) {
            return hr;
        }
        ReleaseLock(&lk);
        """,
    ],
)
def test_lock_acquire_error_return_branches_do_not_false_positive(body):
    semantics = _dopra_semantics()
    code = f"int demo(int g_dbg) {{\n{body}\nreturn 0;\n}}\n"
    cfg_rules = {
        i["rule"] for i in ClangAstCfgCandidateGenerator(semantics).generate_issues("demo", code, "a.c")
    }
    regex_rules = {
        i["rule"] for i in RegexCandidateGenerator(semantics).generate_issues("demo", code, "a.c")
    }
    assert "clang_cfg_return_with_lock_held" not in cfg_rules, (body, cfg_rules)
    assert "clang_cfg_callback_while_lock_held" not in cfg_rules, (body, cfg_rules)
    assert "return_while_lock_held" not in regex_rules, (body, regex_rules)
    assert "callback_while_lock_held" not in regex_rules, (body, regex_rules)


@pytest.mark.parametrize(
    "body",
    [
        # Returning on lock SUCCESS without unlock must still be flagged
        """
        unsigned ulRet = VOS_SmP(g_sem, 0);
        if (ulRet == VOS_OK) {
            return VOS_ERR;
        }
        VOS_SmV(g_sem);
        """,
        # Compound || with unrelated condition can return while lock is held
        """
        unsigned ulRet = VOS_SmP(g_sem, 0);
        if (ulRet != VOS_OK || other_err) {
            return VOS_ERR;
        }
        VOS_SmV(g_sem);
        """,
        # Valid lock guard followed by a real early-return missing unlock
        """
        unsigned ulRet = VOS_SmP(g_sem, 0);
        if (ulRet != VOS_OK) {
            return ulRet;
        }
        if (other_err) {
            return VOS_ERR;
        }
        VOS_SmV(g_sem);
        """,
        # Missing unlock on an unrelated branch INSIDE the lock-success branch
        """
        unsigned ulRet = VOS_SmP(g_sem, 0);
        if (ulRet == VOS_OK) {
            if (other_err) {
                return VOS_ERR;
            }
            VOS_SmV(g_sem);
            return VOS_OK;
        } else {
            return ulRet;
        }
        """,
    ],
)
def test_real_missing_unlock_still_detected(body):
    semantics = _dopra_semantics()
    code = f"int demo(int other_err) {{\n{body}\nreturn 0;\n}}\n"
    cfg_rules = {
        i["rule"] for i in ClangAstCfgCandidateGenerator(semantics).generate_issues("demo", code, "a.c")
    }
    assert "clang_cfg_return_with_lock_held" in cfg_rules, (body, cfg_rules)


def test_resource_acquire_null_and_status_failure_exits_with_project_constants():
    semantics = _dopra_semantics()
    code = """
int demo(int dbg) {
    void *p = LOAD_MALLOC(64);
    if (p == VOS_NULL_PTR) {
        if (dbg) {
            log_err();
        }
        return VOS_ERR;
    }
    void *q = VOS_NULL_PTR;
    unsigned ulRet = VOS_Alloc(64, &q);
    if (ulRet != VOS_OK) {
        if (dbg) {
            log_err();
        }
        VOS_MemFree(1, p);
        return ulRet;
    }
    VOS_MemFree(1, q);
    VOS_MemFree(1, p);
    return VOS_OK;
}
"""
    issues = ClangAstCfgCandidateGenerator(semantics).generate_issues("demo", code, "a.c")
    rules = {i["rule"] for i in issues}
    assert "clang_cfg_acquire_without_release_on_exit" not in rules, issues


def test_v3_accept_result_rejects_ungrounded_rejection_and_exposes_conditions_with_review_session():
    session = InvestigationSession(
        {
            "autonomous_validation": True,
            "candidate_subject_uid": "OBJ_1",
            "candidate_build_context_id": "BUILD_1",
            "_review_session": SimpleNamespace(schemas=lambda: [], record_result=lambda *_: None),
            "required_investigation_fact_kinds": ["object_identity", "source_sink_reachability"],
            "evidence_slice": {
                "obligation": {
                    "candidate_uid": "CAND_1",
                    "validation_cluster_uid": "VAL_1",
                    "rule_id": "clang_cfg_same_object_released_twice",
                    "positive_conditions": ["same_object_generation", "feasible_path"],
                    "counterfact_kinds": ["different_object_generation", "path_unreachable"],
                },
                "allowed_missing_fact_kinds": ["object_identity", "source_sink_reachability"],
                "evidence_ref_catalog": {},
            },
        },
        execute_tool=lambda name, args: {"success": True, "data": {"source": {"code": "return;", "file": "a.c", "start_line": 1, "end_line": 1}}},
        tools_schema=[],
        pass_kind="investigation_synthesis",
    )
    # Even with review_session active, condition_ids and condition_outcome remain in the fact schema.
    props = session.fact_tool_schema["function"]["parameters"]["properties"]
    assert "condition_ids" in props and "condition_outcome" in props

    read = session("read_code", {"file_path": "a.c", "start_line": 1, "end_line": 1})
    base_rejected = {
        **_rejected(),
        "candidate_uid": "CAND_1",
        "validation_cluster_uid": "VAL_1",
        "pass": "investigation_synthesis",
        "evidence_refs": [read["evidence_ref"]],
    }
    # 1) Missing counterexample fact -> rejected in-session with actionable error.
    res1 = session.accept_result(base_rejected)
    assert res1["valid"] is False
    assert "counterexample" in res1["error"]

    # 2) Counterexample without condition_ids when required_fact_kinds remain open -> rejected in-session.
    res2 = session.accept_result(
        {
            **base_rejected,
            "recorded_facts": [
                {
                    "fact_kind": "counterexample",
                    "subject_uid": "OBJ_1",
                    "claim_scope": "candidate_premise",
                    "summary": "Macro returns before second free.",
                    "evidence_refs": [read["evidence_ref"]],
                }
            ],
        }
    )
    assert res2["valid"] is False
    assert "open fact kinds" in res2["error"]

    # 3) Counterexample with local counterfact (path_unreachable, supported) -> accepted in-session.
    res3 = session.accept_result(
        {
            **base_rejected,
            "recorded_facts": [
                {
                    "fact_kind": "counterexample",
                    "subject_uid": "OBJ_1",
                    "claim_scope": "candidate_premise",
                    "condition_ids": ["path_unreachable"],
                    "condition_outcome": "supported",
                    "summary": "Macro returns unconditionally after first free.",
                    "evidence_refs": [read["evidence_ref"]],
                }
            ],
        }
    )
    assert res3["valid"] is True


def test_site_local_refutation_accepts_same_tu_macro_header_and_counterfact_and_blocks_universal(tmp_path):
    """End-to-end V3 semantic rejection when model reads >25-line .inc macro via read_code."""
    inc = tmp_path / "dbg.inc"
    inc.write_text(
        "extern void free(void *);\n"
        "#define FREE_AND_RET(p) do { free(p); return; } while (0)\n",
        encoding="utf-8",
    )
    src = tmp_path / "case.c"
    src.write_text(
        '#include "dbg.inc"\n'
        "void f(void *p) {\n"
        "    FREE_AND_RET(p);\n"
        "    free(p);\n"
        "}\n",
        encoding="utf-8",
    )
    db = tmp_path / "compile_commands.json"
    db.write_text(
        json.dumps([{"directory": str(tmp_path), "file": str(src), "arguments": [native_compiler(), "-c", str(src)]}]),
        encoding="utf-8",
    )
    backend, index = native_index(tmp_path, src, db)
    try:
        facts = index.get_function_program_facts("f", str(src))
        build = facts["build_context_id"]
        reader = ReadCodeTool(index, None, source_access=ProjectSourceAccess(tmp_path))

        issue = _issue()
        issue.update(
            validation_mode="balanced",
            rule="clang_cfg_same_object_released_twice",
            rule_id="clang_cfg_same_object_released_twice",
            defect_class="double_free",
            file="case.c",
            file_path="case.c",
            location="case.c:4",
            line=4,
            function="f",
            build_context_id=build,
            source_identity="OBJ_P",
            obligation_positive_conditions=["same_object_generation", "release_precedes_access", "feasible_path"],
            obligation_counterfact_kinds=["different_object_generation", "access_precedes_release", "path_unreachable"],
            missing_fact_kinds=["object_identity", "source_sink_reachability", "cleanup_coverage"],
            decision_fact_slice={
                **issue["decision_fact_slice"],
                "build_context_id": build,
                "coverage": "partial",
                "missing_fact_kinds": ["object_identity", "source_sink_reachability", "cleanup_coverage"],
                "facts": [
                    {**row, "build_context_id": build}
                    for row in issue["decision_fact_slice"]["facts"]
                ],
            },
        )
        session = InvestigationSession(
            {
                "autonomous_validation": True,
                "candidate_subject_uid": "OBJ_P",
                "candidate_build_context_id": build,
                "required_investigation_fact_kinds": ["object_identity", "source_sink_reachability", "cleanup_coverage"],
                "evidence_slice": {
                    "obligation": {
                        "candidate_uid": issue["candidate_uid"],
                        "validation_cluster_uid": issue["validation_cluster_uid"],
                        "rule_id": "clang_cfg_same_object_released_twice",
                        "positive_conditions": issue["obligation_positive_conditions"],
                        "counterfact_kinds": issue["obligation_counterfact_kinds"],
                    },
                    "allowed_missing_fact_kinds": issue["missing_fact_kinds"],
                    "evidence_ref_catalog": issue["validator_evidence_ref_catalog"],
                },
            },
            execute_tool=lambda name, args: reader.execute(args),
            tools_schema=[reader.get_schema()],
            pass_kind="investigation_synthesis",
        )
        site_read = session("read_code", {"file_path": "case.c", "start_line": 4, "end_line": 4})
        inc_read = session("read_code", {"file_path": "dbg.inc", "start_line": 1, "end_line": 1})
        assert session.tool_fact_catalog[inc_read["evidence_ref"]].get("same_tu_dependency") is True
        assert session.tool_fact_catalog[inc_read["evidence_ref"]].get("read_receipt")

        decision = {
            **_rejected(),
            "candidate_uid": issue["candidate_uid"],
            "validation_cluster_uid": issue["validation_cluster_uid"],
            "pass": "investigation_synthesis",
            "evidence_refs": ["FACT_SOURCE", "FACT_SINK"],
            "recorded_facts": [
                {
                    "fact_kind": "counterexample",
                    "subject_uid": "OBJ_P",
                    "claim_scope": "candidate_premise",
                    "condition_ids": ["path_unreachable"],
                    "condition_outcome": "supported",
                    "summary": "Macro FREE_AND_RET returns unconditionally, making line 4 unreachable after first free.",
                    "evidence_refs": [site_read["evidence_ref"], inc_read["evidence_ref"]],
                }
            ],
        }
        accepted = session.accept_result(decision)
        assert accepted["valid"] is True, accepted
        val_data = accepted["payload"]
        ValidationRunner._apply_v3_investigation_facts(
            issue,
            val_data,
            {
                "validator_investigation_facts": session.investigation_facts,
                "validator_tool_fact_catalog": session.tool_fact_catalog,
            },
        )
        # Positive facts remain open, yet _site_local_refutation admits the same-TU macro refutation.
        assert issue["v3_evidence_closure"]["complete"] is False
        replay = replay_semantic_counter_claim(issue, val_data)
        assert replay.accepted is True, replay.failures

        outcome = ValidationPipeline(_Config()).apply_validator_result(
            issue, val_data, verdict="rejected", score_data={"final_score": 0.1}
        )
        assert outcome.memory_status == "rejected"
        assert infer_candidate_disposition(issue) == "rejected_with_evidence"

        # Universal counterfacts must still NEVER pass _site_local_refutation.
        universal_fact = {
            **session.investigation_facts[0],
            "condition_ids": ["all_paths_release"],
            "condition_outcome": "supported",
        }
        assert _site_local_refutation(
            {**issue, "obligation_counterfact_kinds": ["all_paths_release"]},
            universal_fact,
        ) is False
    finally:
        backend.close()


def test_read_code_cross_tu_header_receives_build_receipt(tmp_path):
    """Reading a header belonging to another TU in the project still receives build_context_id & receipt."""
    hdr = tmp_path / "other.h"
    hdr.write_text("#define OTHER_LIMIT 16\n", encoding="utf-8")
    tu_a = tmp_path / "a.c"
    tu_a.write_text("int a(void) { return 1; }\n", encoding="utf-8")
    tu_b = tmp_path / "b.c"
    tu_b.write_text('#include "other.h"\nint b(void) { return OTHER_LIMIT; }\n', encoding="utf-8")
    db = tmp_path / "compile_commands.json"
    db.write_text(
        json.dumps(
            [
                {"directory": str(tmp_path), "file": str(tu_a), "arguments": [native_compiler(), "-c", str(tu_a)]},
                {"directory": str(tmp_path), "file": str(tu_b), "arguments": [native_compiler(), "-c", str(tu_b)]},
            ]
        ),
        encoding="utf-8",
    )
    backend, index = native_index(tmp_path, tu_a, db)
    try:
        build_a = index.get_function_program_facts("a", str(tu_a))["build_context_id"]
        build_b = index.get_function_program_facts("b", str(tu_b))["build_context_id"]
        reader = ReadCodeTool(index, None, source_access=ProjectSourceAccess(tmp_path))
        result = reader.execute(
            {"file_path": "other.h", "start_line": 1, "end_line": 1, "build_context_id": build_a}
        )
        source = result["data"]["source"]
        assert source.get("build_context_id") == build_b
        assert source.get("read_receipt")
        assert source.get("same_tu_dependency") is None
    finally:
        backend.close()


def test_pipeline_exposes_semantic_replay_failures_on_unproven_rejection():
    issue = _issue()
    issue["validation_mode"] = "balanced"
    data = {**_rejected(), "pass": "investigation_synthesis"}
    outcome = ValidationPipeline(_Config()).apply_validator_result(
        issue, data, verdict="rejected", score_data={"final_score": 0.5}
    )
    assert outcome.memory_status == "needs_review"
    assert issue["validator_rejection_proof_failure"] == "no_current_deterministic_rejection_proof"
    assert issue["validator_semantic_rejection_failures"]
    assert "语义反驳回放未通过" in issue["validation_reasoning"]


def test_v3_read_code_tags_long_direct_callee_same_file_decl_and_bounded_site_read(tmp_path):
    """V3 read_code tags long direct callees, same-file non-callable decls, and bounded site reads,
    while refusing to tag callers or multi-function reads."""
    from zscope.retrieval.instance_index import InstanceScope, ScopedCodeIndex
    from zscope.tools.symbols import SymbolCatalog

    helper_body = "\n".join(f"    acc += {i};" for i in range(1, 30))
    src = tmp_path / "unit.c"
    src.write_text(
        "struct Ctx {\n"
        "    int limit;\n"
        "    int arr[8];\n"
        "};\n"
        "\n"
        "static int long_helper(struct Ctx *c) {\n"
        "    int acc = c->limit;\n"
        f"{helper_body}\n"
        "    return acc & 7;\n"
        "}\n"
        "\n"
        "/* candidate doc comment */\n"
        "int target_fn(struct Ctx *c) {\n"
        "    int idx = long_helper(c);\n"
        "    return c->arr[idx];\n"
        "}\n"
        "\n"
        "int caller_fn(struct Ctx *c) {\n"
        "    c->limit = 3;\n"
        "    return target_fn(c);\n"
        "}\n",
        encoding="utf-8",
    )
    db = tmp_path / "compile_commands.json"
    db.write_text(
        json.dumps([{"directory": str(tmp_path), "file": str(src), "arguments": [native_compiler(), "-c", str(src)]}]),
        encoding="utf-8",
    )
    backend, index = native_index(tmp_path, src, db)
    try:
        facts = index.get_function_program_facts("target_fn", str(src))
        build = facts["build_context_id"]
        usr = facts["function_identity"]["usr"]
        scoped = ScopedCodeIndex(
            index,
            InstanceScope(
                build_context_id=build,
                usr=usr,
                identity=f"{build}:{usr}",
                source=str(src),
                function_names=("target_fn",),
            ),
        )
        access = ProjectSourceAccess(tmp_path)
        catalog = SymbolCatalog(scoped)
        reader = ReadCodeTool(scoped, catalog, source_access=access)

        lines = src.read_text(encoding="utf-8").splitlines()
        target_start = next(i for i, l in enumerate(lines, 1) if l.startswith("int target_fn("))
        site_line = next(i for i, l in enumerate(lines, 1) if "c->arr[idx]" in l)
        target_end = site_line + 1
        helper_start = next(i for i, l in enumerate(lines, 1) if l.startswith("static int long_helper("))
        helper_end = next(i for i, l in enumerate(lines, 1) if "return acc & 7;" in l) + 1
        caller_start = next(i for i, l in enumerate(lines, 1) if l.startswith("int caller_fn("))
        caller_end = len(lines)

        issue = _issue()
        issue.update(
            validation_mode="balanced",
            build_context_id=build,
            file="unit.c",
            function="target_fn",
            location=f"{src}:{site_line}",
            line=site_line,
            evidence_pack={
                "build_context_id": build,
                "ast_cfg": {
                    "clang_tooling": {
                        "function": "target_fn",
                        "range": {"start_line": target_start, "end_line": target_end},
                    }
                },
            },
            security_obligation={"subject_uid": "pointer"},
            obligation_positive_conditions=["index_exceeds_bound"],
            missing_fact_kinds=["caller_contract"],
        )
        session = InvestigationSession(
            {
                "finding_uid": issue["candidate_uid"],
                "validation_cluster_uid": issue["validation_cluster_uid"],
                "candidate_build_context_id": build,
                "candidate_subject_uid": "pointer",
                "autonomous_validation": True,
                "evidence_slice": {
                    "obligation": {
                        "candidate_uid": issue["candidate_uid"],
                        "validation_cluster_uid": issue["validation_cluster_uid"],
                        "function": "target_fn",
                        "location": f"unit.c:{site_line}",
                        "subject_uid": "pointer",
                        "positive_conditions": ["index_exceeds_bound"],
                    },
                    "code": {
                        "callees": [{"name": "long_helper", "file": "unit.c", "call_type": "direct"}],
                        "callers": [{"name": "caller_fn", "file": "unit.c", "call_type": "direct"}],
                    },
                    "decision_facts": {"missing_fact_kinds": ["caller_contract"]},
                    "evidence_ref_catalog": {},
                },
            },
            execute_tool=lambda name, args: reader.execute(args),
            tools_schema=[reader.get_schema()],
            pass_kind="investigation_synthesis",
        )
        session.prefetch_local_context([], read_tool=reader)

        # Prefetched candidate body itself must NEVER receive local_dependency_of.
        assert all(
            obs.get("local_dependency_of") is None
            for obs in session.tool_fact_catalog.values()
            if obs.get("candidate_function_span")
        )
        # long_helper is >25 lines so prefetch skipped it; explicit V3 read_code must tag it.
        helper_res = session(
            "read_code",
            {"file_path": "unit.c", "start_line": helper_start, "end_line": helper_end, "build_context_id": build},
        )
        helper_ref = helper_res["evidence_ref"]
        assert session.tool_fact_catalog[helper_ref].get("local_dependency_of") == issue["candidate_uid"]

        # Same-file non-callable struct declaration gets same_tu_non_callable_decl_of.
        decl_res = session(
            "read_code",
            {"file_path": "unit.c", "start_line": 1, "end_line": 4, "build_context_id": build},
        )
        decl_ref = decl_res["evidence_ref"]
        assert session.tool_fact_catalog[decl_ref].get("same_tu_non_callable_decl_of") == issue["candidate_uid"]

        # Site read including comment line above target_fn (no overlap with helper/caller) gets site_local_read_of.
        site_res = session(
            "read_code",
            {"file_path": "unit.c", "start_line": target_start - 1, "end_line": target_end, "build_context_id": build},
        )
        site_ref = site_res["evidence_ref"]
        assert session.tool_fact_catalog[site_ref].get("site_local_read_of") == issue["candidate_uid"]

        # Negative 1: caller_fn must NOT receive any site-local dependency tag.
        caller_res = session(
            "read_code",
            {"file_path": "unit.c", "start_line": caller_start, "end_line": caller_end, "build_context_id": build},
        )
        caller_ref = caller_res["evidence_ref"]
        caller_obs = session.tool_fact_catalog[caller_ref]
        assert caller_obs.get("local_dependency_of") is None
        assert caller_obs.get("same_tu_non_callable_decl_of") is None
        assert caller_obs.get("site_local_read_of") is None

        # Negative 2: cross-function read spanning target_fn + caller_fn must NOT get site_local_read_of.
        wide_res = session(
            "read_code",
            {"file_path": "unit.c", "start_line": target_start, "end_line": caller_end, "build_context_id": build},
        )
        wide_ref = wide_res["evidence_ref"]
        assert session.tool_fact_catalog[wide_ref].get("site_local_read_of") is None

        # Positive end-to-end replay: bounded site + long direct callee + same-file struct decl succeeds.
        fact = {
            "fact_uid": "FACT_V3_COUNTER",
            "fact_kind": "counterexample",
            "subject_uid": "pointer",
            "claim_scope": "candidate_premise",
            "condition_ids": ["index_exceeds_bound"],
            "condition_outcome": "refuted",
            "producer_engine": "validator_readonly_tool_session",
            "dependency_code_hash": "digest",
            "locations": [session.tool_fact_catalog[site_ref]["location"]],
            "evidence_refs": [site_ref, helper_ref, decl_ref],
            "build_context_id": build,
        }
        result = {**_rejected(), "pass": "investigation_synthesis", "evidence_refs": [fact["fact_uid"]]}
        ValidationRunner._apply_v3_investigation_facts(
            issue,
            result,
            {
                "validator_investigation_facts": [fact],
                "validator_tool_fact_catalog": session.tool_fact_catalog,
            },
        )
        assert replay_semantic_counter_claim(issue, result).accepted is True
        outcome = ValidationPipeline(_Config()).apply_validator_result(
            issue, result, verdict="rejected", score_data={"final_score": 0.9}
        )
        assert outcome.memory_status == "rejected"
        assert infer_candidate_disposition(issue) == "rejected_with_evidence"

        # Soundness check: citing caller_fn or wide multi-function read MUST FAIL _site_local_refutation!
        assert _site_local_refutation(issue, {**fact, "evidence_refs": [site_ref, caller_ref]}) is False
        assert _site_local_refutation(issue, {**fact, "evidence_refs": [wide_ref]}) is False
    finally:
        backend.close()
