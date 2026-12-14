"""End-to-end integration tests for all 10 C/C++ primitive categories and all 26 executable roles."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import threading

from click.testing import CliRunner
import pytest

from tests.test_api_directory import DocsClient
from tests.test_catalog_reviews import base, message, post_mcp, tool_request
from tests.test_resource_catalog import NATIVE, compiled
from tests.test_semantics_workflow import project
from zscope.cli.config_cli import main
from zscope.cli.serve import AssistantServer
from zscope.config.api_directory import ROLE_SECTIONS
from zscope.config.catalog_reviews import CatalogReviews
from zscope.config.project_semantics import (
    EXECUTABLE_ROLES,
    ProjectSemanticsStore,
    compiled_project_contracts,
    rebind_project_semantics,
    validate_project_semantics,
)
from zscope.config.semantics_workflow import workflow_status
from zscope.core.candidates.clang_ast_cfg import ClangAstCfgCandidateGenerator
from zscope.mcp.assistant import AssistantProvider
from zscope.orchestration.primitive_discovery import discover_project_primitives
from zscope.semantics.models import LocalPatternSemantics
from zscope.web.projects import ProjectLibrary
from zscope.web.semantics_service import SemanticsService


def test_manual_declaration_all_26_executable_roles(project, monkeypatch):
    service = project
    all_roles = [role for roles in ROLE_SECTIONS.values() for role in roles]
    assert set(all_roles) == EXECUTABLE_ROLES and len(all_roles) == 26

    symbols = [
        {
            "id": f"sym_{idx}",
            "name": f"custom_fn_{role}",
            "file": "unit.c",
            "line": idx + 1,
            "usr": f"c:@F@custom_fn_{role}",
            "signature": "void *(void *, int)",
            "parameter_count": 2,
            "build_context_id": "build-one",
        }
        for idx, role in enumerate(all_roles)
    ]
    inv_version = "inv-26-roles"
    monkeypatch.setattr(
        SemanticsService,
        "_inventory",
        lambda self: {"current": True, "version": inv_version, "symbols": symbols},
    )

    # 1. Single declaration: lock with lock_mode=shared
    code, res = service.post(
        "/api/semantics/primitive",
        {
            "version": service.status()["version"],
            "inventory_version": inv_version,
            "symbol_id": f"sym_{all_roles.index('lock')}",
            "role": "lock",
            "lock_mode": "shared",
            "carrier": "argument",
            "argument": 0,
            "condition": "always",
            "resource_family": "my_rwlock",
        },
    )
    assert code == 200, res

    # 2. Single declaration: io_acquire with return_nonnegative
    code, res = service.post(
        "/api/semantics/primitive",
        {
            "version": service.status()["version"],
            "inventory_version": inv_version,
            "symbol_id": f"sym_{all_roles.index('io_acquire')}",
            "role": "io_acquire",
            "carrier": "return",
            "condition": "return_nonnegative",
            "resource_family": "my_handle",
        },
    )
    assert code == 200, res

    # 3. Reject invalid lock_mode and reject lock_mode on non-lock role
    bad_mode, _ = service.post(
        "/api/semantics/primitive",
        {
            "version": service.status()["version"],
            "inventory_version": inv_version,
            "symbol_id": f"sym_{all_roles.index('lock')}",
            "role": "lock",
            "lock_mode": "bogus",
            "replace": True,
        },
    )
    assert bad_mode == 400
    bad_nonlock, _ = service.post(
        "/api/semantics/primitive",
        {
            "version": service.status()["version"],
            "inventory_version": inv_version,
            "symbol_id": f"sym_{all_roles.index('unlock')}",
            "role": "unlock",
            "lock_mode": "shared",
        },
    )
    assert bad_nonlock == 400

    # 4. Batch declare remaining 24 roles atomically
    remaining_items = [
        {
            "symbol_id": f"sym_{idx}",
            "role": role,
            "argument": 0,
            "condition": "return_nonnull" if role in {"allocator", "calloc", "reallocator"} else "always",
            "resource_family": f"fam_{role}",
        }
        for idx, role in enumerate(all_roles)
        if role not in {"lock", "io_acquire"}
    ]
    code, res = service.post(
        "/api/semantics/primitives",
        {
            "version": service.status()["version"],
            "inventory_version": inv_version,
            "items": remaining_items,
        },
    )
    assert code == 200 and res["declared"] == 24, res

    doc = ProjectSemanticsStore(service.location()).read(allow_unbound_primitive_proposals=True)
    validate_project_semantics(doc, allow_unbound_primitive_proposals=True)
    by_role = {row["effects"][0]["role"]: row for row in doc["interfaces"]}
    assert set(by_role) == EXECUTABLE_ROLES
    assert by_role["lock"]["effects"][0]["protocol"]["lock_mode"] == "shared"
    assert by_role["io_acquire"]["effects"][0]["protocol"]["handle_validity"]["kind"] == "nonnegative"
    assert by_role["thread_create"]["effects"][0]["domain"] == "process"
    assert by_role["callback_register"]["effects"][0]["domain"] == "callback"
    assert by_role["format_sink"]["effects"][0]["domain"] == "taint"

    # 5. Verify MCP tool schema exposes all 26 roles and lock_mode
    provider = AssistantProvider(ProjectLibrary(service.root.parent / "projects.json"))
    tools = {t["name"]: t for t in provider.list_tools()}
    decl_props = tools["zscope.semantics.declare_primitive"]["inputSchema"]["properties"]
    assert set(decl_props["role"]["enum"]) == EXECUTABLE_ROLES
    assert decl_props["lock_mode"]["enum"] == ["exclusive", "shared"]


def _mk_member(
    root: Path,
    *,
    did: str,
    name: str,
    role: str,
    csig: str,
    params: list[str] | None = None,
    entry_kind: str = "function",
    macro_form: str = "",
    member_receiver: bool = False,
    declaration_only: bool = False,
    file_name: str = "api.c",
) -> dict:
    src = root / file_name
    if not src.exists():
        src.write_text("// synthetic api source\n", encoding="utf-8")
    row = {
        "definition_id": did,
        "name": name,
        "display_name": name,
        "usr": f"c:@F@{name}" if not member_receiver else f"c:@S@Cls@F@{name}#",
        "file": str(src),
        "line": 1,
        "column": 1,
        "signature": f"{csig}",
        "canonical_signature": csig,
        "parameters": params or [],
        "role": role,
        "role_label": role,
        "entry_kind": entry_kind,
        "entry_kinds": [entry_kind],
        "builds": ["build-one"],
        "build_context_id": "build-one",
        "caller_count": 2,
        "declaration_only": declaration_only,
        "member_receiver": member_receiver,
        "aliases": [],
        "missing_evidence": [],
    }
    if macro_form:
        row["macro_form"] = macro_form
    return row


def _mk_group(category: str, name: str, members: list[dict], relations: list[dict]) -> dict:
    return {
        "id": f"api-{category}-{name}",
        "scope": "catalog_only",
        "category": category,
        "category_label": category,
        "name": name,
        "status": "directory",
        "featured": True,
        "entry_kinds": sorted({m["entry_kind"] for m in members}),
        "interfaces": members,
        "relations": relations,
        "caller_count": 2,
        "common_callers": 1,
        "file_count": 1,
        "missing_evidence": [],
    }


def _mk_rel(rid: str, members: list[dict], *, kind: str = "pair", title: str = "") -> dict:
    sep = " · " if kind == "cooperation" else (" → " if "reset" in [m["role"] for m in members] else " ↔ ")
    return {
        "id": rid,
        "member_ids": [m["definition_id"] for m in members],
        "roles": [m["role"] for m in members],
        "kind": kind,
        "builds": ["build-one"],
        "title": title or sep.join(m["name"] for m in members),
        "caller_count": 2,
        "common_callers": 1 if len(members) > 1 else 0,
        "scope": "catalog_only",
        "basis": "synthetic",
    }


def test_ten_category_support_matrix_promotable_and_blocked(tmp_path):
    cfg = tmp_path / "zscope.yaml"
    cfg.write_text("schema_version: 3\n", encoding="utf-8")
    sem_path = tmp_path / "zscope.semantics.yaml"
    doc = {
        "schema_version": "zscope.project-semantics.v1",
        "interfaces": [],
        "dispatchers": [],
        "function_pointer_bindings": [],
        "discovery_receipt": {"evidence_ref": "ev-1"},
    }
    ProjectSemanticsStore(sem_path).write(doc)
    from zscope.config.semantics_workflow import revision

    # Build representative relations across ALL 10 categories + custom + macro + cooperation
    m_alloc = _mk_member(tmp_path, did="m1", name="my_alloc", role="allocate", csig="void *(unsigned long)", params=["sz"])
    m_calloc = _mk_member(tmp_path, did="m2", name="my_calloc", role="zero", csig="void *(unsigned long, unsigned long)", params=["n", "sz"])
    m_free = _mk_member(tmp_path, did="m3", name="my_free", role="free", csig="void (void *)", params=["ptr"])
    m_mmap = _mk_member(tmp_path, did="m4", name="my_mmap", role="map", csig="void *(unsigned long)", params=["sz"])
    m_munmap = _mk_member(tmp_path, did="m5", name="my_munmap", role="unmap", csig="int (void *, unsigned long)", params=["ptr", "sz"])
    m_realloc = _mk_member(tmp_path, did="m6", name="my_realloc", role="resize", csig="void *(void *, unsigned long)", params=["ptr", "sz"])
    m_arena_a = _mk_member(tmp_path, did="m7", name="arena_alloc", role="allocate", csig="void *(struct Arena *, unsigned long)", params=["a", "sz"])
    m_arena_r = _mk_member(tmp_path, did="m8", name="arena_reset", role="reset", csig="void (struct Arena *)", params=["a"])
    m_mac_a = _mk_member(tmp_path, did="m9", name="MAC_ALLOC", role="allocate", csig="", entry_kind="macro", macro_form="pure")
    m_mac_f = _mk_member(tmp_path, did="m10", name="MAC_FREE", role="free", csig="", entry_kind="macro", macro_form="pure")

    o_create = _mk_member(tmp_path, did="o1", name="obj_create", role="create", csig="struct Obj *(int)", params=["id"])
    o_destroy = _mk_member(tmp_path, did="o2", name="obj_destroy", role="destroy", csig="void (struct Obj *)", params=["o"])
    o_adopt = _mk_member(tmp_path, did="o3", name="obj_adopt", role="transfer", csig="void (struct Owner *, struct Obj *)", params=["owner", "obj"])
    o_keep = _mk_member(tmp_path, did="o4", name="obj_keep_ref", role="hold", csig="void (struct Slot *, struct Obj *)", params=["slot", "obj"])
    o_addref = _mk_member(tmp_path, did="o5", name="msg_addref", role="retain", csig="void (struct Msg *)", params=["m"])
    o_decref = _mk_member(tmp_path, did="o6", name="msg_decref", role="drop", csig="void (struct Msg *)", params=["m"])

    h_open_i = _mk_member(tmp_path, did="h1", name="fd_open", role="open", csig="int (const char *)", params=["path"])
    h_close_i = _mk_member(tmp_path, did="h2", name="fd_close", role="close", csig="int (int)", params=["fd"])
    h_open_p = _mk_member(tmp_path, did="h3", name="dl_open", role="open", csig="void *(const char *)", params=["path"])
    h_close_p = _mk_member(tmp_path, did="h4", name="dl_close", role="close", csig="int (void *)", params=["h"])
    h_lookup = _mk_member(tmp_path, did="h5", name="handle_lookup", role="lookup", csig="void *(int)", params=["h"])

    l_lock = _mk_member(tmp_path, did="l1", name="mtx_lock", role="lock", csig="void (struct Mtx *)", params=["m"])
    l_unlock = _mk_member(tmp_path, did="l2", name="mtx_unlock", role="unlock", csig="void (struct Mtx *)", params=["m"])
    l_rdlock = _mk_member(tmp_path, did="l3", name="rw_rdlock", role="read_lock", csig="void (struct Rw *)", params=["rw"])
    l_rdunlock = _mk_member(tmp_path, did="l4", name="rw_rdunlock", role="read_unlock", csig="void (struct Rw *)", params=["rw"])
    l_try = _mk_member(tmp_path, did="l5", name="mtx_trylock", role="try", csig="int (struct Mtx *)", params=["m"])
    l_init = _mk_member(tmp_path, did="l6", name="mtx_init", role="init", csig="int (struct Mtx *)", params=["m"])
    l_dest = _mk_member(tmp_path, did="l7", name="mtx_destroy", role="destroy", csig="void (struct Mtx *)", params=["m"])
    l_state = _mk_member(tmp_path, did="l8", name="mtx_held", role="state", csig="int (struct Mtx *)", params=["m"])
    l_guard = _mk_member(tmp_path, did="l9", name="mtx_guard", role="guard", csig="void (struct Mtx *)", params=["m"])

    s_cwait = _mk_member(tmp_path, did="s1", name="cond_wait", role="wait", csig="int (struct Cond *, struct Mtx *)", params=["cv", "mtx"])
    s_csig = _mk_member(tmp_path, did="s2", name="cond_signal", role="notify", csig="int (struct Cond *)", params=["cv"])
    s_cinit = _mk_member(tmp_path, did="s3", name="cond_init", role="init", csig="int (struct Cond *)", params=["cv"])
    s_cdest = _mk_member(tmp_path, did="s4", name="cond_destroy", role="destroy", csig="void (struct Cond *)", params=["cv"])
    s_swait = _mk_member(tmp_path, did="s5", name="sem_wait", role="wait", csig="int (struct Sem *)", params=["sem"])
    s_spost = _mk_member(tmp_path, did="s6", name="sem_post", role="notify", csig="int (struct Sem *)", params=["sem"])

    t_start = _mk_member(tmp_path, did="t1", name="worker_start", role="start", csig="struct Worker *(void (*)(void *), void *)", params=["fn", "arg"], entry_kind="callback")
    t_join = _mk_member(tmp_path, did="t2", name="worker_join", role="join", csig="void (struct Worker *)", params=["w"])
    t_detach = _mk_member(tmp_path, did="t3", name="worker_detach", role="detach", csig="void (struct Worker *)", params=["w"])
    t_disp = _mk_member(tmp_path, did="t4", name="job_dispatch", role="dispatch", csig="int (struct Job *)", params=["j"])
    t_test = _mk_member(tmp_path, did="t5", name="job_test", role="test", csig="int (struct Job *)", params=["j"])
    t_cancel = _mk_member(tmp_path, did="t6", name="worker_cancel", role="cancel", csig="int (struct Worker *)", params=["w"])
    t_tls = _mk_member(tmp_path, did="t7", name="tls_get", role="tls", csig="void *(int)", params=["k"])

    c_reg = _mk_member(tmp_path, did="c1", name="hook_register", role="register", csig="int (void (*)(int))", params=["cb"], entry_kind="callback")
    c_reg2 = _mk_member(tmp_path, did="c2", name="ev_register", role="register", csig="int (void (*)(int))", params=["cb"], entry_kind="callback")
    c_unreg = _mk_member(tmp_path, did="c3", name="ev_unregister", role="unregister", csig="void (int)", params=["id"])
    c_prod = _mk_member(tmp_path, did="c4", name="q_produce", role="produce", csig="int (struct Q *, void *)", params=["q", "item"])
    c_cons = _mk_member(tmp_path, did="c5", name="q_consume", role="consume", csig="void *(struct Q *)", params=["q"])
    c_yield = _mk_member(tmp_path, did="c6", name="fiber_yield", role="yield", csig="void (void)", params=[])
    c_res = _mk_member(tmp_path, did="c7", name="fiber_resume", role="resume", csig="void (struct Fiber *)", params=["f"])

    d_copy = _mk_member(tmp_path, did="d1", name="buf_copy", role="copy", csig="void *(void *, const void *, unsigned long)", params=["dst", "src", "n"])
    d_fmt = _mk_member(tmp_path, did="d2", name="log_format", role="format", csig="int (int, const char *)", params=["lvl", "fmt"])
    d_read = _mk_member(tmp_path, did="d3", name="net_read", role="read", csig="long (int, void *, unsigned long)", params=["fd", "buf", "n"])
    d_write = _mk_member(tmp_path, did="d4", name="net_write", role="write", csig="long (int, const void *, unsigned long)", params=["fd", "buf", "n"])
    d_ser = _mk_member(tmp_path, did="d5", name="json_serialize", role="serialize", csig="int (const struct Doc *, char *)", params=["doc", "out"])

    y_spawn = _mk_member(tmp_path, did="y1", name="cmd_spawn", role="spawn", csig="int (const char *)", params=["cmd"])
    y_spawn2 = _mk_member(tmp_path, did="y2", name="proc_spawn", role="spawn", csig="int (const char *)", params=["cmd"])
    y_waitp = _mk_member(tmp_path, did="y3", name="proc_waitpid", role="wait_process", csig="int (int)", params=["pid"])
    y_sleep = _mk_member(tmp_path, did="y4", name="os_sleep", role="clock", csig="void (int)", params=["ms"])

    cpp_ctor = _mk_member(tmp_path, did="p1", name="Guard::Guard", role="construct", csig="void ()", member_receiver=True, file_name="guard.hpp")
    cpp_dtor = _mk_member(tmp_path, did="p2", name="Guard::~Guard", role="destruct", csig="void ()", member_receiver=True, file_name="guard.hpp")
    cpp_rst = _mk_member(tmp_path, did="p3", name="SmartPtr::reset", role="reset", csig="void ()", member_receiver=True, file_name="guard.hpp")

    x_beg = _mk_member(tmp_path, did="x1", name="paint_begin", role="member", csig="void (struct Canvas *)", params=["c"])
    x_com = _mk_member(tmp_path, did="x2", name="paint_commit", role="member", csig="void (struct Canvas *)", params=["c"])

    groups = [
        _mk_group(
            "memory",
            "mem",
            [m_alloc, m_calloc, m_free, m_mmap, m_munmap, m_realloc, m_arena_a, m_arena_r, m_mac_a, m_mac_f],
            [
                _mk_rel("mem_af", [m_alloc, m_free]),
                _mk_rel("mem_zf", [m_calloc, m_free]),
                _mk_rel("mem_mm", [m_mmap, m_munmap]),
                _mk_rel("mem_rs", [m_realloc], kind="single"),
                _mk_rel("mem_ar", [m_arena_a, m_arena_r]),
                _mk_rel("mem_mac", [m_mac_a, m_mac_f]),
                _mk_rel("mem_coop", [m_alloc, m_calloc, m_free], kind="cooperation"),
            ],
        ),
        _mk_group(
            "objects",
            "obj",
            [o_create, o_destroy, o_adopt, o_keep, o_addref, o_decref],
            [
                _mk_rel("obj_cd", [o_create, o_destroy]),
                _mk_rel("obj_tr", [o_adopt], kind="single"),
                _mk_rel("obj_hd", [o_keep], kind="single"),
                _mk_rel("obj_rc", [o_addref, o_decref]),
            ],
        ),
        _mk_group(
            "handles",
            "hdl",
            [h_open_i, h_close_i, h_open_p, h_close_p, h_lookup],
            [
                _mk_rel("hdl_i", [h_open_i, h_close_i]),
                _mk_rel("hdl_p", [h_open_p, h_close_p]),
                _mk_rel("hdl_q", [h_lookup], kind="single"),
            ],
        ),
        _mk_group(
            "locks",
            "mtx",
            [l_lock, l_unlock, l_rdlock, l_rdunlock, l_try, l_init, l_dest, l_state, l_guard],
            [
                _mk_rel("lck_lu", [l_lock, l_unlock]),
                _mk_rel("lck_rw", [l_rdlock, l_rdunlock]),
                _mk_rel("lck_try", [l_try, l_unlock]),
                _mk_rel("lck_id", [l_init, l_dest]),
                _mk_rel("lck_st", [l_state], kind="single"),
                _mk_rel("lck_gd", [l_guard], kind="single"),
            ],
        ),
        _mk_group(
            "sync",
            "cond",
            [s_cwait, s_csig, s_cinit, s_cdest],
            [
                _mk_rel("syn_cw", [s_cwait, s_csig]),
                _mk_rel("syn_ci", [s_cinit, s_cdest]),
            ],
        ),
        _mk_group("sync", "sem", [s_swait, s_spost], [_mk_rel("syn_sem", [s_swait, s_spost])]),
        _mk_group(
            "threads",
            "thr",
            [t_start, t_join, t_detach, t_disp, t_test, t_cancel, t_tls],
            [
                _mk_rel("thr_sj", [t_start, t_join]),
                _mk_rel("thr_sd", [t_start, t_detach]),
                _mk_rel("thr_dt", [t_disp, t_test]),
                _mk_rel("thr_cn", [t_cancel], kind="single"),
                _mk_rel("thr_tl", [t_tls], kind="single"),
            ],
        ),
        _mk_group(
            "callbacks",
            "cb",
            [c_reg, c_reg2, c_unreg, c_prod, c_cons, c_yield, c_res],
            [
                _mk_rel("cb_reg", [c_reg], kind="single"),
                _mk_rel("cb_ru", [c_reg2, c_unreg]),
                _mk_rel("cb_q", [c_prod, c_cons]),
                _mk_rel("cb_fib", [c_yield, c_res]),
            ],
        ),
        _mk_group(
            "data",
            "io",
            [d_copy, d_fmt, d_read, d_write, d_ser],
            [
                _mk_rel("dat_cp", [d_copy], kind="single"),
                _mk_rel("dat_fm", [d_fmt], kind="single"),
                _mk_rel("dat_rw", [d_read, d_write]),
                _mk_rel("dat_sr", [d_ser], kind="single"),
            ],
        ),
        _mk_group(
            "system",
            "sys",
            [y_spawn, y_spawn2, y_waitp, y_sleep],
            [
                _mk_rel("sys_sp", [y_spawn], kind="single"),
                _mk_rel("sys_sw", [y_spawn2, y_waitp]),
                _mk_rel("sys_cl", [y_sleep], kind="single"),
            ],
        ),
        _mk_group(
            "cpp",
            "Guard",
            [cpp_ctor, cpp_dtor, cpp_rst],
            [
                _mk_rel("cpp_cd", [cpp_ctor, cpp_dtor]),
                _mk_rel("cpp_rs", [cpp_rst], kind="single"),
            ],
        ),
        _mk_group("custom", "paint", [x_beg, x_com], [_mk_rel("cus_bc", [x_beg, x_com])]),
    ]
    receipt = {"api_directory": {"groups": groups, "details": {}, "summary": {}}}
    reviews = CatalogReviews(cfg, receipt, document=doc)

    expected_promotable = {
        "api:mem_af": {"allocator", "deallocator"},
        "api:mem_zf": {"calloc", "deallocator"},
        "api:mem_mm": {"allocator", "deallocator"},
        "api:mem_rs": {"reallocator"},
        "api:obj_cd": {"allocator", "deallocator"},
        "api:obj_tr": {"ownership_transfer"},
        "api:obj_hd": {"reference_retention"},
        "api:hdl_i": {"io_acquire", "io_release"},
        "api:hdl_p": {"io_acquire", "io_release"},
        "api:lck_lu": {"lock", "unlock"},
        "api:lck_rw": {"lock", "unlock"},
        "api:lck_try": {"lock", "unlock"},
        "api:lck_id": {"lock_init", "lock_destroy"},
        "api:lck_st": {"lock_state"},
        "api:syn_cw": {"lock_wait", "condition_signal"},
        "api:syn_ci": {"condition_init", "condition_destroy"},
        "api:thr_sj": {"thread_create", "thread_release"},
        "api:thr_sd": {"thread_create", "thread_release"},
        "api:cb_reg": {"callback_register"},
        "api:dat_cp": {"copy"},
        "api:dat_fm": {"format_sink"},
        "api:dat_rw": {"recv_source", "send_sink"},
        "api:sys_sp": {"command_sink"},
    }
    expected_blocked = {
        "api:mem_ar": "bulk_domain_reclamation_consumer",
        "api:mem_mac": "macro_definition_not_promotable",
        "api:mem_coop": "cooperation_summary_not_atomic",
        "api:obj_rc": "custom_refcount_protocol_consumer",
        "api:hdl_q": "read_only_query_no_lifecycle_effect",
        "api:lck_gd": "scoped_lock_guard_consumer",
        "api:syn_sem": "custom_sync_semaphore_or_event_consumer",
        "api:thr_dt": "task_scheduler_async_consumer",
        "api:thr_cn": "thread_cancellation_consumer",
        "api:thr_tl": "tls_lifecycle_consumer",
        "api:cb_ru": "callback_unregister_consumer",
        "api:cb_q": "async_queue_protocol_consumer",
        "api:cb_fib": "coroutine_context_switch_consumer",
        "api:dat_sr": "data_transform_protocol_consumer",
        "api:sys_sw": "process_reap_lifecycle_consumer",
        "api:sys_cl": "system_operation_consumer",
        "api:cpp_cd": "cpp_raii_scope_lifecycle_consumer",
        "api:cpp_rs": "cpp_smart_ptr_move_reset_consumer",
        "api:cus_bc": "custom_protocol_role_mapping",
    }

    assert set(reviews.relations) == set(expected_promotable) | set(expected_blocked)

    for key, expected_roles in expected_promotable.items():
        sup = reviews.relations[key]["support"]
        assert sup["can_promote"] is True, (key, sup)
        assert set(sup["executable_roles"].values()) == expected_roles, (key, sup)

    for key, gap_code in expected_blocked.items():
        sup = reviews.relations[key]["support"]
        assert sup["can_promote"] is False, (key, sup)
        assert sup["level"] == "catalog_only", (key, sup)
        assert any(m["code"] == gap_code and m["blocking"] for m in sup["missing_capabilities"]), (
            key,
            gap_code,
            sup["missing_capabilities"],
        )

    # Promote all 23 promotable relations across all 9 executable categories (including shared endpoints!)
    promo_items = [
        {"key": key, "row_version": reviews.relations[key]["row_version"], "action": "promote"}
        for key in expected_promotable
    ]
    result = reviews.promote(
        {"evidence_version": "ev-1", "items": promo_items},
        doc,
        path=sem_path,
        expected_revision=revision(sem_path),
        target_id="t1",
        source="web",
    )
    assert result["saved"] is True and result["count"] == len(expected_promotable)

    saved_doc = ProjectSemanticsStore(sem_path).read(allow_unbound_primitive_proposals=False)
    after = CatalogReviews(cfg, receipt, document=saved_doc)
    counts = after.directory_contract_counts()
    assert counts["promoted"] == len(expected_promotable)
    assert counts["catalog_only"] == len(expected_blocked)

    # Shared endpoint my_free is merged across my_alloc and my_calloc; my_unlock across lock and trylock; worker_start across join and detach
    free_rows = [r for r in saved_doc["interfaces"] if r["selector"]["name"] == "my_free"]
    assert len(free_rows) == 1 and set(free_rows[0]["catalog_pair_keys"]) == {"api:mem_af", "api:mem_zf"}
    start_rows = [r for r in saved_doc["interfaces"] if r["selector"]["name"] == "worker_start"]
    assert len(start_rows) == 1 and set(start_rows[0]["catalog_pair_keys"]) == {"api:thr_sj", "api:thr_sd"}

    # Ignoring a promoted relation is blocked until demoted
    with pytest.raises(ValueError, match="请先撤销正式契约"):
        after.review(
            {
                "evidence_version": "ev-1",
                "items": [
                    {
                        "key": "api:lck_lu",
                        "row_version": after.relations["api:lck_lu"]["row_version"],
                        "decision": "ignored",
                    }
                ],
            },
            source="web",
        )

    # Demote all 23 relations cleanly
    demote_items = [
        {"key": key, "row_version": after.relations[key]["row_version"], "action": "demote"}
        for key in expected_promotable
    ]
    demoted = after.promote(
        {"evidence_version": "ev-1", "items": demote_items},
        saved_doc,
        path=sem_path,
        expected_revision=revision(sem_path),
        target_id="t1",
        source="web",
    )
    assert demoted["saved"] is True
    assert ProjectSemanticsStore(sem_path).read()["interfaces"] == []


TEN_CATEGORY_C_SOURCE = r"""
#include <stddef.h>
#include <stdarg.h>

typedef struct MyMtx { int locked; } MyMtx;
void my_mtx_lock(MyMtx *m) { if (m) m->locked = 1; }
void my_mtx_unlock(MyMtx *m) { if (m) m->locked = 0; }

typedef struct MyWorker { int running; } MyWorker;
static MyWorker g_worker;
MyWorker *my_worker_start(void (*fn)(void *), void *arg) {
    if (!fn) return 0;
    (void)arg;
    g_worker.running = 1;
    return &g_worker;
}
void my_worker_join(MyWorker *w) {
    if (w) w->running = 0;
}

typedef struct MyDl { int active; } MyDl;
static MyDl g_dl;
MyDl *my_dl_open(const char *path) {
    if (!path) return 0;
    g_dl.active = 1;
    return &g_dl;
}
void my_dl_close(MyDl *dl) {
    if (dl) dl->active = 0;
}

int my_log_format(int level, const char *fmt, ...) {
    (void)level;
    return fmt ? 1 : 0;
}

int my_cmd_spawn(const char *cmd) {
    return cmd ? 0 : -1;
}

typedef struct MySem { int val; } MySem;
int my_sem_wait(MySem *s) { if (!s) return -1; s->val--; return 0; }
int my_sem_post(MySem *s) { if (!s) return -1; s->val++; return 0; }

typedef struct MyQueue { void *slot; } MyQueue;
int my_queue_produce(MyQueue *q, void *item) { if (!q) return -1; q->slot = item; return 0; }
void *my_queue_consume(MyQueue *q) { if (!q) return 0; void *x = q->slot; q->slot = 0; return x; }

static void worker_entry(void *arg) { (void)arg; }

void ok_lock(MyMtx *m) {
    my_mtx_lock(m);
    my_mtx_unlock(m);
}

void leak_lock(MyMtx *m, int flag) {
    my_mtx_lock(m);
    if (flag) return;
    my_mtx_unlock(m);
}

void ok_thread(void *arg) {
    MyWorker *w = my_worker_start(worker_entry, arg);
    if (!w) return;
    my_worker_join(w);
}

void leak_thread(void *arg) {
    MyWorker *w = my_worker_start(worker_entry, arg);
    if (!w) return;
    return;
}

void double_thread(void *arg) {
    MyWorker *w = my_worker_start(worker_entry, arg);
    if (!w) return;
    my_worker_join(w);
    my_worker_join(w);
}

void ok_dl(const char *p) {
    MyDl *dl = my_dl_open(p);
    if (!dl) return;
    my_dl_close(dl);
}

void leak_dl(const char *p) {
    MyDl *dl = my_dl_open(p);
    if (!dl) return;
    return;
}

int ok_fmt(int n) {
    return my_log_format(1, "count=%d", n);
}

int bad_fmt(const char *user_msg) {
    return my_log_format(1, user_msg);
}

int ok_cmd(void) {
    return my_cmd_spawn("/bin/true");
}

int bad_cmd(const char *user_cmd) {
    return my_cmd_spawn(user_cmd);
}

void use_blocked(MySem *s, MyQueue *q, void *item) {
    my_sem_wait(s);
    my_queue_produce(q, item);
    (void)my_queue_consume(q);
    my_sem_post(s);
}
"""


@NATIVE
def test_real_clang_ten_category_discovery_promotion_and_static_detection(project):
    service = project
    config, index = compiled(service, {"unit.c": TEN_CATEGORY_C_SOURCE})
    try:
        discover_project_primitives(config, index, llm_client=DocsClient())

        status_code, page = service.get("/api/semantics/entries", "state=interfaces&page=1")
        assert status_code == 200
        by_title = {r["title"]: r for r in page["relation_reviews"]}
        assert "my_mtx_lock ↔ my_mtx_unlock" in by_title, list(by_title)
        assert "my_worker_start ↔ my_worker_join" in by_title, list(by_title)
        assert "my_dl_open ↔ my_dl_close" in by_title, list(by_title)
        assert "my_log_format" in by_title, list(by_title)
        assert "my_cmd_spawn" in by_title, list(by_title)
        assert "my_sem_wait ↔ my_sem_post" in by_title, list(by_title)
        assert "my_queue_produce ↔ my_queue_consume" in by_title, list(by_title)

        # Verify promotable vs honestly blocked across real Clang-discovered relations
        for title in (
            "my_mtx_lock ↔ my_mtx_unlock",
            "my_worker_start ↔ my_worker_join",
            "my_dl_open ↔ my_dl_close",
            "my_log_format",
            "my_cmd_spawn",
        ):
            assert by_title[title]["support"]["can_promote"] is True, (title, by_title[title]["support"])

        assert by_title["my_sem_wait ↔ my_sem_post"]["support"]["can_promote"] is False
        assert by_title["my_queue_produce ↔ my_queue_consume"]["support"]["can_promote"] is False

        # Verify CLI & MCP parity on relation_reviews
        provider = AssistantProvider(ProjectLibrary(service.root.parent / "projects.json"))
        project_id = provider.library.open(str(service.config_path))["project"]["project_id"]
        mcp_page = provider.call_tool(
            "semantics.entries", {"project_id": project_id, "state": "interfaces"}
        )
        cli_json = CliRunner().invoke(
            main,
            ["review-semantics", "--config", str(service.config_path), "--catalog", "interfaces", "--json"],
        )
        assert cli_json.exit_code == 0, cli_json.output
        assert json.loads(cli_json.output)["relation_reviews"] == page["relation_reviews"] == mcp_page["relation_reviews"]

        cli_text = CliRunner().invoke(
            main,
            ["review-semantics", "--config", str(service.config_path), "--catalog", "interfaces"],
        )
        assert cli_text.exit_code == 0 and "my_mtx_lock ↔ my_mtx_unlock" in cli_text.output
        assert "缺失/受限能力" in cli_text.output

        # Promote locks, threads, handles, data(format_sink) via HTTP; promote system(command_sink) via MCP human confirmation!
        promote_titles = [
            "my_mtx_lock ↔ my_mtx_unlock",
            "my_worker_start ↔ my_worker_join",
            "my_dl_open ↔ my_dl_close",
            "my_log_format",
        ]
        code, res = service.post(
            "/api/semantics/recommendations/promote",
            {
                **base(service),
                "items": [
                    {
                        "key": by_title[t]["key"],
                        "row_version": by_title[t]["row_version"],
                        "action": "promote",
                    }
                    for t in promote_titles
                ],
            },
        )
        assert code == 200 and res["saved"] is True, res

        # Promote my_cmd_spawn through MCP ReviewInbox human selection (never default-selected!)
        with AssistantServer(("127.0.0.1", 0), provider) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                url = "http://127.0.0.1:" + str(server.server_port)
                init = {
                    "jsonrpc": "2.0",
                    "method": "initialize",
                    "id": 1,
                    "params": {"protocolVersion": "2025-06-18", "capabilities": {"elicitation": {}}},
                }
                with post_mcp(url, init) as response:
                    session = response.headers["Mcp-Session-Id"]
                cmd_rel = by_title["my_cmd_spawn"]
                promo_args = {
                    "project_id": project_id,
                    **base(service),
                    "items": [
                        {
                            "key": cmd_rel["key"],
                            "row_version": cmd_rel["row_version"],
                            "action": "promote",
                            "note": "经 MCP 人工确认转正",
                        }
                    ],
                }
                with post_mcp(url, tool_request("promote_recommendations", promo_args), session) as response:
                    proposal = message(response)["result"]["structuredContent"]["confirmation"]
                confirm_args = {"project_id": project_id, "review_id": proposal["review_id"]}
                with post_mcp(url, tool_request("confirm_review", confirm_args), session) as response:
                    question = message(response)
                    props = question["params"]["requestedSchema"]["properties"]
                    assert props["item_1"]["default"] is False
                    assert "command_sink" in props["item_1"]["description"]
                    with post_mcp(
                        url,
                        {
                            "jsonrpc": "2.0",
                            "id": question["id"],
                            "result": {"action": "accept", "content": {"item_1": True}},
                        },
                        session,
                    ) as accepted:
                        assert accepted.status == 202
                    saved = message(response)["result"]["structuredContent"]
                    assert saved["state"] == "saved" and saved["saved"] is True
            finally:
                server.shutdown()
                thread.join()

        # Workflow stays ready immediately after 10-category promotions!
        doc = ProjectSemanticsStore(service.location()).read()
        wf = workflow_status(doc, service.root, service.config_path, scan=True)
        assert wf["discovery_current"] is True
        assert wf["ready"] is True, wf

        # Rebind promoted contracts against real Clang 18 facts
        rebound_doc, audit = rebind_project_semantics(
            doc,
            project_root=service.root,
            code_index=index,
            target_id=str(getattr(config.project, "target_id", "") or ""),
        )
        assert not audit["unresolved"], audit
        assert audit["ready"] is True, audit

        build_id = audit["build_context_ids"][0]
        compiled_contracts = compiled_project_contracts(rebound_doc, build_context_id=build_id)
        promoted_names = {c["symbol"]["name"] for c in compiled_contracts}
        assert {
            "my_mtx_lock",
            "my_mtx_unlock",
            "my_worker_start",
            "my_worker_join",
            "my_dl_open",
            "my_dl_close",
            "my_log_format",
            "my_cmd_spawn",
        } <= promoted_names

        # Run ClangAstCfgCandidateGenerator with the promoted 10-category contracts!
        semantics = LocalPatternSemantics()
        semantics.merge_overlay({"api_contracts": compiled_contracts})
        generator = ClangAstCfgCandidateGenerator(
            semantics,
            program_facts_provider=lambda fn, fp: index.get_function_program_facts(
                fn, fp, build_context_id=build_id
            ),
        )

        def scan_func(fn_name: str) -> list[dict]:
            impl = index.get_function_impl(fn_name, file_path="unit.c")
            assert impl, f"missing function {fn_name}"
            return generator.generate_issues(fn_name, impl["code"], impl["file"])

        # Locks: leak_lock detected, ok_lock clean
        assert not [i for i in scan_func("ok_lock") if "lock" in str(i.get("defect_class", ""))]
        assert any(
            i.get("defect_class") in {"lock_leak", "missing_unlock"}
            or "unlock" in str(i.get("rule_id", "")).lower()
            for i in scan_func("leak_lock")
        ), scan_func("leak_lock")

        # Threads (custom thread_create/thread_release): leak + double join detected, ok_thread clean
        assert not [i for i in scan_func("ok_thread") if i["defect_class"] in {"memory_leak", "fd_leak", "double_free"}]
        leak_thread_issues = scan_func("leak_thread")
        worker_contracts = [c for c in compiled_contracts if c["symbol"]["name"] == "my_worker_start"]
        assert any(i["defect_class"] in {"memory_leak", "fd_leak"} for i in leak_thread_issues), (
            f"issues={leak_thread_issues!r} carrier={worker_contracts[0]['carrier']!r} "
            f"ret_acq={'my_worker_start' in generator._return_acquirers} "
            f"out_acq={'my_worker_start' in generator._out_param_acquirers} "
            f"find={[(c.role, c.carrier.kind) for c in semantics.contracts.find('my_worker_start')]}"
        )
        assert any(i["defect_class"] == "double_free" for i in scan_func("double_thread")), scan_func("double_thread")

        # Handles: leak_dl detected, ok_dl clean
        assert not [i for i in scan_func("ok_dl") if i["defect_class"] in {"memory_leak", "fd_leak", "double_free"}]
        assert any(i["defect_class"] in {"memory_leak", "fd_leak"} for i in scan_func("leak_dl")), scan_func("leak_dl")

        # Data (format_sink): bad_fmt detected, ok_fmt clean
        assert not [i for i in scan_func("ok_fmt") if "format" in str(i.get("defect_class", "")) or "format" in str(i.get("rule_id", ""))]
        assert any(
            "format" in str(i.get("defect_class", "")).lower()
            or "format" in str(i.get("rule_id", "")).lower()
            for i in scan_func("bad_fmt")
        ), scan_func("bad_fmt")

        # System (command_sink): verify native matcher detects non-literal bad_cmd and ignores literal ok_cmd
        from zscope.core.candidates.adapters import clang_native_matcher_candidates_from_program_facts
        from zscope.semantics.call_context import bind_call_context

        ok_pf = index.get_function_program_facts("ok_cmd", "unit.c", build_context_id=build_id)
        bad_pf = index.get_function_program_facts("bad_cmd", "unit.c", build_context_id=build_id)
        with bind_call_context({"func_name": "ok_cmd", "file_path": "unit.c", "program_facts": ok_pf}, semantics.contracts):
            ok_cmd_cands = clang_native_matcher_candidates_from_program_facts(
                "ok_cmd", "unit.c", ok_pf, semantics
            )
        with bind_call_context({"func_name": "bad_cmd", "file_path": "unit.c", "program_facts": bad_pf}, semantics.contracts):
            bad_cmd_cands = clang_native_matcher_candidates_from_program_facts(
                "bad_cmd", "unit.c", bad_pf, semantics
            )
        assert not [c for c in ok_cmd_cands if c.get("defect_class") == "command_injection"], ok_cmd_cands
        assert any(c.get("defect_class") == "command_injection" for c in bad_cmd_cands), bad_cmd_cands
    finally:
        index.close()


@NATIVE
@pytest.mark.skipif(
    not os.environ.get("ZSCOPE_UI_PLAYWRIGHT_MODULE"), reason="Linux Playwright required"
)
def test_browser_ten_category_directory_promotion(project):
    service = project
    config, index = compiled(service, {"unit.c": TEN_CATEGORY_C_SOURCE})
    try:
        discover_project_primitives(config, index, llm_client=DocsClient())
    finally:
        index.close()

    provider = AssistantProvider(ProjectLibrary(service.root.parent / "projects.json"))
    project_id = provider.library.open(str(service.config_path))["project"]["project_id"]
    with AssistantServer(("127.0.0.1", 0), provider) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_port}/?project={project_id}#tab=semantics"
            subprocess.run(
                ["node", "tests/fixtures/ten_category_promotion.cjs", url],
                timeout=80,
                check=True,
            )
        finally:
            server.shutdown()
            thread.join()

    # After promote + demote cycle in UI, zscope.semantics.yaml has no leftover promoted interfaces
    assert ProjectSemanticsStore(service.location()).read()["interfaces"] == []
