"""Tests for structured protocol specs, per-pair capability gaps, and formal contract promotion."""

from __future__ import annotations

import json
import os
import subprocess
import threading

from click.testing import CliRunner
import pytest

from zscope.cli.config_cli import main
from zscope.config.catalog_reviews import CatalogReviews
from zscope.config.config import ConfigLoader
from zscope.config.project_semantics import (
    ProjectSemanticsStore,
    compiled_project_contracts,
    rebind_project_semantics,
)
from zscope.config.semantics_workflow import workflow_status
from zscope.core.candidates.clang_ast_cfg import ClangAstCfgCandidateGenerator
from zscope.cli.serve import AssistantServer
from zscope.mcp.assistant import AssistantProvider
from zscope.orchestration.primitive_discovery import discover_project_primitives
from zscope.semantics.models import LocalPatternSemantics
from zscope.web.projects import ProjectLibrary
from zscope.web.semantics_service import SemanticsService

from tests.test_catalog_reviews import base, cards, message, post_mcp, project, synthetic_receipt, tool_request
from tests.test_resource_catalog import Choose, NATIVE, compiled


def _real_pair_group(
    root,
    *,
    group_id: str,
    family: str,
    protocol: str,
    acquire: dict,
    release: dict,
    pair_id: str = "p1",
    condition: str = "仅限同一归属实例",
    carrier: str = "pointer",
    output_parameter: str | None = None,
    paired_callers: int = 2,
    counterexamples: list | None = None,
    reason: str = "",
):
    acq_file = root / acquire["file"]
    acq_file.parent.mkdir(parents=True, exist_ok=True)
    if not acq_file.exists():
        acq_file.write_text(f"// {acquire['name']}\n", encoding="utf-8")
    rel_file = root / release["file"]
    rel_file.parent.mkdir(parents=True, exist_ok=True)
    if not rel_file.exists():
        rel_file.write_text(f"// {release['name']}\n", encoding="utf-8")
    acq = {
        "definition_id": f"{group_id}-acq",
        "build_context_id": "build-one",
        "caller_count": 3,
        "paired_callers": paired_callers,
        "file_count": 1,
        "module_count": 1,
        "declaration_only": False,
        "macro_names": [],
        "macro_definitions": [],
        **acquire,
        "file": str(acq_file),
    }
    acq.setdefault("variants", [{"build_context_id": acq["build_context_id"], "usr": acq["usr"]}])
    rel = {
        "definition_id": f"{group_id}-rel",
        "build_context_id": "build-one",
        "caller_count": 3,
        "paired_callers": paired_callers,
        "file_count": 1,
        "module_count": 1,
        "declaration_only": False,
        "macro_names": [],
        "macro_definitions": [],
        **release,
        "file": str(rel_file),
    }
    rel.setdefault("variants", [{"build_context_id": rel["build_context_id"], "usr": rel["usr"]}])
    pair = {
        "id": pair_id,
        "kind": protocol,
        "acquire": acq["name"],
        "acquire_id": acq["definition_id"],
        "release": rel["name"],
        "release_id": rel["definition_id"],
        "caller_count": 3,
        "paired_callers": paired_callers,
        "file_count": 1,
        "module_count": 1,
        "condition": condition,
        "reason": reason or "源码事实确认",
        "carrier": carrier,
        "counterexamples": counterexamples or [],
        **({"output_parameter": output_parameter} if output_parameter else {}),
    }
    return {
        "id": group_id,
        "status": "recommended",
        "protocol": protocol,
        "resource_family": family,
        "build_context_id": "build-one",
        "caller_count": 3,
        "paired_callers": paired_callers,
        "file_count": 1,
        "interfaces": [acq, rel],
        "primary_pairs": [pair],
        "other_pairs": [],
        "missing_evidence": [],
    }


def _pool_and_arena_groups(root):
    src = root / "pool.c"
    src.write_text(
        "typedef struct Pool { void *head; } Pool;\n"
        "typedef struct Arena { char *cur; } Arena;\n"
        "void *PoolBorrow(Pool *pool, unsigned long sz) { (void)sz; return pool->head; }\n"
        "void PoolReturn(Pool *pool, void *ptr) { pool->head = ptr; }\n"
        "void *ArenaAlloc(Arena *arena, unsigned long sz) { (void)sz; return arena->cur; }\n"
        "void ArenaReset(Arena *arena) { arena->cur = 0; }\n",
        encoding="utf-8",
    )
    pool_group = _real_pair_group(
        root,
        group_id="g-pool",
        family="record:c:@S@Pool",
        protocol="pool",
        acquire={
            "name": "PoolBorrow",
            "usr": "c:@F@PoolBorrow",
            "file": "pool.c",
            "signature": "void *(struct Pool *, unsigned long)",
            "parameters": ["pool", "sz"],
            "return_kind": "pointer",
            "domain_name": "pool",
            "domain_index": 0,
            "macro_names": ["POOL_BORROW"],
        },
        release={
            "name": "PoolReturn",
            "usr": "c:@F@PoolReturn",
            "file": "pool.c",
            "signature": "void (struct Pool *, void *)",
            "parameters": ["pool", "ptr"],
            "return_kind": "void",
            "domain_name": "pool",
            "domain_index": 0,
        },
    )
    arena_group = _real_pair_group(
        root,
        group_id="g-arena",
        family="record:c:@S@Arena",
        protocol="bulk_reset",
        condition="仅回收追加页，保留首页基块",
        carrier="",
        acquire={
            "name": "ArenaAlloc",
            "usr": "c:@F@ArenaAlloc",
            "file": "pool.c",
            "signature": "void *(struct Arena *, unsigned long)",
            "parameters": ["arena", "sz"],
            "return_kind": "pointer",
            "domain_name": "arena",
            "domain_index": 0,
        },
        release={
            "name": "ArenaReset",
            "usr": "c:@F@ArenaReset",
            "file": "pool.c",
            "signature": "void (struct Arena *)",
            "parameters": ["arena"],
            "return_kind": "void",
            "domain_name": "arena",
            "domain_index": 0,
        },
    )
    return [pool_group, arena_group]


@pytest.fixture
def promo_catalog(project, monkeypatch):
    synthetic_receipt(project, monkeypatch, recommended_groups=_pool_and_arena_groups(project.root))
    return project


@pytest.fixture
def promo_assistant(promo_catalog):
    provider = AssistantProvider(ProjectLibrary(promo_catalog.root.parent / "projects.json"))
    project_id = provider.library.open(str(promo_catalog.config_path))["project"]["project_id"]
    with AssistantServer(("127.0.0.1", 0), provider) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield "http://127.0.0.1:" + str(server.server_port), project_id, provider
        finally:
            server.shutdown()
            thread.join()


def test_structured_protocol_spec_and_support_matrix(project, monkeypatch):
    service = project
    tmp_path = project.root

    groups = [
        *_pool_and_arena_groups(tmp_path),
        _real_pair_group(
            tmp_path,
            group_id="g-handle",
            family="record:c:@S@HandleTable",
            protocol="handle",
            condition="返回非负句柄 >= 0；失败返回 -1",
            carrier="integer",
            acquire={
                "name": "HandleOpen",
                "usr": "c:@F@HandleOpen",
                "file": "handle.c",
                "signature": "int (struct HandleTable *)",
                "parameters": ["tbl"],
                "return_kind": "integer",
                "domain_name": "tbl",
                "domain_index": 0,
                "returns": ["-1", "slot"],
            },
            release={
                "name": "HandleClose",
                "usr": "c:@F@HandleClose",
                "file": "handle.c",
                "signature": "int (struct HandleTable *, int)",
                "parameters": ["tbl", "fd"],
                "return_kind": "integer",
                "domain_name": "tbl",
                "domain_index": 0,
            },
        ),
        _real_pair_group(
            tmp_path,
            group_id="g-member",
            family="record:c:@S@CppPool",
            protocol="pool",
            acquire={
                "name": "CppPool::take",
                "usr": "c:@S@CppPool@F@take#",
                "file": "cpp_pool.cpp",
                "signature": "void *()",
                "parameters": [],
                "return_kind": "pointer",
                "domain_name": "this",
                "member_receiver": True,
            },
            release={
                "name": "CppPool::put",
                "usr": "c:@S@CppPool@F@put#*v#",
                "file": "cpp_pool.cpp",
                "signature": "void (void *)",
                "parameters": ["ptr"],
                "return_kind": "void",
                "domain_name": "this",
                "member_receiver": True,
            },
        ),
        _real_pair_group(
            tmp_path,
            group_id="g-decl",
            family="opaque:lib:ext",
            protocol="allocation",
            acquire={
                "name": "ExtAlloc",
                "usr": "c:@F@ExtAlloc",
                "file": "ext.h",
                "signature": "void *(unsigned long)",
                "parameters": ["sz"],
                "return_kind": "pointer",
                "declaration_only": True,
            },
            release={
                "name": "ExtFree",
                "usr": "c:@F@ExtFree",
                "file": "ext.h",
                "signature": "void (void *)",
                "parameters": ["ptr"],
                "return_kind": "void",
                "declaration_only": True,
            },
        ),
        _real_pair_group(
            tmp_path,
            group_id="g-unknown-pool",
            family="opaque:mystery:pool",
            protocol="pool",
            acquire={
                "name": "MystAlloc",
                "usr": "c:@F@MystAlloc",
                "file": "myst.c",
                "signature": "void *(void *, unsigned long)",
                "parameters": ["ctx", "sz"],
                "return_kind": "pointer",
                "domain_name": "",
            },
            release={
                "name": "MystFree",
                "usr": "c:@F@MystFree",
                "file": "myst.c",
                "signature": "void (void *, void *)",
                "parameters": ["ctx", "ptr"],
                "return_kind": "void",
                "domain_name": "",
            },
        ),
    ]
    synthetic_receipt(service, monkeypatch, recommended_groups=groups)
    data = cards(service)
    by_acq = {r["acquire"]: r for r in data["pair_reviews"]}

    # Pool pair
    pool = by_acq["PoolBorrow"]
    assert pool["protocol_spec"]["ownership_domain"] == {
        "kind": "parameter",
        "domain_name": "pool",
        "acquire_param_index": 0,
        "release_param_index": 0,
        "global_name": "",
        "same_instance_required": True,
    }
    assert pool["protocol_spec"]["release_carrier"] == {"kind": "argument", "argument_index": 1}
    assert pool["support"]["level"] == "partial_executable"
    assert pool["support"]["can_promote"] is True
    assert pool["support"]["executable_roles"] == {"acquire": "allocator", "release": "deallocator"}
    missing_codes = {m["code"] for m in pool["support"]["missing_capabilities"]}
    assert {"pool_slot_generation_and_capacity", "macro_entry_wrapper_binding"} <= missing_codes
    assert not any(m["blocking"] for m in pool["support"]["missing_capabilities"])

    # Arena bulk_reset with additional pages hint
    arena = by_acq["ArenaAlloc"]
    assert arena["protocol_spec"]["reclamation_scope"]["kind"] == "additional_pages_only"
    assert arena["protocol_spec"]["reclamation_scope"]["retains_container"] is True
    assert arena["protocol_spec"]["release_carrier"] == {"kind": "domain_only", "argument_index": None}
    assert arena["support"]["level"] == "catalog_only"
    assert arena["support"]["can_promote"] is False
    arena_blocking = {
        m["code"] for m in arena["support"]["missing_capabilities"] if m["blocking"]
    }
    assert {"bulk_domain_reclamation_consumer", "partial_page_reclamation_scope"} <= arena_blocking

    # Handle pair
    handle = by_acq["HandleOpen"]
    assert handle["protocol_spec"]["handle_validity"] == {
        "kind": "nonnegative",
        "invalid_value": -1,
        "close_on_error": "unknown",
    }
    assert handle["protocol_spec"]["release_carrier"] == {"kind": "argument", "argument_index": 1}
    assert handle["support"]["can_promote"] is True
    assert handle["support"]["executable_roles"] == {"acquire": "io_acquire", "release": "io_release"}
    handle_missing = {m["code"] for m in handle["support"]["missing_capabilities"]}
    assert {"handle_table_slot_state_and_dup", "handle_close_error_semantics"} <= handle_missing

    # C++ member receiver blocked honestly
    member = by_acq["CppPool::take"]
    assert member["protocol_spec"]["ownership_domain"]["kind"] == "member_receiver"
    assert member["support"]["can_promote"] is False
    assert any(
        m["code"] == "member_receiver_domain_binding" and m["blocking"]
        for m in member["support"]["missing_capabilities"]
    )

    # Declaration-only pair uses external_model basis
    ext = by_acq["ExtAlloc"]
    assert ext["support"]["can_promote"] is True
    assert ext["support"]["contract_basis"] == "external_model"
    assert any(
        m["code"] == "external_declaration_assumption" and not m["blocking"]
        for m in ext["support"]["missing_capabilities"]
    )

    # Unknown pool domain starts blocked, then editing protocol_spec unlocks promotion!
    myst = by_acq["MystAlloc"]
    assert myst["support"]["can_promote"] is False
    assert any(
        m["code"] == "ownership_domain_binding" and m["blocking"]
        for m in myst["support"]["missing_capabilities"]
    )
    # Invalid out-of-range param index rejected
    code, _ = service.post(
        "/api/semantics/recommendations",
        {
            **base(service),
            "items": [
                {
                    "key": myst["key"],
                    "row_version": myst["row_version"],
                    "decision": "registered",
                    "protocol_spec": {
                        "ownership_domain": {
                            "kind": "parameter",
                            "acquire_param_index": 9,
                            "release_param_index": 0,
                            "same_instance_required": True,
                        }
                    },
                }
            ],
        },
    )
    assert code == 400

    # Valid edit unlocks can_promote while still catalog_only (YAML untouched)
    before_yaml = service.location().read_bytes()
    code, res = service.post(
        "/api/semantics/recommendations",
        {
            **base(service),
            "items": [
                {
                    "key": myst["key"],
                    "row_version": myst["row_version"],
                    "decision": "registered",
                    "protocol_spec": {
                        "ownership_domain": {
                            "kind": "parameter",
                            "domain_name": "ctx",
                            "acquire_param_index": 0,
                            "release_param_index": 0,
                            "same_instance_required": True,
                        },
                        "release_carrier": {"kind": "argument", "argument_index": 1},
                    },
                }
            ],
        },
    )
    assert code == 200 and res["scope"] == "catalog_only"
    assert service.location().read_bytes() == before_yaml
    refreshed = {r["acquire"]: r for r in cards(service)["pair_reviews"]}["MystAlloc"]
    assert refreshed["support"]["can_promote"] is True
    assert refreshed["protocol_spec"]["ownership_domain"]["acquire_param_index"] == 0


def test_promote_stale_demote_shared_endpoints_and_yaml_protection(promo_catalog, monkeypatch):
    pool_row, arena_row = cards(promo_catalog)["pair_reviews"]

    # Arena bulk_reset cannot be promoted
    code, err = promo_catalog.post(
        "/api/semantics/recommendations/promote",
        {
            **base(promo_catalog),
            "items": [{"key": arena_row["key"], "row_version": arena_row["row_version"], "action": "promote"}],
        },
    )
    assert code == 400 and "整池" in err["error"]

    # Preview does not mutate zscope.semantics.yaml
    before_yaml = promo_catalog.location().read_bytes()
    code, prev = promo_catalog.post(
        "/api/semantics/recommendations/promote",
        {
            **base(promo_catalog),
            "preview": True,
            "items": [{"key": pool_row["key"], "row_version": pool_row["row_version"], "action": "promote"}],
        },
    )
    assert code == 200 and prev["saved"] is False and prev["scope"] == "executable_contract"
    assert promo_catalog.location().read_bytes() == before_yaml

    # Promote writes confirmed formal contracts to zscope.semantics.yaml
    code, saved = promo_catalog.post(
        "/api/semantics/recommendations/promote",
        {
            **base(promo_catalog),
            "items": [{"key": pool_row["key"], "row_version": pool_row["row_version"], "action": "promote"}],
        },
    )
    assert code == 200 and saved["saved"] is True and saved["scope"] == "executable_contract"
    assert len(saved["promoted_interface_ids"]) == 2
    doc = ProjectSemanticsStore(promo_catalog.location()).read()
    assert len(doc["interfaces"]) == 2
    by_name = {r["selector"]["name"]: r for r in doc["interfaces"]}
    assert by_name["PoolBorrow"]["primitive"] is True
    assert by_name["PoolBorrow"]["catalog_promoted"] is True
    assert by_name["PoolBorrow"]["status"] == "confirmed"
    assert by_name["PoolBorrow"]["effects"][0]["resource_domain"] == {
        "root": "argument",
        "index": 0,
        "phase": "pre",
        "dereference": 0,
        "members": [],
    }
    assert by_name["PoolBorrow"]["pairs"] == [by_name["PoolReturn"]["id"]]
    assert by_name["PoolReturn"]["pairs"] == [by_name["PoolBorrow"]["id"]]

    # Catalog reflects promoted state & blocks ignoring while promoted
    page = cards(promo_catalog)
    assert page["contract_counts"]["promoted"] == 1
    assert page["review_counts"] == {"registered": 1, "ignored": 0, "unreviewed": 1}
    promoted_pool = page["pair_reviews"][0]
    assert promoted_pool["scope"] == "executable_contract"
    assert promoted_pool["support"]["promoted"] is True
    assert promoted_pool["support"]["promoted_stale"] is False

    code, _ = promo_catalog.post(
        "/api/semantics/recommendations",
        {
            **base(promo_catalog),
            "items": [{"key": promoted_pool["key"], "row_version": promoted_pool["row_version"], "decision": "ignored"}],
        },
    )
    assert code == 400

    # Editing directory protocol_spec marks formal contract stale until re-promoted
    code, _ = promo_catalog.post(
        "/api/semantics/recommendations",
        {
            **base(promo_catalog),
            "items": [
                {
                    "key": promoted_pool["key"],
                    "row_version": promoted_pool["row_version"],
                    "decision": "registered",
                    "note": "更新了说明",
                }
            ],
        },
    )
    assert code == 200
    stale_pool = cards(promo_catalog)["pair_reviews"][0]
    assert stale_pool["support"]["promoted"] is True
    assert stale_pool["support"]["promoted_stale"] is True

    # Re-promoting clears stale flag
    code, _ = promo_catalog.post(
        "/api/semantics/recommendations/promote",
        {
            **base(promo_catalog),
            "items": [{"key": stale_pool["key"], "row_version": stale_pool["row_version"], "action": "promote"}],
        },
    )
    assert code == 200
    synced_pool = cards(promo_catalog)["pair_reviews"][0]
    assert synced_pool["support"]["promoted"] is True
    assert synced_pool["support"]["promoted_stale"] is False

    # Raw YAML save cannot tamper with read-only catalog_promoted field
    raw_doc = promo_catalog.location().read_text(encoding="utf-8").replace(
        "catalog_promoted: true", "catalog_promoted: false"
    )
    code, tamper = promo_catalog.post(
        "/api/semantics/save", {**base(promo_catalog), "content": raw_doc}
    )
    assert code == 400 and "catalog_promoted" in tamper["error"]

    # Demote cleans up both formal interfaces while keeping catalog registration
    code, demoted = promo_catalog.post(
        "/api/semantics/recommendations/promote",
        {
            **base(promo_catalog),
            "items": [
                {"key": synced_pool["key"], "row_version": synced_pool["row_version"], "action": "demote"}
            ],
        },
    )
    assert code == 200 and demoted["saved"] is True
    assert ProjectSemanticsStore(promo_catalog.location()).read()["interfaces"] == []
    after_demote = cards(promo_catalog)["pair_reviews"][0]
    assert after_demote["decision"] == "registered"
    assert after_demote["support"]["promoted"] is False
    assert after_demote["scope"] == "catalog_only"


def test_shared_endpoint_merge_and_partial_demote(project, monkeypatch):
    src = project.root / "pool.c"
    shared_groups = _pool_and_arena_groups(project.root)
    src.write_text(
        src.read_text(encoding="utf-8")
        + "void *PoolBorrowAligned(Pool *pool, unsigned long align, unsigned long sz) { (void)align; (void)sz; return pool->head; }\n",
        encoding="utf-8",
    )
    shared_groups[0]["interfaces"].append(
        {
            "definition_id": "g-pool-acq2",
            "build_context_id": "build-one",
            "name": "PoolBorrowAligned",
            "usr": "c:@F@PoolBorrowAligned",
            "file": str(src),
            "signature": "void *(struct Pool *, unsigned long, unsigned long)",
            "parameters": ["pool", "align", "sz"],
            "return_kind": "pointer",
            "domain_name": "pool",
            "domain_index": 0,
            "caller_count": 2,
            "paired_callers": 1,
            "file_count": 1,
            "module_count": 1,
            "declaration_only": False,
            "macro_names": [],
            "macro_definitions": [],
            "variants": [{"build_context_id": "build-one", "usr": "c:@F@PoolBorrowAligned"}],
        }
    )
    shared_groups[0]["other_pairs"].append(
        {
            "id": "p2",
            "kind": "pool",
            "acquire": "PoolBorrowAligned",
            "acquire_id": "g-pool-acq2",
            "release": "PoolReturn",
            "release_id": "g-pool-rel",
            "caller_count": 2,
            "paired_callers": 1,
            "file_count": 1,
            "module_count": 1,
            "condition": "对齐借出",
            "reason": "共享归还函数",
            "carrier": "pointer",
            "counterexamples": [],
        }
    )
    synthetic_receipt(project, monkeypatch, recommended_groups=shared_groups)
    p1, p2, _arena = cards(project)["pair_reviews"]

    # Promote both pairs sharing PoolReturn: produces 3 interfaces, not 4!
    code, _ = project.post(
        "/api/semantics/recommendations/promote",
        {
            **base(project),
            "items": [
                {"key": p1["key"], "row_version": p1["row_version"], "action": "promote"},
                {"key": p2["key"], "row_version": p2["row_version"], "action": "promote"},
            ],
        },
    )
    assert code == 200
    doc = ProjectSemanticsStore(project.location()).read()
    assert len(doc["interfaces"]) == 3
    by_name = {r["selector"]["name"]: r for r in doc["interfaces"]}
    assert sorted(by_name["PoolReturn"]["pairs"]) == sorted(
        [by_name["PoolBorrow"]["id"], by_name["PoolBorrowAligned"]["id"]]
    )
    assert sorted(by_name["PoolReturn"]["catalog_pair_keys"]) == sorted([p1["key"], p2["key"]])

    # Demote p1 only: PoolBorrow removed, PoolBorrowAligned <-> PoolReturn stays intact!
    p1_now = cards(project)["pair_reviews"][0]
    code, _ = project.post(
        "/api/semantics/recommendations/promote",
        {
            **base(project),
            "items": [{"key": p1_now["key"], "row_version": p1_now["row_version"], "action": "demote"}],
        },
    )
    assert code == 200
    doc = ProjectSemanticsStore(project.location()).read()
    by_name = {r["selector"]["name"]: r for r in doc["interfaces"]}
    assert set(by_name) == {"PoolBorrowAligned", "PoolReturn"}
    assert by_name["PoolReturn"]["pairs"] == [by_name["PoolBorrowAligned"]["id"]]


def test_mcp_promote_requires_human_selection_and_cli_displays_support(promo_catalog, promo_assistant):
    url, key, provider = promo_assistant
    pool_row, _arena_row = cards(promo_catalog)["pair_reviews"]
    before_yaml = promo_catalog.location().read_bytes()

    # MCP prepare creates pending confirmation without modifying YAML
    init = {
        "jsonrpc": "2.0",
        "method": "initialize",
        "id": 1,
        "params": {"protocolVersion": "2025-06-18", "capabilities": {"elicitation": {"form": {}}}},
    }
    with post_mcp(url, init) as response:
        session = response.headers["Mcp-Session-Id"]
    args = {
        "project_id": key,
        **base(promo_catalog),
        "items": [{"key": pool_row["key"], "row_version": pool_row["row_version"], "action": "promote"}],
    }
    with post_mcp(url, tool_request("promote_recommendations", args), session) as response:
        prepared = message(response)["result"]["structuredContent"]
    assert prepared["success"] is True and prepared["saved"] is False
    conf = prepared["confirmation"]
    assert conf["scope"] == "executable_contract"
    assert "转为正式契约" in conf["options"][0]["title"]
    assert "资源归属" in conf["options"][0]["description"]
    assert "缺失或受限能力" in conf["options"][0]["description"]
    assert promo_catalog.location().read_bytes() == before_yaml

    # User checks item_1 in elicitation form -> commits formal contract
    confirm = tool_request("confirm_review", {"project_id": key, "review_id": conf["review_id"]})
    with post_mcp(url, confirm, session) as response:
        question = message(response)
        assert question["params"]["requestedSchema"]["properties"]["item_1"]["default"] is False
        answer = {"action": "accept", "content": {"item_1": True}}
        with post_mcp(
            url, {"jsonrpc": "2.0", "id": question["id"], "result": answer}, session
        ) as accepted:
            assert accepted.status == 202
        receipt = message(response)["result"]["structuredContent"]
    assert receipt["state"] == "saved" and receipt["saved"] is True
    assert len(ProjectSemanticsStore(promo_catalog.location()).read()["interfaces"]) == 2

    # CLI reflects promoted contract, structured protocol_spec, and Arena blocking gap
    cli_args = ["review-semantics", "--config", str(promo_catalog.config_path), "--catalog", "recommended"]
    text = CliRunner().invoke(main, cli_args)
    assert text.exit_code == 0, text.output
    assert "已转正式契约" in text.output
    assert "协议规格：归属=" in text.output
    assert "缺少整池/Arena 批量回收静态消费器" in text.output

    as_json = CliRunner().invoke(main, [*cli_args, "--json"])
    assert as_json.exit_code == 0, as_json.output
    payload = json.loads(as_json.output)
    assert payload["contract_counts"]["promoted"] == 1
    assert payload["contract_counts"]["catalog_only"] == 1


E2E_SOURCE = r"""
#include <stddef.h>

typedef struct Pool {
    void *free_list;
    unsigned int used;
} Pool;

void *PoolBorrow(Pool *pool, size_t sz) {
    (void)sz;
    if (!pool || !pool->free_list) return 0;
    void *item = pool->free_list;
    pool->free_list = *(void **)item;
    pool->used++;
    return item;
}

void PoolReturn(Pool *pool, void *ptr) {
    if (!pool || !ptr) return;
    *(void **)ptr = pool->free_list;
    pool->free_list = ptr;
    pool->used--;
}

typedef struct HandleTable {
    int used[16];
} HandleTable;

int HandleOpen(HandleTable *tbl) {
    if (!tbl) return -1;
    for (int i = 0; i < 16; ++i) {
        if (!tbl->used[i]) {
            tbl->used[i] = 1;
            return i;
        }
    }
    return -1;
}

void HandleClose(HandleTable *tbl, int h) {
    if (!tbl || h < 0 || h >= 16) return;
    tbl->used[h] = 0;
}

typedef struct Arena {
    char *cur;
    char *base;
} Arena;

void *ArenaAlloc(Arena *arena, size_t sz) {
    if (!arena || !arena->cur) return 0;
    void *p = arena->cur;
    arena->cur += sz;
    return p;
}

void ArenaReset(Arena *arena) {
    if (!arena) return;
    arena->cur = arena->base;
}

void ok_pool(Pool *p) {
    void *x = PoolBorrow(p, 32);
    if (!x) return;
    PoolReturn(p, x);
}

void leak_pool(Pool *p) {
    void *x = PoolBorrow(p, 32);
    if (!x) return;
    return;
}

void wrong_pool(Pool *a, Pool *b) {
    void *x = PoolBorrow(a, 32);
    if (!x) return;
    PoolReturn(b, x);
}

void double_pool(Pool *p) {
    void *x = PoolBorrow(p, 32);
    if (!x) return;
    PoolReturn(p, x);
    PoolReturn(p, x);
}

void ok_handle(HandleTable *t) {
    int h = HandleOpen(t);
    if (h < 0) return;
    HandleClose(t, h);
}

void leak_handle(HandleTable *t) {
    int h = HandleOpen(t);
    if (h < 0) return;
    return;
}

void use_arena(Arena *a) {
    void *m = ArenaAlloc(a, 16);
    (void)m;
    ArenaReset(a);
}
"""


@NATIVE
def test_real_clang_discovery_promotion_and_static_detection(project):
    service = project
    config, index = compiled(service, {"unit.c": E2E_SOURCE})
    client = Choose()
    try:
        discover_project_primitives(config, index, llm_client=client)
        page = cards(service)
        by_acq = {r["acquire"]: r for r in page["pair_reviews"]}
        assert {"PoolBorrow", "HandleOpen", "ArenaAlloc"} <= set(by_acq)
        assert by_acq["PoolBorrow"]["support"]["can_promote"] is True
        assert by_acq["HandleOpen"]["support"]["can_promote"] is True
        assert by_acq["ArenaAlloc"]["support"]["can_promote"] is False
        assert any(
            m["code"] == "bulk_domain_reclamation_consumer" and m["blocking"]
            for m in by_acq["ArenaAlloc"]["support"]["missing_capabilities"]
        )

        # Promote PoolBorrow<->PoolReturn and HandleOpen<->HandleClose via HTTP service
        code, res = service.post(
            "/api/semantics/recommendations/promote",
            {
                **base(service),
                "items": [
                    {
                        "key": by_acq["PoolBorrow"]["key"],
                        "row_version": by_acq["PoolBorrow"]["row_version"],
                        "action": "promote",
                    },
                    {
                        "key": by_acq["HandleOpen"]["key"],
                        "row_version": by_acq["HandleOpen"]["row_version"],
                        "action": "promote",
                    },
                ],
            },
        )
        assert code == 200 and res["saved"] is True
        doc = ProjectSemanticsStore(service.location()).read()

        # Workflow stays ready immediately after catalog promotion!
        wf = workflow_status(doc, service.root, service.config_path, scan=True)
        assert wf["discovery_current"] is True
        assert wf["ready"] is True, wf

        # Rebind promoted contracts against real Clang native facts
        rebound_doc, audit = rebind_project_semantics(
            doc,
            project_root=service.root,
            code_index=index,
            target_id=str(getattr(config.project, "target_id", "") or ""),
        )
        assert not audit["unresolved"], audit
        assert audit["ready"] is True, audit

        build_id = audit["build_context_ids"][0]
        compiled_contracts = compiled_project_contracts(
            rebound_doc, build_context_id=build_id
        )
        promoted_names = {c["symbol"]["name"] for c in compiled_contracts}
        assert {"PoolBorrow", "PoolReturn", "HandleOpen", "HandleClose"} <= promoted_names

        # Run ClangAstCfgCandidateGenerator on real callers with promoted contracts!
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
            return generator.generate_issues(
                fn_name,
                impl["code"],
                impl["file"],
            )

        assert not [i for i in scan_func("ok_pool") if i["defect_class"] in {"memory_leak", "double_free"}]
        assert any(i["defect_class"] == "memory_leak" for i in scan_func("leak_pool"))
        assert any(i["defect_class"] == "memory_leak" for i in scan_func("wrong_pool"))
        assert any(i["defect_class"] == "double_free" for i in scan_func("double_pool"))
        assert not [i for i in scan_func("ok_handle") if i["defect_class"] in {"memory_leak", "fd_leak", "double_free"}]
        handle_leaks = [i for i in scan_func("leak_handle") if i["defect_class"] in {"memory_leak", "fd_leak"}]
        assert len(handle_leaks) == 1
        assert "h < 0" not in handle_leaks[0].get("sink", "")
    finally:
        index.close()


@pytest.mark.skipif(
    not os.environ.get("ZSCOPE_UI_PLAYWRIGHT_MODULE"), reason="Linux Playwright required"
)
def test_browser_structured_spec_support_and_promotion(promo_assistant, promo_catalog):
    url, key, _ = promo_assistant
    subprocess.run(
        [
            "node",
            "tests/fixtures/catalog_contract_promotion.cjs",
            f"{url}/?project={key}#tab=semantics",
        ],
        timeout=70,
        check=True,
    )
    # After promote + demote cycle, zscope.semantics.yaml has no leftover promoted interfaces
    assert ProjectSemanticsStore(promo_catalog.location()).read()["interfaces"] == []
    pool_row = cards(promo_catalog)["pair_reviews"][0]
    assert pool_row["decision"] == "registered"
    assert pool_row["note"] == "同池借出与归还已核对"
