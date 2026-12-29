"""Public C/C++ manual, independent macro entries and catalog-only decisions."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import subprocess
import threading

from click.testing import CliRunner
import pytest

from test_catalog_reviews import assistant, item, message, post_mcp, tool_request
from test_resource_catalog import NATIVE, compiled
from test_semantics_workflow import base, project
from zscope.cli.config_cli import main
from zscope.config.api_directory import CATEGORIES, ROLE_SECTIONS, directory_builds
from zscope.config.catalog_reviews import CatalogReviews
from zscope.config.project_semantics import EXECUTABLE_ROLES
from zscope.orchestration.api_directory import assemble, build_directory
from zscope.orchestration.api_inventory import collect
from zscope.orchestration.api_explanations import _transport, explain, packets, validate
from zscope.orchestration.api_vocabulary import describe, VOCABULARY
from zscope.orchestration.primitive_discovery import discover_project_primitives
from zscope.orchestration.primitive_preparation import PreparationCancelled


class DocsClient:
    models = ["test-docs"]
    effective_max_concurrent_requests = 3

    def __init__(self):
        self.calls = []

    def chat_completion(self, messages, **kwargs):
        p = json.loads(messages[1]["content"])
        self.calls.append(p)
        result = {"pairs": [], "contracts": [], "reviews": []}
        if "entries" in p:
            result = {
                "notes": [{"ref": a["ref"], "text": "文档说明"} for a in p["entries"]],
                "suggestion": "图层编辑",
            }
        return {
            "choices": [{"message": {"content": json.dumps(result)}}],
            "usage": {"prompt_tokens": 9, "completion_tokens": 4, "total_tokens": 13},
        }


# One independently chosen public name per heading. The negative version of
# every name is a test/helper with the same words but no public API role.
EXAMPLES = {
    "memory": "XXALLOC xx_calloc xx_realloc XXFREE slab_take slab_put arena_reset mem_mmap mem_unmap",
    "objects": "obj_create obj_destroy msg_addref msg_decref msg_getref obj_get_borrowed obj_adopt obj_keep_ref",
    "handles": "io_file_open io_file_close obj_handle_at",
    "locks": "mtx_init mtx_destroy mtx_trylock rwlock_rdlock rwlock_wrlock mtx_enter mtx_exit rwlock_rdunlock rwlock_wrunlock mtx_held mtx_guard",
    "sync": "sem_init sem_destroy sem_wait sem_trywait sem_timedwait sem_post sem_getvalue",
    "threads": "worker_start worker_join job_test_and_del worker_detach worker_cancel job_dispatch sx_tls_get worker_stop worker_tid",
    "callbacks": "hook_register hook_unregister hook_replace_callback listener_subscribe listener_unsubscribe queue_produce queue_consume fiber_resume fiber_yield demo_callback",
    "data": "project_read project_write project_memcpy project_strlen project_snprintf project_convert project_serialize",
    "system": "os_spawn os_waitpid os_sleep os_stat_path_basename os_stat os_ioctl",
    "cpp": "Guard::Guard Guard::~Guard SmartPtr::get SmartPtr::swap SmartPtr::reset Guard::release make_scope_exit",
    "custom": "paint_begin paint_commit paint_abort",
}

# Similar public names representing a different role or just an accessor.
CONFUSERS = {
    "memory": "xx_realloc xx_malloc xx_calloc project_is_free slab_available slab_reset arena_take mem_unmap mem_mmap",
    "objects": "obj_create_count obj_release msg_getref msg_retain msg_incref obj_adopt obj_get_borrowed obj_drop_ref",
    "handles": "io_file_is_open io_file_closed obj_handle_new",
    "locks": "mtx_destroy mtx_init mtx_is_locked rwlock_wrlock rwlock_rdlock mtx_trylock mtx_destroy rwlock_rdlock rwlock_wrlock mtx_lock mtx_enter",
    "sync": "sem_destroy sem_init sem_getvalue sem_wait sem_trywait sem_getvalue sem_post",
    "threads": "worker_started worker_try_join job_wait_and_del worker_join worker_cancelled job_test_and_del worker_start worker_cancel worker_join",
    "callbacks": "hook_unregister hook_register hook_set_callback listener_unsubscribe listener_subscribe queue_size queue_peek fiber_yield fiber_resume callback_count",
    "data": "can_read project_writer_count project_copy_count project_snprintf project_strlen project_serialize project_parse",
    "system": "os_process_wait os_wait_time os_timer_count os_stat os_basename os_ioctl_flags",
    "cpp": "Guard::~Guard Guard::Guard SmartPtr::reset SmartPtr::get SmartPtr::swap Guard::Guard Guard::release",
    "custom": "paint_commit paint_abort paint_begin",
}


def test_complete_vocabulary_and_confusers():
    assert set(CATEGORIES) == set(EXAMPLES)
    assert {s for group in ROLE_SECTIONS.values() for s in group} == EXECUTABLE_ROLES
    for section, names in EXAMPLES.items():
        roles = [r for r in VOCABULARY[section] if r != "member"]
        for role, name, confuser in zip(
            roles, names.split(), CONFUSERS[section].split(), strict=True
        ):
            heading = describe(name, "void example(void) { document(); }")
            assert heading and heading[:2] == (section, role), (name, role, heading)
            other = describe(confuser, "void example(void) { document(); }")
            assert not other or other[:2] != (section, role), (role, confuser, other)
            assert describe("test_" + name.split("::")[-1], "void helper() {}") is None
    assert describe("project_is_free", "") is None
    assert describe("can_read", "") is None
    assert describe("http_open", "", "bool http_open(void)") is None
    assert describe("sx_strpool_ref", "return strpool_getref(sp, h);")[:2] == ("objects", "count")
    assert describe("uv_async_send", "", "int uv_async_send(uv_async_t *p)")[:2] == (
        "sync",
        "notify",
    )
    assert describe("PoolAcquire", "") == ("memory", "borrow", "pool")
    assert describe("PoolRelease", "") == ("memory", "return", "pool")
    assert describe("foo_mutex_trylock", "")[1] == "try"
    assert describe("msg_ref_count_compare", "")[1] == "count"
    assert describe("IntrusiveRefCntPtr::release", "")[:2] == ("objects", "drop")
    assert describe("SmartMutex::unlock", "") == ("locks", "unlock", "SmartMutex")
    assert describe("BumpPtrAllocatorImpl::Deallocate", "") == (
        "memory",
        "free",
        "BumpPtrAllocatorImpl",
    )
    assert describe("BumpPtrAllocatorImpl::Reset", "") == (
        "memory",
        "reset",
        "BumpPtrAllocatorImpl",
    )


HEADER = r"""
typedef struct Node { struct Node *next; } Node;
typedef void (*NotifyHandler)(Node *);
extern struct Pool { Node *head; } current;
#define XXALLOC() ({ Node *v = current.head; if(v) current.head = v->next; v; })
#define XXFREE(p) do { (p)->next = current.head; current.head = (p); } while (0)
#define UNRELATED_ALLOC(x) ((x) + 1)
#define STATUS_FREE(x) ((x)->next)
#define WRONG_ALLOC() (left.head++)
#define WRONG_FREE(x) (right.head--)
#define DEBUG_ALLOC 123
static inline void demo_mutex_enter(int *p){*p=1;}
static inline void demo_mutex_exit(int *p){*p=0;}
#define FIXED_LOCK() demo_mutex_enter(&global)
extern int global;
#ifdef SPLIT
#define demo_mutex_lock(x) demo_mutex_enter(x)
#define demo_mutex_unlock(x) demo_mutex_exit(x)
#else
#define demo_mutex_lock(x) \
    for(int flag=(demo_mutex_enter(x),0);flag==0;flag++,demo_mutex_exit(x))
#endif
#define MY_LOG(fmt, ...) announce(fmt, __VA_ARGS__)
#define EMPTY_ALLOC(n) ((n) * 4)
#define UNUSED_FREE(x) do { current.head = (x); } while(0)
#define INNER_ALLOC(n) third_party_allocate(n)
#define OUTER_ALLOC(n) INNER_ALLOC(n)
#define HYBRID_ALLOC() ({ Node *n=current.head; current.head=n->next; n; })
void HYBRID_FREE(Node*p) {p->next=current.head;current.head=p;}
void paint_begin(int *p) { *p=1; }
void paint_commit(int *p) { *p=0; }
void paint_rollback(int *p) { *p=-1; }
"""
USE = """
#include "ops.h"
void use_NAME(void) { Node *p=XXALLOC(); XXFREE(p); p=HYBRID_ALLOC(); HYBRID_FREE(p);
#ifdef SPLIT
demo_mutex_lock(&global); demo_mutex_unlock(&global);
#else
demo_mutex_lock(&global) { (void)0; }
#endif
}
"""


@pytest.fixture
def catalog(project):
    cfg, index = compiled(project, {"ops.h": HEADER, "unit.c": USE.replace("NAME", "one")})
    client = DocsClient()
    try:
        result = discover_project_primitives(cfg, index, llm_client=client)
    finally:
        index.close()
    project.directory_result = result["receipt"]["api_directory"]
    return project


def all_docs(service, query=""):
    status, data = service.get("/api/semantics/entries", "state=interfaces" + query)
    assert status == 200, data
    return data


@NATIVE
def test_macro_directory_and_mixed_entries(catalog):
    directory = catalog.directory_result
    groups = directory["groups"]
    apis = {i["name"]: i for g in groups for i in g["interfaces"]}
    assert directory["scope"] == "catalog_only"
    assert not {"DEBUG_ALLOC", "UNRELATED_ALLOC", "EMPTY_ALLOC", "STATUS_FREE"} & set(apis)
    assert apis["XXALLOC"]["object_names"] == ["current"]
    assert (apis["XXALLOC"]["role"], apis["XXFREE"]["role"]) == ("borrow", "return")
    assert "固定对象不同" in " ".join(apis["WRONG_FREE"]["missing_evidence"])
    assert apis["XXALLOC"]["samples"][0]["invocation"] == "XXALLOC()"
    assert apis["XXFREE"]["samples"][0]["parameter_map"][0]["argument"] == "p"
    assert apis["UNUSED_FREE"]["samples"] == []
    assert apis["MY_LOG"]["parameters"] == ["fmt", "..."]
    assert apis["FIXED_LOCK"]["fixed_arguments"] == "&global"
    assert apis["NotifyHandler"]["entry_kind"] == "callback"
    assert apis["demo_mutex_lock"]["macro_form"] == "compound"
    assert apis["demo_mutex_lock"]["caller_count"] == 1
    assert "demo_mutex_unlock" not in apis
    assert apis["XXALLOC"]["explanation"]["quote"] == apis["XXALLOC"]["definition"]
    nested = next(
        v for api in apis.values() for v in [api, *api["aliases"]] if v["name"] == "OUTER_ALLOC"
    )
    assert nested["nested"][0]["name"] == "INNER_ALLOC"
    titles = {r["title"] for g in groups for r in g["relations"]}
    assert {"XXALLOC ↔ XXFREE", "HYBRID_ALLOC ↔ HYBRID_FREE"} <= titles
    assert "WRONG_ALLOC ↔ WRONG_FREE" not in titles
    assert "api_directory" not in catalog.read()[1]["discovery_receipt"]
    assert (
        catalog.read()[1]["discovery_receipt"]["resource_summary"]["directory"][
            "independent_macros"
        ]
        >= 5
    )


@NATIVE
def test_native_build_variants_redefinition_and_unused_macro(project):
    files = {"ops.h": HEADER}
    commands = []
    for name in ["a", "b", "other"]:
        files[name + ".c"] = USE.replace("NAME", name) + """
#define SPLICE_FREE(p) do {current.head=(p);} while(0)
void first_NAME(Node *x){SPLICE_FREE(x);}
#undef SPLICE_FREE
#define SPLICE_FREE(p) do {(p)->next=0;current.head=(p);} while(0)
void second_NAME(Node *x){SPLICE_FREE(x);}
""".replace("NAME", name)
        commands.append((name + ".c", ["-DSPLIT"] if name == "other" else []))
    cfg, index = compiled(project, files, commands)
    try:
        directory = build_directory(
            project.root,
            index,
            [ctx["build_context_id"] for ctx in index.get_build_contexts()],
            {},
            {},
        )
    finally:
        index.close()
    groups = directory["groups"]
    mutex = [g for g in groups if g["name"] == "demo_mutex"]
    assert len(mutex) == 2
    assert any(
        any(r["title"] == "demo_mutex_lock ↔ demo_mutex_unlock" for r in g["relations"])
        for g in mutex
    )
    compound = next(i for g in mutex for i in g["interfaces"] if i.get("macro_form") == "compound")
    assert compound["caller_count"] == 2 and len(compound["builds"]) == 2
    assert compound["build_conditions"] == ["#ifdef SPLIT → #else"]
    projected = directory_builds(
        [
            {
                "build_context_id": compound["builds"][0],
                "source": "unit.c",
                "command": {
                    "arguments": ["-U", "SPLIT", "-DUNRELATED=1", "-DSECRET=private", "-I/private"]
                },
            }
        ],
        groups,
        {},
    )
    assert projected == {compound["builds"][0]: {"source": "unit.c", "switches": ["-USPLIT"]}}
    assert len([i for g in groups for i in g["interfaces"] if i["name"] == "XXALLOC"]) == 1
    splice = [i for g in groups for i in g["interfaces"] if i["name"] == "SPLICE_FREE"]
    assert len(splice) == 6 and all(i["caller_count"] == 1 for i in splice)


@NATIVE
def test_one_public_macro_for_different_tu_private_aliases(project):
    files = {
        "alloc.h": """
        static inline void *demo_allocate(int n, const char *file, int line){return (void*)0;}
        #define MEM_ALLOC(n) demo_allocate((n), __FILE__, __LINE__)
        """,
        "a.c": '#include "alloc.h"\nvoid first(void){MEM_ALLOC(1);MEM_ALLOC(2);}',
        "b.c": '#include "alloc.h"\n#define LOCAL_ALLOC(n) MEM_ALLOC(n)\nvoid second(void){LOCAL_ALLOC(3);}',
    }
    _, index = compiled(project, files, [("a.c", []), ("b.c", [])])
    try:
        builds = [r["build_context_id"] for r in index.get_build_contexts()]
        records = list(collect(project.root, index, builds, {}, []))
    finally:
        index.close()
    interfaces = [
        {"build_context_id": build, "usr": api["usr"]}
        for build, rows in records
        for api in rows
        if api["name"] == "demo_allocate"
    ]
    _, details, stats = assemble(records, [{"id": "previous", "interfaces": interfaces}])
    [impl] = details["previous"]["public_entries"]
    assert impl["caller_count"] == 2
    assert stats["folded"] == 2
    aliases = {a["name"]: a for a in impl["aliases"]}
    assert len(aliases["LOCAL_ALLOC"]["builds"]) == 1
    assert len(aliases["MEM_ALLOC"]["builds"]) == 2
    assert aliases["MEM_ALLOC"]["caller_count"] == 2
    assert any(
        s.get("outer_invocation") == "LOCAL_ALLOC(3)" for s in aliases["MEM_ALLOC"]["samples"]
    )
    assert aliases["MEM_ALLOC"]["added_arguments"] == [
        {"position": 2, "text": "__FILE__"},
        {"position": 3, "text": "__LINE__"},
    ]


@NATIVE
def test_cpp_overloads_declaration_clients_and_custom_receivers(project):
    header = """
    class SmartMutex {public: void lock();void unlock(); void lock_shared();void unlock_shared();};
    class ScopeGuard {public: ScopeGuard() {} ScopeGuard(int) {} ~ScopeGuard() {} void release() {}};
    class Gizmo {public:
      Gizmo(Gizmo&& other) {}
      Gizmo& operator=(Gizmo&& other) {return *this;}
      Gizmo& operator=(const Gizmo& other) {return *this;}
      ~Gizmo(){}
    };
    struct NoMove {NoMove& operator=(NoMove&&) = delete;};
    struct canvas {int id;};
    inline void canvas_blend(canvas *c) { c->id++; }
    inline void canvas_tint(canvas *c) { c->id--; }
    inline void canvas_probe(int *other) { (*other)++; }
    """
    files = {
        "ops.hpp": header,
        "impl.cpp": """
    #include "ops.hpp"
    void SmartMutex::lock() {} void SmartMutex::unlock() {}
    void SmartMutex::lock_shared() {} void SmartMutex::unlock_shared() {}
    """,
        "use.cpp": """
    #include "ops.hpp"
    void draw(SmartMutex &m,canvas *c) {ScopeGuard g; m.lock(); canvas_blend(c); canvas_tint(c); m.unlock();}
    void inspect(SmartMutex &m) {ScopeGuard g(1);m.lock_shared();m.unlock_shared();}
    """,
    }
    _, index = compiled(project, files, [("impl.cpp", ["-std=c++17"]), ("use.cpp", ["-std=c++17"])])
    try:
        directory = build_directory(
            project.root, index, [r["build_context_id"] for r in index.get_build_contexts()], {}, {}
        )
    finally:
        index.close()
    groups = directory["groups"]
    mutex = next(g for g in groups if g["name"] == "SmartMutex" and g["category"] == "locks")
    assert not any(m["name"] == "NoMove::operator=" for g in groups for m in g["interfaces"])
    pairs = {tuple(r["roles"]): r["common_callers"] for r in mutex["relations"]}
    assert pairs == {("lock", "unlock"): 1, ("read_lock", "read_unlock"): 1}
    guard = next(g for g in groups if g["name"] == "ScopeGuard" and g["category"] == "cpp")
    assert sum(r["kind"] == "pair" for r in guard["relations"]) == 2
    gizmo = next(g for g in groups if g["name"] == "Gizmo" and g["category"] == "cpp")
    assert sorted(m["cpp_operation"] for m in gizmo["interfaces"] if m.get("cpp_operation")) == [
        "移动构造",
        "移动赋值",
    ]
    canvas = next(g for g in groups if g["name"] == "canvas" and g["category"] == "custom")
    assert canvas["status"] == "suggestion"
    assert {i["name"] for i in canvas["interfaces"]} == {"canvas_blend", "canvas_tint"}


@NATIVE
def test_two_clients_project_data_and_local_macro_visibility(project):
    source = """
    struct Buf { int bytes, flags; };
    int project_write(struct Buf *b) { b->bytes++; b->flags=0; return b->bytes; }
    int extra_read(struct Buf *b) { b->flags=1; return b->bytes; }
    int plain_copy(int i) { return i; }
    extern void *memcpy(void *,const void *,unsigned long);
    void *duplicate_bytes(void *a,const void*b){return memcpy(a,b,8);}
    #define DUP_TO(dst,src) memcpy(dst,src,8)
    static void dispatch_once(void) {}
    int first(struct Buf *b){
    #define LOCAL_FLUSH_CB() do { dispatch_once(); } while(0)
        LOCAL_FLUSH_CB();
        return plain_copy(project_write(b))+extra_read(b);
    }
    int next(struct Buf *b){return plain_copy(project_write(b));}
    """
    _, index = compiled(project, {"unit.c": source})
    client = DocsClient()
    try:
        data = build_directory(
            project.root,
            index,
            [r["build_context_id"] for r in index.get_build_contexts()],
            {},
            {},
            client=client,
        )
    finally:
        index.close()
    visible = {m["name"]: g for g in data["groups"] for m in g["interfaces"]}
    assert visible["project_write"]["featured"]
    assert visible["plain_copy"]["caller_count"] == 2
    assert not visible["plain_copy"]["featured"]
    assert not visible["extra_read"]["featured"]
    for name in ("duplicate_bytes", "DUP_TO"):
        assert visible[name]["category"] == "data" and not visible[name]["featured"]
        assert visible[name]["relations"][0]["roles"] == ["copy"]
    assert visible["LOCAL_FLUSH_CB"]["status"] == "suggestion"
    assert not client.calls


@NATIVE
def test_catalog_only_three_clients_custom_and_stale(catalog, assistant):
    _, project_id, provider = assistant
    assert catalog.status()["discovery_current"]
    before = catalog.location().read_bytes()
    page = all_docs(catalog, "&kind=macro&category=memory&q=XXALLOC")
    assert len(page["rows"]) == 1
    target = page["relation_reviews"][0]
    assert target["title"] == "XXALLOC ↔ XXFREE"
    args = {
        "project_id": project_id,
        "state": "interfaces",
        "kind": "macro",
        "category": "memory",
        "q": "XXALLOC",
    }
    mcp = provider.call_tool("semantics.entries", args)
    cli_args = [
        "review-semantics",
        "--config",
        str(catalog.config_path),
        "--catalog",
        "interfaces",
        "--kind",
        "macro",
        "--category",
        "memory",
        "--query",
        "XXALLOC",
    ]
    response = CliRunner().invoke(main, [*cli_args, "--json"])
    assert response.exit_code == 0, response.output
    cli = json.loads(response.output)
    assert cli["catalog"] == page["rows"] == mcp["rows"]
    assert cli["directory_builds"] == page["directory_builds"] == mcp["directory_builds"]
    assert {c["source"] for c in page["directory_builds"].values()} == {"unit.c"}
    assert cli["relation_reviews"] == page["relation_reviews"] == mcp["relation_reviews"]
    assert "XXALLOC ↔ XXFREE" in CliRunner().invoke(main, cli_args).output
    assert not page["pair_reviews"]
    bad = {
        **base(catalog),
        "items": [
            {"key": target["key"], "row_version": target["row_version"], "action": "promote"}
        ],
    }
    assert catalog.post("/api/semantics/recommendations/promote", bad)[0] >= 400
    custom = all_docs(catalog, "&category=custom")
    assert custom["rows"][0]["suggested_category"] == "图层编辑"
    assert set(custom["rows"][0]["suggested_members"]) == {
        "paint_begin",
        "paint_commit",
        "paint_rollback",
    }
    assert len(custom["relation_reviews"]) == 3
    left, right, cooperation = custom["relation_reviews"]
    assert set(cooperation["title"].split(" · ")) == {
        "paint_begin",
        "paint_commit",
        "paint_rollback",
    }
    route = "/api/semantics/recommendations"
    payload = {
        **base(catalog),
        "items": [item(target, note="中文"), item(left, custom_label="画布事务")],
    }
    assert catalog.post(route, {**payload, "items": [item(target), item(left)]})[0] >= 400
    assert not all_docs(catalog)["relation_counts"].get("registered")
    assert catalog.post(route, payload)[0] == 200
    assert catalog.post(route, payload)[0] == 409
    labels = all_docs(catalog, "&q=画布事务")
    assert labels["custom_categories"] == ["画布事务"]
    assert labels["rows"][0]["name"] == "paint"
    assert (
        next(r for r in labels["relation_reviews"] if r["key"] == right["key"])["decision"]
        == "unreviewed"
    )
    assert catalog.location().read_bytes() == before
    edited = all_docs(catalog, "&decision=registered&q=XXALLOC")["relation_reviews"][0]
    assert edited["note"] == "中文" and edited["scope"] == "catalog_only"
    assert (
        catalog.post(route, {**base(catalog), "items": [item(edited, decision="unreviewed")]})[0]
        == 200
    )
    assert catalog.location().read_bytes() == before


@NATIVE
def test_mcp_relation_human_choice_once(catalog, assistant):
    url, key, provider = assistant
    page = all_docs(catalog, "&category=custom")
    before = catalog.location().read_bytes()
    init = {
        "jsonrpc": "2.0",
        "method": "initialize",
        "id": 1,
        "params": {"protocolVersion": "2025-06-18", "capabilities": {"elicitation": {}}},
    }
    with post_mcp(url, init) as response:
        session = response.headers["Mcp-Session-Id"]
    args = {
        "project_id": key,
        **base(catalog),
        "items": [item(r, custom_label="图层") for r in page["relation_reviews"]],
    }
    with post_mcp(url, tool_request("review_recommendations", args), session) as response:
        proposal = message(response)["result"]["structuredContent"]["confirmation"]
    confirm = {"project_id": key, "review_id": proposal["review_id"]}
    with pytest.raises(ValueError):
        provider.call_tool("semantics.confirm_review", {**confirm, "selected": ["item_1"]})
    assert not all_docs(catalog)["relation_counts"].get("registered")
    with post_mcp(url, tool_request("confirm_review", confirm), session) as response:
        question = message(response)
        props = question["params"]["requestedSchema"]["properties"]
        assert len(props) == 3 and all(v["default"] is False for v in props.values())
        assert "图层" in props["item_1"]["description"]
        with post_mcp(
            url,
            {
                "jsonrpc": "2.0",
                "id": question["id"],
                "result": {
                    "action": "accept",
                    "content": {"item_1": True, "item_2": False, "item_3": False},
                },
            },
            session,
        ) as accepted:
            assert accepted.status == 202
        saved = message(response)["result"]["structuredContent"]
        assert saved["state"] == "saved"
    with post_mcp(url, tool_request("confirm_review", confirm), session) as response:
        assert message(response)["result"]["structuredContent"] == saved
    assert all_docs(catalog)["relation_counts"]["registered"] == 1
    assert catalog.location().read_bytes() == before


class MacroIndex:
    def __init__(self, root, count=1):
        self.root, self.count, self.changed = root, count, None

    def get_compilation_facts(self, build, kinds):
        for i in range(self.count):
            for offset, (suffix, body) in enumerate(
                [
                    ("ALLOC", "pool.head++"),
                    ("FREE", "pool.head--"),
                ]
            ):
                name = f"Group{i}_{suffix}"
                block = "extra." if self.changed == i else ""
                yield {
                    "kind": "macro",
                    "usr": f"m-{name}",
                    "name": name,
                    "is_function_like": True,
                    "definition": f"#define {name}(p) ({block}{body})",
                    "begin": {"file": str(self.root / "api.h"), "line": 2 * i + offset + 1},
                }


def test_501_documentation_groups_recover_deduplicate_and_revalidate(tmp_path):
    index = MacroIndex(tmp_path, 501)
    cards = build_directory(tmp_path, index, ["b", "a"], {}, {})["groups"]
    assert len(cards) == 501 and all(len(g["relations"]) == 1 for g in cards)
    client = DocsClient()

    def interrupt(stage, details):
        assert stage == "api_directory"
        if details["completed"] >= 11:
            raise PreparationCancelled()

    with pytest.raises(PreparationCancelled):
        explain(cards, client, tmp_path, interrupt)
    n = len(client.calls)
    assert 11 <= n < 501
    stats = explain(cards, client, tmp_path)
    assert stats["cache_hits"] == n and len(client.calls) == 501
    assert stats["requests"] == 501 - n and stats["errors"] == 0
    warm = build_directory(tmp_path, index, ["b", "a"], {}, {}, client=client)
    assert warm["summary"]["model"]["requests"] == 0
    assert warm["summary"]["model"]["explained"] == 1002
    index.changed = 7
    delta = build_directory(tmp_path, index, ["b", "a"], {}, {}, client=client)
    assert delta["summary"]["model"]["cache_hits"] == 500
    assert delta["summary"]["model"]["requests"] == 1
    client.models = ["another"]
    assert explain(cards[:1], client, tmp_path)["requests"] == 1


def test_no_duplicate_model_call_when_cache_write_fails(tmp_path, monkeypatch):
    def fail_write(*args, **kwargs):
        raise OSError("cache not writable")

    monkeypatch.setattr("zscope.orchestration.api_explanations.atomic_json", fail_write)
    client = DocsClient()
    directory = build_directory(tmp_path, MacroIndex(tmp_path), ["b"], {}, {}, client=client)
    stats = directory["summary"]["model"]
    assert stats["cache_write_errors"] == 1 and stats["explained"] == 2
    assert len(client.calls) == stats["requests"] == 1


def test_checked_references_and_retry(tmp_path):
    cards = build_directory(tmp_path, MacroIndex(tmp_path), ["b"], {}, {})["groups"]
    packet = _transport(packets(cards[0], 2200)[0])
    assert len(packet["entries"]) == 2
    for invalid in (
        {"ref": "absent", "text": "x"},
        {"ref": "e1", "text": "x", "quote": "unknown code"},
    ):
        with pytest.raises(ValueError):
            validate(packet, {"notes": [invalid]})
    out = validate(packet, {"notes": [{"ref": "e1", "text": "文档说明"}], "suggestion": "cross"})
    assert out["notes"][0]["quote"] == packet["entries"][0]["definition"]
    assert not out["suggestion"]

    class Broken(DocsClient):
        def chat_completion(self, messages, **kwargs):
            return {"choices": [{"message": {"content": "{}"}}]}

    stats = explain(cards, Broken(), tmp_path)
    assert stats["errors"] == 1 and stats["requests"] == 2
    assert explain(cards, DocsClient(), tmp_path)["requests"] == 1


def test_explanations_do_not_retry_deterministic_400_and_trip_circuit_breaker(tmp_path):
    cards = build_directory(tmp_path, MacroIndex(tmp_path, 8), ["b"], {}, {})["groups"]
    calls = 0

    class Broken400:
        effective_max_concurrent_requests = 1

        def chat_completion(self, messages, **kwargs):
            nonlocal calls
            calls += 1
            raise RuntimeError("All models failed. Last error: HTTP 400: request rejected")

    stats = explain(cards, Broken400(), tmp_path)
    assert calls == 5
    assert stats["requests"] == 5
    assert stats["errors"] == 8


def test_decisions_survive_ranking_but_not_definition_or_build_changes(tmp_path):
    index = MacroIndex(tmp_path)

    def directory(build):
        return {"api_directory": build_directory(tmp_path, index, [build], {}, {})}

    cfg = tmp_path / "custom.yaml"
    receipt = directory("a")
    current = CatalogReviews(cfg, receipt)
    first = next(iter(current.relations.values()))
    current.review({"evidence_version": "v", "items": [item(first, note="手工说明")]}, source="web")
    newer = copy.deepcopy(receipt)
    group = newer["api_directory"]["groups"][0]
    group["caller_count"] = 1000
    group["interfaces"][0]["explanation"] = {"text": "更新"}
    assert CatalogReviews(cfg, newer).relations[first["key"]]["note"] == "手工说明"
    assert first["key"] not in CatalogReviews(cfg, directory("b")).relations
    assert next(iter(CatalogReviews(cfg, directory("b")).relations.values()))["needs_recheck"]
    index.changed = 0
    assert first["key"] not in CatalogReviews(cfg, directory("a")).relations
    assert (
        CatalogReviews(tmp_path / "other.yaml", receipt).relations[first["key"]]["decision"]
        == "unreviewed"
    )


@NATIVE
@pytest.mark.skipif(
    not os.environ.get("ZSCOPE_UI_PLAYWRIGHT_MODULE"), reason="Linux Playwright required"
)
def test_directory_browser_filters_and_registration(catalog, assistant):
    url, project_id, _ = assistant
    before = catalog.location().read_bytes()
    subprocess.run(
        ["node", "tests/fixtures/api_directory.cjs", url + f"/?project={project_id}#tab=semantics"],
        timeout=80,
        check=True,
    )
    assert catalog.location().read_bytes() == before
    page = all_docs(catalog)
    assert page["relation_counts"]["registered"] == 2
    assert any(
        r["note"] == "手工补充" and r["title"] == "XXALLOC ↔ XXFREE"
        for r in page["relation_reviews"]
    )
