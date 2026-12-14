"""Directory integration. Only the compiler supplies facts; the client selects fixture pairs."""

from copy import deepcopy
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest
from click.testing import CliRunner

from test_semantics_workflow import base, candidate, project, synthetic_receipt
from zscope.cli.config_cli import main
from zscope.config.config import ConfigLoader
from zscope.config.project_semantics import canonical_digest
from zscope.mcp.assistant import AssistantProvider
from zscope.orchestration.primitive_catalog import CatalogPlan, words
from zscope.orchestration.primitive_catalog_model import check_reply, directory_results
from zscope.orchestration.primitive_contract_proposals import propose_contracts
from zscope.orchestration.primitive_discovery import (
    _current_model_decisions,
    _write_discovery_evidence,
    discover_project_primitives,
)
from zscope.orchestration.primitive_preparation import PreparationCancelled
from zscope.retrieval.code_index import CodeIndex
from zscope.web.projects import ProjectLibrary

NATIVE = pytest.mark.skipif(
    not os.getenv("Z_SCOPE_TEST_CLANG_INDEXER"), reason="Linux Clang 18 required"
)
POOL = """
#include <stddef.h>
#include <sys/mman.h>
#include <string.h>
#include <stdio.h>
typedef struct Item { struct Item *next; int data; } Item;
typedef struct Pool { Item *head; void *base; } Pool;
static Pool store, other;
int XXINIT(void) {
    store.base=mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if (store.base==MAP_FAILED) return 0;
    store.head=store.base;
    return 1;
}
Item *XXALLOC(void) {
    Item *p=store.head;
    if(p) store.head=p->next;
    return p;
}
void XXFREE(Item *p) { p->next=store.head; store.head=p; }
int XXAvailable(void){return store.head!=NULL;}
void XXDESTROY(void){munmap(store.base,4096);}
void OtherFree(Item *p){p->next=other.head;other.head=p;}
void busy(void){ Item *x=XXALLOC(); XXFREE(x); x=XXALLOC(); XXFREE(x); }
void consumer(void){ Item *v=XXALLOC(); Item *alias=v; XXFREE(alias); }
void overwritten(Item *replacement){ Item *v=XXALLOC(); v=replacement; XXFREE(v); }
void unrelated(Item *incoming){ Item *v=XXALLOC(); XXFREE(incoming); }
void *copy_text(void *out, const void *in){return memcpy(out,in,10);}
int fmt(char *out,const char *in){return sprintf(out,"%s",in);}
typedef struct Arena {char data[128];unsigned pos;} Arena;
char *ArenaTake(Arena *a){return &a->data[a->pos++];}
void ArenaReset(Arena *a){a->pos=0;}
extern void *LIBALLOC(int size);
extern void LIBFREE(void *object);
void explicit_sample(void){void *item=LIBALLOC(4); LIBFREE(item);}
typedef struct HandleTable {int slots[16],count;} HandleTable;
int HandleAcquire(HandleTable *t){return t->slots[t->count++];}
void HandleRelease(HandleTable *t,int h){t->slots[--t->count]=h;}
int HandleAt(HandleTable *t,int i){return t->slots[i];}
"""


class Choose:
    models = ["offline"]
    effective_max_concurrent_requests = 1

    def __init__(self):
        self.requests = []

    def chat_completion(self, messages, **kwargs):
        payload = json.loads(messages[1]["content"])
        self.requests.append(payload)
        reply = {"contracts": []}
        if "candidates" in payload and "resource" in payload:
            targets = {e["id"]: e for e in payload["targets"]}
            pairs = []
            for candidate_row in payload["candidates"]:
                pair = {"id": candidate_row["id"], "condition": "仅限本组", "reason": "同一对象"}
                for side in ("acquire", "release"):
                    refs = targets[candidate_row[side]]["refs"]
                    pair[side + "_ref"] = next(iter(refs))
                pairs.append(pair)
            reply = {"pairs": pairs}
        return {
            "choices": [{"message": {"content": json.dumps(reply)}}],
            "usage": {"prompt_tokens": 17, "completion_tokens": 10, "total_tokens": 27},
        }


def compiled(project, files, commands=None):
    for name, text in files.items():
        (project.root / name).write_text(text)
    if commands:
        (project.root / "compile_commands.json").write_text(
            json.dumps(
                [
                    {
                        "directory": str(project.root),
                        "file": f,
                        "arguments": ["clang-18", *flags, "-c", f],
                    }
                    for f, flags in commands
                ]
            )
        )
    assert (
        project.post("/api/semantics/declare", {**base(project), "declaration": "none_known"})[0]
        == 200
    )
    cfg = ConfigLoader.load(str(project.config_path), read_only=True)
    cfg.indexing.backend = "clang"
    cfg.indexing.clang_frontend = "batch"
    cfg.indexing.clang_indexer_path = os.environ["Z_SCOPE_TEST_CLANG_INDEXER"]
    index = CodeIndex(
        project.root,
        cfg.project.compile_commands_path,
        source_root=project.root,
        indexing_config=cfg.indexing,
        wait_for_cpg=True,
        defer_svf=True,
    )
    return cfg, index


@NATIVE
def test_grouped_global_pool_arena_handles_and_declarations(project):
    config, index = compiled(project, {"unit.c": POOL})
    client = Choose()
    try:
        receipt = discover_project_primitives(config, index, llm_client=client)["receipt"]
        assert not receipt["contract_proposals"]["errors"]
        targets = {t["name"] for p in client.requests for t in p.get("targets", [])}
        assert not targets & {"fmt", "copy_text", "XXAvailable", "OtherFree", "HandleAt"}
        cards = {
            p["acquire"]: (g, p) for g in receipt["recommended_groups"] for p in g["primary_pairs"]
        }
        assert set(cards) == {"XXALLOC", "ArenaTake", "HandleAcquire", "LIBALLOC"}
        group, pair = cards["XXALLOC"]
        assert (pair["release"], pair["caller_count"], pair["paired_callers"]) == ("XXFREE", 4, 2)
        for side in ("acquire", "release"):
            loc = pair[side + "_location"]
            assert pair[side + "_statement"] in POOL.splitlines()[loc["line"] - 1]
        assert pair["word_pair"] == "alloc/free"
        assert {e["caller"] for e in pair["samples"]} == {"c:@F@busy", "c:@F@consumer"}
        assert {call for e in group["interfaces"] for call in e["storage_calls"]} == {
            "mmap",
            "munmap",
        }
        assert (
            next(e for e in group["interfaces"] if e["name"] == "XXAvailable")["operation"]
            == "query"
        )
        assert cards["ArenaTake"][1]["kind"] == "bulk_reset"
        assert cards["HandleAcquire"][1]["kind"] == "handle"
        assert cards["LIBALLOC"][1]["release"] == "LIBFREE"
        assert all(a["declaration_only"] for a in cards["LIBALLOC"][0]["interfaces"])
        assert cards["LIBALLOC"][0]["missing_evidence"]
        summary = receipt["resource_summary"]
        assert summary["recommended"] == 4 and summary["total_tokens"] == 27 * len(client.requests)
        assert summary["model_groups"] == summary["group_requests"] == 4
        assert summary["paired_caller_coverage"] == 3
        assert summary["module_coverage"] == summary["file_coverage"] == 1
        assert any(
            "XXFREE" in context
            for req in client.requests
            for p in req.get("candidates", [])
            for context in p.get("usage_contexts", [])
        )
        again = discover_project_primitives(config, index, llm_client=client)["receipt"]
        assert again["resource_summary"]["requests"] == 0
        assert again["resource_summary"]["model_groups"] == 0
        assert again["resource_summary"]["group_cache_hits"] == 4
        assert again["resource_summary"]["total_tokens"] == 0
        assert again["recommended_groups"] == receipt["recommended_groups"]
    finally:
        index.close()
    assert project.status()["automatic_ready"]
    assert not project.read()[1]["interfaces"]
    assert "recommended_groups" not in project.read()[1]["discovery_receipt"]
    page = project.get("/api/semantics/entries", "state=recommended&q=XXFREE")[1]
    assert page["total"] == 1 and page["rows"][0]["primary_pairs"][0]["acquire"] == "XXALLOC"
    assert project.get("/api/semantics/entries", "state=todo")[1]["total"] == 0
    cli = CliRunner().invoke(
        main,
        [
            "review-semantics",
            "--config",
            str(project.config_path),
            "--json",
            "--catalog",
            "recommended",
        ],
    )
    assert cli.exit_code == 0, cli.output
    assert json.loads(cli.output)["catalog"] == receipt["recommended_groups"]
    provider = AssistantProvider(ProjectLibrary(project.root.parent / "catalog-projects.json"))
    try:
        key = provider.library.open(str(project.config_path))["project"]["project_id"]
        result = provider.call_tool(
            "semantics.entries", {"project_id": key, "state": "recommended"}
        )
        assert result["rows"] == receipt["recommended_groups"]
        assert provider.call_tool("semantics.status", {"project_id": key})["ready"]
    finally:
        provider.close()
    (project.root / "unit.c").write_text(POOL.replace("store.head=p;", "other.head=p;"))
    assert project.get("/api/semantics/entries", "state=recommended")[0] != 200


@NATIVE
def test_macro_callbacks_header_folding_and_build_isolation(project):
    header = """
typedef struct Manager {void *(*cb)(void *, unsigned);} Manager;
static inline void *lib__alloc(Manager *m,unsigned n) {
#ifdef ALTERNATE
    return m->cb(0,n+1);
#else
    return m->cb(0,n);
#endif
}
static inline void lib__free(Manager *m,void *ptr){m->cb(ptr,0);}
#define lib_alloc(m,n) \\
    lib__alloc(m,n)
#define lib_free(m,p) lib__free(m,p)
"""
    inputs = {"common.h": header}
    for name in ("one", "two", "other"):
        inputs[name + ".c"] = (
            f'#include "common.h"\nvoid {name}(Manager*m){{void*p=lib_alloc(m,2);lib_free(m,p);}}\n'
        )
    cfg, index = compiled(
        project, inputs, [("one.c", []), ("two.c", []), ("other.c", ["-DALTERNATE"])]
    )
    client = Choose()
    try:
        data = discover_project_primitives(cfg, index, llm_client=client)["receipt"]
    finally:
        index.close()
    cards = data["recommended_groups"]
    assert len(cards) == len(client.requests) == 2
    assert [g["caller_count"] for g in cards] == [2, 1]
    assert [len(g["interfaces"][0]["variants"]) for g in cards] == [2, 1]
    for card in cards:
        pair = card["primary_pairs"][0]
        assert (pair["acquire"], pair["release"]) == ("lib_alloc", "lib_free")
        assert pair["paired_callers"] == card["caller_count"]
        assert card["protocol"] == "allocation"


def fixtures(root: Path, count: int):
    """Distinct global storage in a single compilation unit, no standard roots."""
    work = []
    path = root / "pools.c"
    for i in range(count):
        obj = f"pool{i}"
        shared = {"usr": "storage:" + obj, "name": obj, "value_kind": "global"}
        for role in ("ALLOC", "FREE"):
            name = f"XX{i}{role}"
            key = "c:@F@" + name
            get = role == "ALLOC"
            code = (
                f"void *{name}(void){{return {obj}.array[{obj}.count++];}}"
                if get
                else f"void {name}(void *ptr){{{obj}.array[--{obj}.count]=ptr;}}"
            )
            event = {
                "event_kind": "return" if get else "assignment",
                "uses": [shared],
                "location": {"line": len(work) + 1, "column": 10},
                "expression": code.partition("{")[2][:-1],
            }
            if get:
                event.update(return_value=f"{obj}.array[{obj}.count++]")
            else:
                event.update(
                    assignment_target=f"{obj}.array[--{obj}.count]", assignment_value="ptr"
                )
            body = {
                "complete": True,
                "parameters": [] if get else [{"name": "ptr"}],
                "events": [event],
                "return_value_kind": "pointer" if get else "void",
                "definition_start": {"line": len(work) + 1},
            }
            work.append(
                (
                    SimpleNamespace(source=str(path), usr=key, build_context_id="b"),
                    {"file": str(path), "code": code},
                    {"functions": [body]},
                    name,
                    "void *(void)" if get else "void (void *)",
                )
            )
    path.write_text("\n".join(i[1]["code"] for i in work))
    return {"b": work}


def run_plan(tmp_path, work, client, progress=None):
    plan = CatalogPlan()
    rows, audit = propose_contracts(
        client,
        work=work,
        roots={},
        link_groups=[],
        existing=[],
        root=tmp_path,
        catalog=plan,
        progress=progress,
    )
    assert rows == []
    return plan, audit


def test_501_groups_resume_cache_revalidation_and_model_identity(tmp_path):
    work = fixtures(tmp_path, 501)
    model = Choose()

    def cancel(stage, data):
        if data["completed"] == 2:
            raise PreparationCancelled()

    with pytest.raises(PreparationCancelled):
        run_plan(tmp_path, work, model, cancel)
    plan, audit = run_plan(tmp_path, work, model)
    assert len(plan.tasks) == len(plan.groups) == audit["eligible"] == audit["reviewed"] == 501
    assert audit["requests"] == 499 and audit["cache_hits"] == 2 and not audit["errors"]
    assert len(model.requests) == 501 and audit["candidate_functions"] == 1002
    assert len(directory_results(plan, set())[0]) == 501
    work["b"][0][1]["code"] = work["b"][0][1]["code"].replace("return", "/* changed */return")
    _, audit = run_plan(tmp_path, work, model)
    assert audit["cache_hits"] == 500 and audit["requests"] == 1
    one = {"b": work["b"][:2]}
    model.models = ["revised"]
    assert run_plan(tmp_path, one, model)[1]["requests"] == 1
    assert run_plan(tmp_path, one, model)[1]["requests"] == 0


def test_invalid_pair_references_only_retry_group_format(tmp_path):
    work = fixtures(tmp_path, 1)

    class Invalid(Choose):
        def chat_completion(self, messages, **kwargs):
            assert "changes" not in messages[-1]["content"]
            reply = super().chat_completion(messages, **kwargs)
            content = reply["choices"][0]["message"]
            first = json.loads(content["content"])["pairs"][0]
            first["acquire_ref"] = first["release_ref"]
            content["content"] = json.dumps({"pairs": [first]})
            return reply

    bad = Invalid()
    plan, audit = run_plan(tmp_path, work, bad)
    good, optional = directory_results(plan, set())
    assert not good and len(optional) == 1
    assert audit["errors"] and audit["requests"] == 2
    assert audit["responses"][0]["review_modes"] == ["group", "group_repair"]
    task = plan.tasks[0]
    targets = {t["id"]: t for t in task["public"]["targets"]}
    pair = task["public"]["candidates"][0]
    ref = next(iter(targets[pair["acquire"]]["refs"]))
    answer = {
        "id": pair["id"],
        "condition": "有空位",
        "reason": "取出对象（" + ref + "）",
        "acquire_ref": ref,
        "release_ref": next(iter(targets[pair["release"]]["refs"])),
    }
    response = check_reply(task, json.dumps({"pairs": [answer]}))
    assert response[0]["reason"] == "取出对象（pools.c:1）"
    answer["reason"] = "取出对象（f42.99）"
    with pytest.raises(ValueError, match="Unknown source reference"):
        check_reply(task, json.dumps({"pairs": [answer]}))
    for item in (
        {"contracts": [{}], "pairs": []},
        {"pairs": [{"id": "ghost"}]},
        {"pairs": "invalid"},
    ):
        with pytest.raises(ValueError):
            check_reply(task, json.dumps(item))
    no_model, stats = run_plan(tmp_path, work, None)
    assert stats["requests"] == 0 and len(directory_results(no_model, set())[1]) == 1
    fixed, audit = run_plan(tmp_path, work, Choose())
    assert audit["requests"] == 1 and not audit["errors"]
    assert len(directory_results(fixed, set())[0]) == 1


@pytest.mark.parametrize("decision", ["confirmed", "rejected"])
def test_decision_depends_on_actual_definition_and_callees_not_usage(project, decision):
    row = candidate(project.root)
    row.update(status=decision, proposal_origin="llm_source_composition")

    def facts(name):
        return {
            "build_context_id": "synthetic-build",
            "usr": "c:@F@" + name,
            "function": name,
            "file": "unit.c",
            "source_digest": "same",
            "fact_digest": "same",
        }

    def node(f):
        return {"id": canonical_digest((f["build_context_id"], f["usr"]))[:20]}

    data = [facts("allocate"), facts("helper"), facts("caller")]
    payload = {
        "function_fact_summaries": data,
        "contract_proposals": {
            "units": [{**data[0], "batch_id": "old", "proposal_ids": [row["id"]]}],
            "request_packets": [
                {"batch_id": "old", "packet": {"nodes": [node(f) for f in data[:2]]}}
            ],
        },
    }
    ref = _write_discovery_evidence(
        project.root, receipt=payload, interfaces=[row], dispatchers=[], pointer_bindings=[]
    )
    row.update(evidence_ref=ref + "#" + row["id"], review_note="human decision")
    data[2]["fact_digest"] = "usage changed"
    assert _current_model_decisions(project.root, [row], data) == [row]
    for i in (0, 1):
        for key in ("build_context_id", "fact_digest", "source_digest", "usr"):
            current = deepcopy(data)
            current[i][key] = "changed"
            assert not _current_model_decisions(project.root, [row], current)


def test_keyword_variants_and_name_alone_do_not_trigger_a_model(tmp_path):
    assert words("XXALLOC") == ("xx", "alloc")
    assert words("XXFREE") == ("xx", "free")
    assert words("PoolAcquire") == ("pool", "acquire")
    assert words("obj_put") == ("obj", "put")
    model = Choose()
    work = fixtures(tmp_path, 1)
    for item in work["b"]:
        item[2]["functions"][0]["events"] = []
    assert not run_plan(tmp_path, work, model)[1]["requests"]


@NATIVE
def test_wrong_pool_query_duplicates_and_public_wrapper_ranking(project):
    text = r"""
typedef struct Bucket {int data[12], left, right;} Bucket;
int *BlockTake(Bucket *b){return &b->data[b->left++];}
void BlockPut(Bucket *b,int *object){b->data[--b->left]=*object;}
void OtherPut(Bucket *b,int *object){b->data[--b->right]=*object;}
int *BlockPeek(Bucket *b){return &b->data[b->left];}
void wrong(Bucket *a,Bucket *b) {int *x=BlockTake(a);OtherPut(b,x);}
int *PublicTake(Bucket *pool){return BlockTake(pool);}
int *OuterTake(Bucket *pool){return PublicTake(pool);}
void PublicPut(Bucket *pool,int *value){BlockPut(pool,value);}
void use1(Bucket *pool){int *x=OuterTake(pool);PublicPut(pool,x);}
void use2(Bucket *pool){int *x=OuterTake(pool);PublicPut(pool,x);}
void use3(Bucket *pool){int *x=OuterTake(pool);PublicPut(pool,x);}
void use0(Bucket *pool){int *x=BlockTake(pool);BlockPut(pool,x);}
typedef struct Fifo {int values[3],pos;} Fifo;
int queue_pop(Fifo *q){return q->values[--q->pos];}
void queue_push(Fifo *q,int item){q->values[q->pos++]=item;}
void pump(Fifo *q){int item=queue_pop(q);queue_push(q,item);}
"""
    cfg, index = compiled(project, {"unit.c": text})
    model = Choose()
    try:
        r = discover_project_primitives(cfg, index, llm_client=model)["receipt"]
    finally:
        index.close()
    assert not r["contract_proposals"]["errors"]
    assert len(r["recommended_groups"]) == 1
    card = r["recommended_groups"][0]
    assert len(card["primary_pairs"]) == 1 and not card["other_pairs"]
    pair = card["primary_pairs"][0]
    assert pair["acquire"] == "OuterTake" and pair["release"] == "PublicPut"
    assert pair["caller_count"] == 5
    assert pair["paired_callers"] == 4
    assert all(
        t["name"] not in {"OtherPut", "BlockPeek", "queue_pop", "queue_push"}
        for m in model.requests
        for t in m.get("targets", [])
    )


@NATIVE
def test_cpp_same_spelling_and_distinct_storage_objects(project):
    header = """
struct Pool { char storage[128]; int slot; };
static Pool local;
static char *XXALLOC(){return &local.storage[local.slot++];}
static void XXFREE(char *item){local.storage[--local.slot]=*item;}
"""
    cfg, index = compiled(
        project,
        {
            "one.cc": header + "\nvoid run1(){char *v=XXALLOC();XXFREE(v);}",
            "two.cc": header.replace("128", "64") + "\nvoid run2(){char *v=XXALLOC();XXFREE(v);}",
        },
        [("one.cc", ["-std=c++17"]), ("two.cc", ["-std=c++17"])],
    )
    try:
        r = discover_project_primitives(cfg, index, llm_client=Choose())["receipt"]
    finally:
        index.close()
    cards = r["recommended_groups"]
    assert len(cards) == len({g["build_context_id"] for g in cards}) == 2
    assert all(g["caller_count"] == g["paired_callers"] == 1 for g in cards)
    assert all(len({api["file"] for api in g["interfaces"]}) == 1 for g in cards)


@NATIVE
def test_cpp_receivers_nested_pools_and_declaration_mismatch(project):
    source = """
struct Block { Block* next; };
struct Pool {
    Block *head;
    Block *alloc() { Block* v=head; if(v) head=v->next; return v; }
    void free(Block *v) { v->next=head; head=v; }
    bool full() {return head==nullptr;}
};
void good(Pool &a){Block *x=a.alloc(); if (x) a.free(x);}
void bad(Pool &a, Pool &b){Block *x=a.alloc(); b.free(x);}
struct Store {Pool left,right;};
static Store state;
Block *XAlloc(){Block *p=state.left.head; if(p) state.left.head=p->next;return p;}
void XFree(Block *p){p->next=state.left.head; state.left.head=p;}
void YFree(Block *p){p->next=state.right.head; state.right.head=p;}
extern Block *ZAlloc(Pool *p);
extern void ZFree(Pool *p,Block *v);
void wrong(Pool *a, Pool *b) {Block *v=ZAlloc(a);ZFree(b,v);}
void shadow(Pool *a) {Block *item=ZAlloc(a);{Block *item=nullptr; ZFree(a,item);}}
"""
    cfg, index = compiled(project, {"unit.cc": source}, [("unit.cc", ["-std=c++17"])])
    model = Choose()
    try:
        r = discover_project_primitives(cfg, index, llm_client=model)["receipt"]
    finally:
        index.close()
    pairs = {p["acquire"]: p for g in r["recommended_groups"] for p in g["primary_pairs"]}
    assert set(pairs) == {"Pool::alloc", "XAlloc"}
    method = pairs["Pool::alloc"]
    assert (method["release"], method["kind"]) == ("Pool::free", "pool")
    assert (method["caller_count"], method["paired_callers"]) == (2, 1)
    assert method["counterexamples"][0]["calls"] == ["a.alloc()", "b.free(x)"]
    assert pairs["XAlloc"]["release"] == "XFree"
    assert all(
        t["name"] not in {"YFree", "ZAlloc", "ZFree", "Pool::full"}
        for payload in model.requests
        for t in payload["targets"]
    )


@NATIVE
def test_missing_definition_creators_and_unrelated_names(project):
    cfg, index = compiled(
        project,
        {"unit.c": """
typedef struct Object Object;
extern Object *WidgetCreate(int n); extern void WidgetDestroy(Object *v);
extern void WidgetLog(Object *v);
void app(void){Object *x=WidgetCreate(5);WidgetLog(x);WidgetDestroy(x);}
extern void *NOALLOC(void);
extern void NOFREE(void *ptr);
void logging(void *p){NOALLOC(); NOFREE(p);}
"""},
    )
    client = Choose()
    try:
        r = discover_project_primitives(cfg, index, llm_client=client)["receipt"]
    finally:
        index.close()
    assert len(r["recommended_groups"]) == 1
    assert all(target["name"] in target["source"] for target in client.requests[0]["targets"])
    p = r["recommended_groups"][0]["primary_pairs"][0]
    assert (p["acquire"], p["release"], p["kind"]) == ("WidgetCreate", "WidgetDestroy", "lifetime")
    assert (p["acquire_statement"], p["release_statement"]) == (
        "WidgetCreate(5)",
        "WidgetDestroy(x)",
    )
    assert p["acquire_location"] == p["release_location"]


@NATIVE
def test_out_pointer_is_the_resource_and_returned_status_is_not_a_handle(project):
    source = """
typedef struct Block {struct Block* next;} Block;
typedef struct Pool {Block* head;} Pool;
int PoolAcquire(Pool *p, Block **out){
    Block *b=p->head; if(!b) return 0;
    p->head=b->next;
    *out=b;
    return 1;
}
void PoolRelease(Pool *p, Block *b){b->next=p->head;p->head=b;}
void CloseStatus(Pool *p, int status){if(status)p->head=0;}
void ok(Pool *a){Block *b;if(PoolAcquire(a,&b))PoolRelease(a,b);}
void mismatch(Pool *a, Pool *b){Block *v;if(PoolAcquire(a,&v))PoolRelease(b,v);}
void status(Pool *a){Block *b;int success=PoolAcquire(a,&b);CloseStatus(a,success);}
extern _Bool SessionOpen(void);extern void SessionClose(_Bool code);
extern float OtherOpen(void);extern void OtherClose(float value);
void unrelated(void){_Bool s=SessionOpen();SessionClose(s);float f=OtherOpen();OtherClose(f);}
"""
    cfg, index = compiled(project, {"unit.c": source})
    client = Choose()
    try:
        r = discover_project_primitives(cfg, index, llm_client=client)["receipt"]
    finally:
        index.close()
    assert len(client.requests) == 1
    assert {t["name"] for t in client.requests[0]["targets"]} == {"PoolAcquire", "PoolRelease"}
    p = r["recommended_groups"][0]["primary_pairs"][0]
    assert (p["acquire"], p["release"], p["kind"]) == ("PoolAcquire", "PoolRelease", "pool")
    assert p["output_parameter"] == "out" and p["acquire_statement"] == "*out=b"
    assert p["carrier"] == "b"
    assert (p["caller_count"], p["paired_callers"]) == (3, 1)
    assert p["counterexamples"][0]["calls"] == ["PoolAcquire(a,&v)", "PoolRelease(b,v)"]


@NATIVE
def test_non_keyword_global_head_pair_without_callers(project):
    cfg, index = compiled(
        project,
        {"unit.c": """
typedef struct Block {struct Block *next;} Block;
typedef struct Control {Block *head;} Control;
static Control state;
Block *ziehen(void) {
    Block *p = state.head; if(p) state.head=p->next; return p;
}
void legen(Block *p) {p->next=state.head;state.head=p;}
Block *ansicht(void) {return state.head;}
"""},
    )
    client = Choose()
    try:
        r = discover_project_primitives(cfg, index, llm_client=client)["receipt"]
    finally:
        index.close()
    assert len(client.requests) == 1
    assert {t["name"] for t in client.requests[0]["targets"]} == {"ziehen", "legen"}
    group = r["recommended_groups"][0]
    assert group["primary_pairs"][0]["paired_callers"] == 0
    assert "未观察到同一调用者传递对象" in group["missing_evidence"]


def test_cannot_splice_two_declaration_only_calls():
    task = {
        "public": {
            "targets": [
                {"id": "get", "declaration_only": True, "refs": {"a": "get(1)", "b": "get(2)"}},
                {"id": "put", "declaration_only": True, "refs": {"c": "put(x)", "d": "put(y)"}},
            ],
            "candidates": [
                {
                    "id": "p1",
                    "acquire": "get",
                    "release": "put",
                    "samples": [["get(1)", "put(x)"], ["get(2)", "put(y)"]],
                }
            ],
        }
    }
    reply = {
        "pairs": [
            {
                "id": "p1",
                "acquire_ref": "a",
                "release_ref": "d",
                "condition": "success",
                "reason": "same object",
            }
        ]
    }
    with pytest.raises(ValueError, match="same observed hand-off"):
        check_reply(task, json.dumps(reply))
    reply["pairs"][0]["release_ref"] = "c"
    assert check_reply(task, json.dumps(reply))[0]["release_statement"] == "put(x)"


def test_small_context_splits_by_whole_pairs(tmp_path):
    # Simulate a family with multiple acquisition operations and one return.
    work = fixtures(tmp_path, 1)
    for idx in range(1, 14):
        orig = deepcopy(work["b"][0])
        new_name = "ZZ" + str(idx) + "ALLOC"
        orig[0].usr = "c:@F@" + new_name
        orig[1]["code"] = orig[1]["code"].replace(orig[3], new_name)
        work["b"].append((*orig[:3], new_name, orig[4]))
    model = Choose()
    model.context_window = 2048
    plan, audit = run_plan(tmp_path, work, model)
    assert len(plan.groups) == 1
    assert len(model.requests) > 1
    assert audit["model_groups"] == 1
    assert audit["group_requests"] == audit["group_task_count"] == len(model.requests)
    assert sum(len(p["candidates"]) for p in model.requests) == 14
    assert not audit["errors"]
    for payload in model.requests:
        ids = {t["id"] for t in payload["targets"]}
        assert all(p["acquire"] in ids and p["release"] in ids for p in payload["candidates"])
    good, weak = directory_results(plan, set())
    assert len(good) == 1 and not weak
    assert len(good[0]["other_pairs"]) == 13


@NATIVE
@pytest.mark.skipif(
    not os.environ.get("ZSCOPE_UI_PLAYWRIGHT_MODULE"), reason="Requires Linux Playwright"
)
def test_group_directory_browser_navigation_and_mobile(project, monkeypatch):
    from http.server import ThreadingHTTPServer
    import subprocess
    import threading
    from zscope.web import server

    cfg, index = compiled(project, {"unit.c": POOL})
    try:
        discover_project_primitives(cfg, index, llm_client=Choose())
    finally:
        index.close()
    library = ProjectLibrary(project.root.parent / "catalog-ui.json")
    selected = library.open(str(project.config_path))["project"]["project_id"]
    monkeypatch.setattr(server, "_project_library", library)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.ZScopeHandler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        script = """
        const assert=require('node:assert/strict');
        const {chromium}=require(process.env.ZSCOPE_UI_PLAYWRIGHT_MODULE);
        (async()=>{
          const browser=await chromium.launch({executablePath:process.env.ZSCOPE_UI_CHROMIUM});
          try {
            const page=await browser.newPage();
            const errors=[];
            page.on('pageerror',e=>errors.push(e.message));
            page.setDefaultTimeout(12000);
            await page.goto(process.argv[1],{waitUntil:'networkidle'});
            const panel=page.locator('.sem-catalogue');
            assert.equal(await panel.locator('.sem-pair').first().innerText(),'XXALLOC ↔ XXFREE');
            await panel.getByRole('button',{name:'推荐配对'}).click();
            await panel.getByRole('textbox').fill('XXFREE');
            const reply=page.waitForResponse(r=>r.url().includes('state=recommended&page=1&q=XXFREE'));
            await panel.getByRole('textbox').press('Enter');
            await reply;
            const card=panel.locator('.sem-resource').first();
            await card.locator('summary').first().click();
            await card.getByText('推荐 · 待核实').first().waitFor();
            await card.getByText(/底层存储.*munmap/).waitFor();
            await card.getByText(/底层存储.*mmap/).waitFor();
            await page.setViewportSize({width:390,height:844});
            assert.equal(await panel.evaluate(el=>el.scrollWidth<=el.clientWidth),true);
            await panel.getByRole('button',{name:'已核验'}).click();
            await panel.getByText('没有符合条件的条目。').waitFor();
            assert.deepEqual(errors,[]);
          } finally {await browser.close();}
        })().catch(e=>{console.error(e);process.exitCode=1});
        """
        subprocess.run(
            [
                "node",
                "-e",
                script,
                f"http://127.0.0.1:{httpd.server_port}/?project={selected}#tab=semantics",
            ],
            check=True,
            timeout=75,
        )
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)
        library.close()
