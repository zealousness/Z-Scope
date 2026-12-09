"""Range P0 regressions at the compiled candidate and validation boundaries."""

from dataclasses import replace

import pytest

from zscope.core.candidates.graph import GraphCandidateGenerator
from zscope.core.candidates.regex import RegexCandidateGenerator
from zscope.core.candidates.cpp_domains.source_events import (
    _distinct_call_events,
    ordered_lines,
    source_events,
)
from zscope.core.candidates.cpp_domains.models import ClangCfgLine
from zscope.semantics.contracts import ApiContract, code_tokens


@pytest.mark.parametrize("native", [True, False])
def test_prepared_graph_formals_keep_contract_identity(native):
    graph = GraphCandidateGenerator(object())
    canonical = "int (int, const void *, unsigned long)"
    name = "bridge"
    code = """12 | int bridge(int reliable_fd,
13 |            const void *data,
14 |            size_t len) {
15 |     return peer_inter_fd(reliable_fd);
16 | }"""
    body = {
        "complete": True,
        "owner": {"usr": "c:@F@bridge"},
        "parameters": [{"name": n} for n in ("reliable_fd", "data", "len")],
        "events": [{"event_kind": "call", "callee": {"name": "peer_inter_fd"}, "location": {"line": 15}}],
    }
    facts = {"complete": True, "build_context_id": "B", "functions": [body]} if native else {}
    view = graph.prepare_function_view(
        name, {"signature": canonical, "file": "a.c", "code": code}, program_facts=facts
    )
    assert view and graph._signature_param_names(view.signature) == ["reliable_fd", "data", "len"]
    assert view.parameter_names == (("reliable_fd", "data", "len") if native else None)
    ctx = graph._view_context(view)
    assert ctx["signature"] == canonical
    contract = ApiContract.from_row(
        {
            "kind": "recv_source",
            "source": "project_semantics:fixture",
            "contract": {
                "verification": {
                    "identity_verified": True,
                    "authority": "explicit_user_assumption",
                },
                "symbol": {"name": name, "usr": "c:@F@bridge", "signature": canonical},
            },
        }
    )
    assert contract
    graph.semantics.contracts.add(contract)
    with graph._bound_view(ctx):
        assert graph.semantics.contracts.find_for_call(
            name, usr="c:@F@bridge", signature=" ".join(code_tokens(ctx["signature"]))
        ) == [contract]
    assert view.identity == replace(view, signature="int bridge(int renamed)").identity
    issues = graph.generate_for_prepared_views([(view, facts)])
    assert "encoded_or_reliable_fd_passed_to_raw_fd_contract" in {i["rule"] for i in issues}
    if native:
        changed = {**body, "parameters": [{"name": n} for n in ("fd", "data", "len")]}
        changed_facts = {**facts, "functions": [changed]}
        renamed = graph.prepare_function_view(
            name, {"signature": canonical, "file": "a.c", "code": code}, program_facts=changed_facts
        )
        assert renamed.identity == view.identity and renamed.parameter_names[0] == "fd"
        assert not any(
            i["rule"] == "encoded_or_reliable_fd_passed_to_raw_fd_contract"
            for i in graph.generate_for_prepared_views([(renamed, changed_facts)])
        )


def test_compiled_persistent_assignments_leave_local_exit_checks(tmp_path):
    from test_fast_precision_optimization import _status_database, _status_index
    from zscope.core.candidates.clang_ast_cfg import ClangAstCfgCandidateGenerator

    db = _status_database(tmp_path, caller="""
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
struct Box { char *name; };
static struct { struct { int *items; } queue; } retained;
static int descriptor;
static struct Box *indirect;
int durable_heap(int n) {
    retained.queue.items = calloc(n, sizeof(int));
    if (n < 2) return -1;
    return 0;
}
int durable_descriptor(int fail) {
    descriptor = open("/dev/null", O_RDONLY);
    if (fail) return -1;
    return 0;
}
int local_heap(int n) {
    int *p = calloc(n, sizeof(int));
    if (n < 2) return -1;
    return 0;
}
int local_field(int fail) {
    struct Box info;
    info.name = malloc(16);
    if (fail) return -1;
    return 0;
}
int local_pointer_field(int fail) {
    struct Box *proc = malloc(sizeof(*proc));
    if (!proc) return -1;
    proc->name = strdup("name");
    if (fail) return -1;
    free(proc);
    return 0;
}
int indirect_field(int fail) {
    indirect->name = malloc(16);
    if (fail) return -1;
    return 0;
}
int guarded_member(int flag) {
    struct { struct Box inner; } info;
    info.inner.name = malloc(16);
    if (info.inner.name) {
        if (flag) {
            info.inner.name[0] = 'a';
        }
    }
    return 0;
}
int unguarded_member(int flag) {
    struct { struct Box inner; } info;
    info.inner.name = malloc(16);
    if (info.inner.name) {
        flag = 1;
    }
    info.inner.name[0] = 'b';
    return flag;
}
int main(void) { return 0; }
""", callee="")
    source = str(tmp_path / "a.c")
    cfg_leak = "clang_cfg_acquire_without_release_on_exit"
    error_leak = "error_path_allocation_not_released"
    regex_leak = "same_function_allocation_not_released"
    with _status_index(db) as index:
        get = index.get_function_program_facts
        cfg = ClangAstCfgCandidateGenerator(program_facts_provider=get)
        regex = RegexCandidateGenerator(program_facts_provider=get)
        source_cfg = ClangAstCfgCandidateGenerator()
        source_regex = RegexCandidateGenerator()
        for name, owner in (
            ("durable_heap", None),
            ("durable_descriptor", None),
            ("local_heap", "p"),
            ("local_field", "info.name"),
            ("local_pointer_field", "proc->name"),
            ("indirect_field", "indirect->name"),
        ):
            assert get(name, source)["complete"]
            code = index.get_function_impl(name, file_path=source, include_context=False)["code"]
            cfg_issues = cfg.generate_issues(name, code, source)
            regex_issues = regex.generate_issues(name, code, source)
            leaks = [issue for issue in cfg_issues if issue["rule"] == cfg_leak]
            regex_rules = {issue["rule"] for issue in regex_issues}
            if owner:
                assert any(f"`{owner}`" in issue["description"] for issue in leaks), name
                assert {regex_leak, error_leak} <= regex_rules, name
            else:
                assert not leaks and {regex_leak, error_leak}.isdisjoint(regex_rules), name
                assert not any(i["rule"] == "clang_cfg_fd_open_return_without_close" for i in cfg_issues)
            if name == "durable_heap":
                assert any(i["rule"] == cfg_leak for i in source_cfg.generate_issues(name, code, source))
                assert {regex_leak, error_leak} <= {
                    i["rule"] for i in source_regex.generate_issues(name, code, source)
                }
        for name, vulnerable in (("guarded_member", False), ("unguarded_member", True)):
            code = index.get_function_impl(name, file_path=source, include_context=False)["code"]
            rules = {i["rule"] for i in cfg.generate_issues(name, code, source)}
            assert ("clang_cfg_alloc_result_deref_without_null_guard" in rules) is vulnerable


def test_fd_decoder_macro_and_raw_fd_call(tmp_path):
    from test_fast_precision_optimization import _status_database, _status_index

    db = _status_database(tmp_path, caller="""
#define RAW_FD(v) ((int)((v) & 0xffffu))
int is_inter_fd(int fd) { return fd >= 0; }
int bridge(int reliable_fd) {
    if (!is_inter_fd(reliable_fd)) return -1;
    return 0;
}
int decode(int encoded_fd) {
    unsigned check = ((unsigned)encoded_fd >> 16) & 0xffffu;
    if (check != 0x5au) return -1;
    return RAW_FD((unsigned)encoded_fd);
}
int decode_without_check(int encoded_fd) {
    return RAW_FD((unsigned)encoded_fd);
}
int main(void) { return 0; }
""", callee="")
    rule = "encoded_or_reliable_fd_passed_to_raw_fd_contract"
    with _status_index(db) as index:
        for name, source_match in (("bridge", True), ("decode", False), ("decode_without_check", True)):
            path = str(tmp_path / "a.c")
            impl = index.get_function_impl(name, file_path=path, include_context=False)
            facts = index.get_function_program_facts(name, path)
            assert facts["complete"]
            for native in (True, False):
                graph = GraphCandidateGenerator(object())
                observed = facts if native else {}
                view = graph.prepare_function_view(name, impl, program_facts=observed)
                issues = graph.generate_for_prepared_views([(view, observed)])
                assert any(i["rule"] == rule for i in issues) is (name == "bridge" if native else source_match)


@pytest.mark.parametrize(
    "prefix, expected",
    [
        ("", True),
        ("if (idx >= g_table_cap) { int *new_arr = calloc(2 * idx, sizeof(int));\n"
         "g_table = new_arr; g_table_cap = 2 * idx; }", False),
        ("g_table[0] = 0;", True),
        ("if (g_table == other) return;\n*g_table = 0;", True),
        ("// g_table = other;", True),
    ],
)
def test_fixed_global_index_uses_only_direct_base_assignment(prefix, expected):
    graph = GraphCandidateGenerator(object())
    view = graph.prepare_function_view("store", {
        "signature": "void store(int idx, int val)",
        "file": "index.c",
        "code": f"void store(int idx, int val) {{\n{prefix}\n    g_table[idx] = val;\n}}",
    })
    issues = graph.generate_for_prepared_views([(view, {})])
    assert any(i["rule"] == "unchecked_param_indexes_fixed_global_array" for i in issues) is expected


@pytest.mark.parametrize("native", [False, True])
def test_prepared_multiline_caller_and_callee_keep_external_write_bound(native):
    g = GraphCandidateGenerator(object())
    examples = [
        (
            "transfer",
            ["fd", "buffer", "length"],
            """int transfer(int fd,
            char *buffer,
            unsigned length) {
            for (unsigned i = 0; i < length; ++i) {
                receive(fd, buffer + i, length - i);
            }
            return 0;
        }""",
        ),
        (
            "process",
            ["fd", "out", "frame"],
            """int process(int fd,
            char *out,
            struct frame *frame) {
            transfer(fd, out, frame->length);
            return 0;
        }""",
        ),
    ]
    views = []
    for name, params, code in examples:
        facts = (
            {
                "build_context_id": "B",
                "complete": True,
                "functions": [
                    {
                        "complete": True,
                        "owner": {"usr": "c:@F@" + name},
                        "parameters": [{"name": param} for param in params],
                    }
                ],
            }
            if native
            else {}
        )
        view = g.prepare_function_view(name, {"file": "a.c", "code": code}, program_facts=facts)
        views.append((view, facts))
    issues = g.generate_for_prepared_views(views)
    assert any(
        i["rule"] == "caller_limit_indexes_fixed_local_array"
        and i["function"] == "process"
        and "frame->length" in i["source"]
        for i in issues
    )


@pytest.mark.parametrize(
    "name, lock, fmt, expected",
    [
        ("signal_handler", True, True, True),
        ("signal_handler", False, True, False),
        ("signal_handler", True, False, False),
        ("ordinary_function", True, True, True),
    ],
)
def test_signal_lead_is_candidate_only(name, lock, fmt, expected):
    g = GraphCandidateGenerator(object())
    code = [f"int {name}(int sig) {{"]
    if lock:
        code.append("pthread_mutex_trylock(&g_signal_sem);")
    if fmt:
        code.append('snprintf(text, sizeof(text), "%d", sig);')
    code.append("return 0; }")
    view = g.prepare_function_view(name, {"file": "a.c", "code": "\n".join(code)}, program_facts={})
    issues = g.generate_for_prepared_views([(view, {})])
    assert any(i["rule"] == "signal_path_uses_locking_and_formatting" for i in issues) is expected


@pytest.mark.parametrize(
    "expression, ordered",
    [
        ("calloc(n, sizeof(*p))", True),
        ("calloc(n, _Alignof(int))", True),
        ("calloc(n, (a + 1))", True),
        ("f(g(), h())", False),
        ("(a(), b())", False),
        ("flag && f()", False),
        ("flag || f()", False),
        ("flag ? f() : g()", False),
    ],
)
def test_allocation_expression_order(expression, ordered):
    assert source_events("p = " + expression + ";")[0].ordered is ordered


def test_only_duplicate_cfg_call_collapses():
    line = "1 | p = (int*)calloc(n, sizeof(int));"
    loc = {"file": "a.c", "line": 1, "column": 11, "offset": 10}
    empty = {
        "operation": "calloc(n,sizeof(int))",
        "location": loc,
        "end": {"offset": 31},
        "callee": {"usr": "c:@F@calloc"},
        "block": 1,
        "ast_kind": "CallExpr",
        "event_kind": "call",
        "macro_expansion": True,
        "object": {},
        "ordinal": 1,
    }
    obj = {**empty, "object": {"usr": "local:p"}, "ordinal": 2}
    other = {**empty, "block": 2}
    assert _distinct_call_events([empty, obj, other]) == [obj, other]
    parsed = [ClangCfgLine(number=1, raw=line, text=line, index=0, block_id=0)]
    assert (
        len(ordered_lines(parsed, ClangCfgLine, {"complete": True, "events": [empty, obj, other]}))
        == 2
    )


@pytest.mark.parametrize(
    "cleanup, expected", [("", True), ("free(p);", False), ("return p;", False)]
)
def test_nested_calloc_anchors(cleanup, expected):
    from zscope.core.candidates.clang_ast_cfg import ClangAstCfgCandidateGenerator

    code = f"""1424 | void *read_count(int n) {{
1425 |     int *p = (int*)calloc(n, sizeof(*p));
1426 |     if (!p) {{
1427 |         return 0;
1428 |     }}
1429 |     p[0] = n;
1432 |     {cleanup}
1433 |     return 0;
1434 | }}"""
    from semantic_fixtures import configured_test_semantics

    regex = RegexCandidateGenerator(configured_test_semantics())
    expression = "pid_list = (uint32_t *)_safe_calloc(area + 1, sizeof(uint32_t));"
    assert regex._bound_api_calls(expression, {"calloc"}) == [("_safe_calloc", "pid_list")]
    assert source_events(expression)[0].ordered
    rows = {i["rule"]: i for i in regex.generate_issues("read_count", code, "a.c")}
    rule = "same_function_allocation_not_released"
    assert (rule in rows) is expected
    if expected:
        assert rows[rule]["location"].endswith(":1425") and "1433" in rows[rule]["sink"]
    cfg = ClangAstCfgCandidateGenerator().generate_issues("read_count", code, "a.c")
    assert {
        r["location"].split(":")[-1]
        for r in cfg
        if r["rule"] == "clang_cfg_acquire_without_release_on_exit"
    } == ({"1433"} if expected else set())


def test_compiled_lock_windows_use_only_the_exact_blocking_forwarder(tmp_path):
    from test_fast_precision_optimization import _record_status, _status_database, _status_index
    from zscope.core.candidates.clang_ast_cfg import ClangAstCfgCandidateGenerator
    from zscope.core.candidates.cpp_domains.compiled_structure import (
        bind_window_effects,
        concurrent_accesses,
        _access_windows,
    )
    from zscope.core.candidates.function_facts import FunctionFactSummary, StatusCalleeFacts
    from zscope.retrieval.link_targets import LinkedTargets
    from zscope.semantics.defaults import default_local_pattern_semantics

    (tmp_path / "guard.h").write_text("""#include <pthread.h>
void acquire(pthread_mutex_t *, const char *, int);
void release(pthread_mutex_t *, const char *, int);
void conditional(pthread_mutex_t *, int);
void attempt(pthread_mutex_t *);
#define INNER(m) acquire((m), __FILE__, __LINE__)
#define LOCK(m) INNER(m)
#define UNLOCK(m) release((m), __FILE__, __LINE__)
""")
    caller = """#include "guard.h"
static pthread_mutex_t guard;
static pthread_mutex_t other_guard;
static int protected, mixed, uncertain, split;
static void (*callback)(void);
static int value;
void protected_set(void) { LOCK(&guard); protected++; UNLOCK(&guard); }
int protected_get(void) { LOCK(&guard); int r = protected; UNLOCK(&guard); return r; }
void mixed_set(void) { LOCK(&guard); mixed++; UNLOCK(&guard); }
int mixed_get(void) { LOCK(&guard); UNLOCK(&guard); return mixed; }
void maybe_set(int on) { conditional(&guard,on); uncertain++; }
int maybe_get(int on) { conditional(&guard,on); return uncertain; }
void split_set(void) { LOCK(&guard); split++; UNLOCK(&guard); }
int split_get(void) { LOCK(&other_guard); int r = split; UNLOCK(&other_guard); return r; }
void set_callback(void (*cb)(void)) { callback = cb; }
void call_callback(void) {
    if (!callback) return;
    callback();
}
int read_value(void) { return value; }
void set_value(int n) { value = n; }
void update_value(void) {
    int old = value;
    value = old + 1;
    value = old + 2;
}
int main(void) { return protected_get(); }
"""
    callee = """#include "guard.h"
#include <stdio.h>
static void log_result(const char *file, int rc) { fprintf(stderr, "%s %d", file, rc); }
void acquire(pthread_mutex_t *m, const char *file, int line) {
    if (!m) { log_result(file,line); return; }
    int rc = pthread_mutex_lock(m);
    if (rc != 0) { log_result(file,rc); }
}
void release(pthread_mutex_t *m, const char *file, int line) {
    if (!m) return;
    int rc = pthread_mutex_unlock(m);
    if (rc != 0) log_result(file,rc);
}
void conditional(pthread_mutex_t *m, int on) { if(on) pthread_mutex_lock(m); }
void attempt(pthread_mutex_t *m) { pthread_mutex_trylock(m); }
void narrowed(pthread_mutex_t *m) { if (!(unsigned char)(unsigned long)m) return; pthread_mutex_lock(m); }
"""
    db = _status_database(tmp_path, caller=caller, callee=callee)
    link = _record_status(db)
    with _status_index(db) as index:
        get = index.get_function_program_facts
        build_b = get("acquire", str(tmp_path / "b.c"))["build_context_id"]
        summaries = []
        registry = default_local_pattern_semantics().contracts
        for name, expected in (
            ("acquire", "exclusive"),
            ("release", "unlock"),
            ("conditional", None),
            ("attempt", None),
            ("narrowed", None),
        ):
            facts = get(name, str(tmp_path / "b.c"))
            body = facts["functions"][0]
            forwarder = body["candidate_structure"].get("lock_forwarder") or {}
            assert forwarder.get("action") == expected
            summaries.append(
                FunctionFactSummary.create(
                    function=name,
                    analysis_unit_id=name,
                    usr=body["owner"]["usr"],
                    file_path=str(tmp_path / "b.c"),
                    build_context_id=build_b,
                    source=callee,
                    program_facts=facts,
                )
            )
            contract = ApiContract.from_row(
                {
                    "kind": "unlock" if name == "release" else "lock",
                    "source": "project_semantics:fixture",
                    "contract": {
                        "symbol": {"name": name, "usr": body["owner"]["usr"]},
                        "carrier": {"kind": "argument", "argument_index": 0},
                        "status": "confirmed",
                        # No trusted contract effect for release; its verified AST
                        # must still replay the unlock before the next access.
                        "protocol": {"lock_mode": "exclusive"},
                        "verification": {
                            "effect_strength": "may",
                            "authority": "explicit_user_assumption",
                            "identity_verified": True,
                        },
                    },
                }
            )
            if name == "release":
                contract = replace(contract, source="inferred:project_semantics:fixture")
                assert not contract.effects_trusted
            registry.add(contract)
        links = LinkedTargets(index)
        provider = StatusCalleeFacts(
            summaries, link_targets=links.targets, link_diagnostics=links.diagnostics
        )
        for fn, obj, expect in (
            ("protected_set", "protected", False),
            ("protected_get", "protected", False),
            ("mixed_set", "mixed", False),
            ("mixed_get", "mixed", True),
            ("maybe_set", "uncertain", True),
            ("maybe_get", "uncertain", True),
            ("split_set", "split", True),
            ("split_get", "split", True),
            ("call_callback", "callback", True),
            ("update_value", "value", True),
        ):
            facts = get(fn, str(tmp_path / "a.c"))
            build_a = facts["build_context_id"]
            bindings, ids = bind_window_effects(
                facts, [], provider, {build_a: registry, build_b: registry}
            )
            assert ids == (set() if fn in {"call_callback", "update_value"} else {link["target_id"]})
            facts = {**facts, "window_effects": bindings}
            scope = next(s for s in facts["object_scopes"] if s["object_usr"].endswith("@" + obj))
            site = next(
                s
                for s in scope["sites"]
                if s["owner"]["usr"] == facts["functions"][0]["owner"]["usr"]
            )
            windows = list(_access_windows(site, registry, build_a, bindings.get(build_a)))
            assert windows
            if fn.startswith("maybe_"):
                assert all(w["possible_locks"] and not w["locks"] for w in windows)
            assert bool(list(concurrent_accesses(facts, registry))) is expect
            impl = index.get_function_impl(fn, file_path=str(tmp_path / "a.c"), include_context=False)
            gen = ClangAstCfgCandidateGenerator(program_facts_provider=lambda *_: facts)
            issues = gen.generate_issues(fn, impl["code"], str(tmp_path / "a.c"))
            matches = [i for i in issues if i["rule"] == "clang_cfg_global_state_written_with_and_without_lock"]
            assert len(matches) == int(expect), fn
            if not matches:
                continue
            witness = matches[0]["evidence_pack"]["concurrent_access"]
            if fn == "mixed_get":
                assert witness["peer_owner"] == "c:@F@mixed_set"
                assert witness["peer_locks"] and not witness["locks"]
            if fn in {"split_set", "split_get"}:
                assert witness["locks"] and witness["peer_locks"]
                assert set(witness["locks"]).isdisjoint(witness["peer_locks"])
            if fn in {"call_callback", "update_value"}:
                lines = caller.splitlines()
                primary = "if (!callback) return;" if fn == "call_callback" else "value = old + 1;"
                extra = ["callback();"] if fn == "call_callback" else ["int old = value;", "value = old + 2;"]
                assert lines[witness["access"]["line"] - 1].strip() == primary
                assert [lines[a["line"] - 1].strip() for a in witness["additional_accesses"]] == extra


@pytest.mark.parametrize("captured", [False, True])
def test_status_dependency_relinked_warm_cache_matches_cold(tmp_path, captured):
    from test_fast_precision_optimization import (
        _record_status,
        _scan_status_cache,
        _status_database,
    )

    caller = """int produce(int); int consume(void); int finish(void);
int main(int n, char **argv) {
    produce(n);
    consume();
    return finish();
}
"""
    if captured:
        caller = (
            caller.replace("    produce(n);", "    int rc = produce(n);")
            .replace("    consume();", "    rc = consume();")
            .replace("return finish();", "return rc;")
        )
    callee = """static int watched;
int produce(int n) { if (n < 0) return -1; watched = n; return 0; }
static int sink;
int consume(void) { sink = watched; return 0; }
int finish(void) { return 0; }
"""
    db = _status_database(tmp_path, caller=caller, callee=callee)

    def scan():
        state, records = _scan_status_cache(db)
        assert state["activated"] and not state["failures"]
        return [
            r["ticket"]["evidence"]["status_flow"]
            for r in records
            if r["ticket"]["evidence"].get("rule") == "error_probe_can_return_success"
        ]

    assert not scan()
    for n, can_fail in enumerate((True, False, True)):
        (tmp_path / "b.c").write_text(
            callee if can_fail else callee.replace("return -1", "return 0")
        )
        receipt = _record_status(db)
        warm = scan()
        assert bool(warm) is can_fail
        if warm:
            assert warm[0]["callee_build_context_id"] != warm[0]["build_context_id"]
            assert receipt["target_id"] in warm[0]["link_target_ids"]
            if not captured:
                assert warm[0]["observed_output_uses"] and any(
                    "finish" in name for name in warm[0]["linked_callees"]
                )
        from zscope.orchestration.parallel_analyzer import _FAST_STATIC_CACHE_DIRECTORY

        cache = tmp_path.joinpath(*_FAST_STATIC_CACHE_DIRECTORY)
        cache.rename(tmp_path / f"prior-scan-{n}")
        assert scan() == warm


def test_distinct_translation_unit_static_objects_do_not_form_a_status_flow(tmp_path):
    from test_fast_precision_optimization import (
        _record_status,
        _scan_status_cache,
        _status_database,
    )

    db = _status_database(
        tmp_path,
        caller="""int produce(int);
static int watched, sink;
int consume(void) { sink = watched; return 0; }
int main(int n, char **argv) { produce(n); consume(); return 0; }
""",
        callee="""static int watched;
int produce(int n) { if (n < 0) return -1; watched = n; return 0; }
""",
    )
    _record_status(db)
    state, _ = _scan_status_cache(db)
    assert state["activated"] and not state["failures"]
    assert not state["rule_execution"]["emitted_by_rule"].get("error_probe_can_return_success")
