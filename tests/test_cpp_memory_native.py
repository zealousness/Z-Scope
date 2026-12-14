import json
from cpp_memory_tools import compiler as native_compiler

from test_single_slot_pool import native_index
from zscope.core.analysis.analyzer import Analyzer
from zscope.core.candidates.adapters import clang_native_matcher_candidates_from_program_facts
from zscope.core.candidates.regex import RegexCandidateGenerator
from zscope.core.candidates.clang_ast_cfg import ClangAstCfgCandidateGenerator
from zscope.core.candidates.graph import GraphCandidateGenerator
from zscope.semantics.defaults import default_local_pattern_semantics
from zscope.rules.catalog import EffectiveRuleSet, RuleCatalog


def test_compiled_types_and_matchers(tmp_path):
    path = tmp_path / "layout.c"
    path.write_text(
        """#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <limits.h>
#include <unistd.h>
struct R { char text[12]; unsigned long count; };
int types(struct R *r, long length) {
    unsigned short n = length;
    int a[4], tmp;
    tmp = n + 2;
    r->text[2] = a[n - 1] + sizeof(r);
    return tmp;
}
void sinks(char *s, unsigned n) {
    char buf[12]; strcpy(buf,s); memcpy(buf,s,n); printf(s); system(s);
}
void front(char *s, unsigned n) { sinks(s,n); }
void safe_sinks(void) {
    char buf[12]; strcpy(buf,"ok"); memcpy(buf,"xx",2); printf("%s",buf); system("true");
}
int touch_leak(void) { char *p=malloc(8); p[0]=1; return 0; }
void touch_twice(void) { char *p=malloc(8); p[0]=1; free(p); free(p); }
void touch_once(void) { char *p=malloc(8); p[0]=1; free(p); }
void null_copy(char *s) { char *p=malloc(8); strcpy(p,s); free(p); }
void guarded_copy(char *s) { char *p=malloc(8); if (NULL == p) return; strcpy(p,s); free(p); }
struct PtrBox { char *buf; };
void store_guard(struct PtrBox *ctx) { ctx->buf=malloc(8); if (ctx->buf == NULL) return; ctx->buf[0]=1; }
void assigned_guard(void) { char *p; if (!(p=malloc(8))) return; p[0]=1; free(p); }
extern void consume(char *);
extern void consume_addr(char **);
extern void consume_box(struct PtrBox);
void offset_escape(void) { char *p=malloc(8); consume(p+1); }
struct PtrBox returned_box(void) { char *p=malloc(8); struct PtrBox box={p}; return box; }
void address_escape(void) { char *p=malloc(8); consume_addr(&p); }
void box_escape(void) { char *p=malloc(8); struct PtrBox box={p}; consume_box(box); }
void static_store(void) { static char *saved; char *p=malloc(8); saved=p; }
void guarded_compound(char *s, int err) { char *p=malloc(8); if (!p || err) return; strcpy(p,s); free(p); }
void unchecked_compound(char *s, int err) { char *p=malloc(8); if (!p && err) return; strcpy(p,s); free(p); }
void balanced(void) { char *p = malloc(8); free(p); }
void leak(void) { char *p = malloc(8); }
void take(char *);
void twice(char *p) { free(p); free(p); }
void reused(char *p) { free(p); take(p); }
void branches(char *p, int n) { if(n) free(p); else free(p); }
void renewed(char *p) { free(p); p=malloc(8); free(p); }
static int update(int v) { return v; }
int unchecked(int v) {
    update(
        v);
    return 0;
}
int checked(int v) { return update(v); }
int send_zero(int fd, char *s) { return send(fd, s, 1, 0); }
int send_safe(int fd, char *s) { return send(fd, s, 1, MSG_NOSIGNAL | MSG_DONTWAIT); }
int send_ignored(int fd, char *s) { signal(SIGPIPE, SIG_IGN); return send(fd, s, 1, 0); }
int send_default(int fd, char *s) { signal(SIGPIPE, SIG_DFL); return send(fd, s, 1, 0); }
int send_other(int fd, char *s) { signal(SIGTERM, SIG_IGN); return send(fd, s, 1, 0); }
int sendto_dgram(int fd, char *s, const struct sockaddr *dst, socklen_t len) { return sendto(fd, s, 1, 0, dst, len); }
int sendto_connected(int fd, char *s) { return sendto(fd, s, 1, 0, NULL, 0); }
int sendto_stream(char *s, const struct sockaddr *dst, socklen_t len) { int fd = socket(AF_INET, SOCK_STREAM, 0); return sendto(fd, s, 1, 0, dst, len); }
#define RESIZE(ptr, n) realloc(ptr, n)
void *resize_bad(void *p, unsigned n) { p = RESIZE(p, n); return p; }
void *resize_good(void *p, unsigned n) { void *next = realloc(p, n); return next ? next : p; }
void *resize_backup(void *p, unsigned n) { void *old = p; p = realloc(p, n); return p ? p : old; }
void *sub_size(unsigned n, unsigned h) { return malloc(n-h); }
void *sub_checked(unsigned n, unsigned h) { if(n<h) return 0; return malloc(n-h); }
void *truncate_size(unsigned long n) { return malloc((unsigned short)n); }
void *truncate_checked(unsigned long n) { if(n>USHRT_MAX) return 0; return malloc((unsigned short)n); }
int wait_bad(int pid) { int s; waitpid(pid,&s,0); return WEXITSTATUS(s); }
int wait_good(int pid) { int s; if(waitpid(pid,&s,0)!=pid) return 1; return WEXITSTATUS(s); }
int pointer_bad(void) { int *unknown; return *unknown; }
int pointer_good(int *init) { int *unknown; unknown=init; return *unknown; }
int after_free(int *p) { free(p); return *p; }
int after_replace(int *p, int *q) { free(p); p=q; return *p; }
void reset(char *p) { free(p); p=0; if(p) free(p); }
int read_alloc(void) { int *p=malloc(4); return *p; }
int guarded_alloc(void) { int *p=malloc(4); if(!p) return 1; return *p; }
int read_bad(int fd) { int x; read(fd,&x,sizeof(x)); return x; }
int read_checked(int fd) { int x; if(read(fd,&x,sizeof(x)) != sizeof(x)) return 1; return x; }
int read_initialized(int fd) { int x=0; read(fd,&x,sizeof(x)); return x; }
static void leaf(int fd,char *dst,unsigned n) { recv(fd,dst,n,0); }
static void relay(int fd,char *dst,unsigned n) { leaf(fd,dst,n); }
static void limited(int fd,char *dst,unsigned n,unsigned cap) { if(n>cap) return; recv(fd,dst,n,0); }
void net_bad(int fd) { char buffer[16]; unsigned n; read(fd,&n,sizeof(n)); relay(fd,buffer,n); }
static void clamp(int fd,char *dst,unsigned n,unsigned cap) { recv(fd,dst,n < cap ? n : cap,0); }
void net_clamped(int fd) { char buffer[16]; unsigned n; read(fd,&n,sizeof(n)); clamp(fd,buffer,n,sizeof(buffer)); }
void net_safe(int fd) { char buffer[16]; unsigned n; read(fd,&n,sizeof(n)); limited(fd,buffer,n,sizeof(buffer)); }
struct Big { char bytes[32]; };
void *small(void) { struct Big *p=malloc(sizeof(p)); return p; }
void *enough(void) { struct Big *p=malloc(sizeof(*p)); return p; }
char *short_copy(char *s) { char *p=malloc(strlen(s)); strcpy(p,s); return p; }
char *full_copy(char *s) { char *p=malloc(strlen(s)+1); strcpy(p,s); return p; }
void advance(void) { char *p=malloc(8); p++; free(p); }
void restore(void) { char *p=malloc(8); p++; p--; free(p); }
static char *slot;
int read_slot(void) { return *slot; }
int stale_mapping(void) { munmap(slot,4096); return read_slot(); }
int clear_mapping(void) { munmap(slot,4096); slot=0; return slot ? read_slot() : 0; }
int stale_slot(void) { free(slot); return read_slot(); }
int clear_slot(void) { free(slot); slot=0; return slot ? read_slot() : 0; }
void overwrite_slot(void) { slot=malloc(8); slot=malloc(12); }
void replace_slot(void) { slot=malloc(8); free(slot); slot=malloc(12); }
void *multiply(unsigned long n) { return malloc(n*4); }
void *multiply_ok(unsigned long n) { if(n>ULONG_MAX/4) return 0; return malloc(n*4); }
void *signed_length(int n) { return malloc(n); }
void *factory(size_t n) { void *p=malloc(n); if(!p) return NULL; memset(p,0,n); return p; }
void branch_alloc(int n) { void *p; if(n) p=malloc(8); else p=malloc(16); free(p); }
void copy_from_fd(int fd,char *d,char *s) { size_t n; read(fd,&n,sizeof(n)); memcpy(d,s,n); }
void copy_with_cap(int fd,char *d,char *s,size_t cap) { size_t n; read(fd,&n,sizeof(n)); if(n<=cap) memcpy(d,s,n); }
void copy_after_set(int fd,char *d,char *s) { size_t n; read(fd,&n,sizeof(n)); n=2; memcpy(d,s,n); }
void copy_negative(char *d,char *s) { memcpy(d,s,(size_t)-1); }
void copy_const(char *d) { memcpy(d,"ok",2); }
void copy_guard(char *d,const char *s,size_t n) { if(n<=16) memcpy(d,s,n); }
void print_to(char *d,size_t cap,const char *s) { snprintf(d,cap,"%s",s); }
void *cast_resize(char *p,size_t n) { p=(char*)realloc(p,n); return p; }
void cast_store(void) { slot=(char*)malloc(8); slot=(char*)malloc(12); }
void *my_alloc(size_t); void my_free(void*);
void custom_if_else_safe(void *p,int c) { if (c) my_free(p); else my_free(p); }
void custom_twice(char *p) { my_free(p); my_free(p); }
void custom_uaf(char *p) { my_free(p); *p=0; }
int custom_null(void) { int *p=my_alloc(8); return *p; }
void *tight_mult(size_t n) { if(n>1024) return 0; return malloc(n*4); }
void *tight_add(size_t n) { if(n>1024) return 0; return malloc(n+1); }
void *tight_cast(size_t n) { if(n>1024) return 0; return malloc((unsigned short)n); }
void *loose_cast(size_t n) { if(n>70000) return 0; return malloc((unsigned short)n); }
void *positive_len(int n) { if(n<1) return 0; return malloc(n); }
void *rev_sub(unsigned n,unsigned h) { if(h>n) return 0; return malloc(n-h); }
void net_tight(int fd) { char b[16]; unsigned n; read(fd,&n,4); if(n>8) return; leaf(fd,b,n); }
void net_loose(int fd) { char b[16]; unsigned n; read(fd,&n,4); if(n>32) return; leaf(fd,b,n); }
void *nonnegative(int n) { if(n<0) return 0; return malloc(n); }
"""
    )
    compiler = native_compiler()
    database = tmp_path / "compile_commands.json"
    database.write_text(
        json.dumps(
            [
                {
                    "directory": str(tmp_path),
                    "file": str(path),
                    "arguments": [compiler, "-c", str(path)],
                }
            ]
        )
    )
    backend, index = native_index(tmp_path, path, database)
    try:
        get = lambda name: index.get_function_program_facts(name, str(path))
        mem = get("types")["functions"][0]["memory_bounds"]
        assert mem["schema"] == "zscope.memory-bounds-facts.v1"
        assert {a["name"]: a["count"] for a in mem["array_decls"].values()} == {"a": 4, "text": 12}
        assert any(f["kind"] == "fixed_array" for r in mem["layouts"].values() for f in r["fields"])
        assert mem["sizeof"][0]["operand"]["is_pointer"]
        assert any(c["from"]["bits"] > c["to"]["bits"] for c in mem["casts"])
        assert any(d["kind"] == "subscript" and d["block"] >= 0 for d in mem["derefs"])
        assert any(op["op"] == "-" for op in mem["arith_ops"])
        tmp = next(v for v in mem["uninit_decls"].values() if v["name"] == "tmp")
        assert {e["kind"] for e in tmp["accesses"]} == {"read", "write"}
        semantics = default_local_pattern_semantics()
        for fn, expected in {
            "sinks": {
                "unbounded_copy_sink",
                "copy_size_relation",
                "format_string_control",
                "command_string_control",
            },
            "safe_sinks": set(),
            "factory": set(),
            "branch_alloc": set(),
            "copy_from_fd": {"copy_size_relation"},
            "copy_with_cap": set(),
            "copy_after_set": set(),
            "copy_negative": {"copy_size_relation"},
            "copy_const": set(),
            "copy_guard": set(),
            "print_to": set(),
            "twice": {"same_argument_released_twice"},
            "reused": {"release_then_call_argument_use"},
            "leak": {"resource_balance_summary"},
            "balanced": set(),
            "branches": set(),
            "renewed": set(),
        }.items():
            got = clang_native_matcher_candidates_from_program_facts(
                fn, str(path), get(fn), semantics
            )
            assert {i["rule"].removeprefix("clang_ast_") for i in got} == expected, (fn, got)
        from zscope.semantics.models import LocalPatternSemantics

        assert not clang_native_matcher_candidates_from_program_facts(
            "sinks", str(path), get("sinks"), LocalPatternSemantics(), restrict_to_semantics=True
        )
        analyzer = object.__new__(Analyzer)
        analyzer.code_index = index
        analyzer.user_config = object()
        analyzer._local_pattern_semantics = semantics
        analyzer._semantic_overlay = {}
        for entry in ("sinks", "front"):
            impl = index.get_function_impl(entry, file_path=str(path), include_context=True)
            observed = analyzer._detect_local_rule_candidates(
                {"entry_func": entry, "impl_result": impl}
            )
            matches = [
                item for item in observed if item.get("rule") == "clang_ast_command_string_control"
            ]
            assert any(
                item["function"] == "sinks"
                and item["build_context_id"] == get("sinks")["build_context_id"]
                for item in matches
            ), entry
        for fn in ["checked", "unchecked"]:
            impl = index.get_function_impl(fn, file_path=str(path), include_context=False)
            issues = analyzer._detect_local_rule_candidates({"entry_func": fn, "impl_result": impl})
            assert not any(i["rule"] == "error_probe_can_return_success" for i in issues)
        for fn in [
            "send_zero",
            "send_safe",
            "send_ignored",
            "send_default",
            "send_other",
            "sendto_dgram",
            "sendto_connected",
            "sendto_stream",
        ]:
            code = index.get_function_impl(fn, file_path=str(path), include_context=False)["code"]
            issues = RegexCandidateGenerator(
                semantics, program_facts_provider=index.get_function_program_facts
            ).generate_issues(fn, code, str(path))
            assert any(i["rule"] == "write_without_sigpipe_handling" for i in issues) == (
                fn in {"send_zero", "send_default", "send_other", "sendto_connected", "sendto_stream"}
            ), fn
        from dataclasses import replace

        for role, name, example in (
            ("allocator", "my_alloc", "custom_null"),
            ("deallocator", "my_free", "custom_twice"),
        ):
            semantics.add_api(role, name, "user_config")
            identity = next(
                c["callee_usr"]
                for c in get(example)["functions"][0]["memory_bounds"]["calls"]
                if c["callee"] == name
            )
            contracts = semantics.contracts.contracts
            for i, contract in enumerate(contracts):
                if contract.symbol.name == name:
                    contracts[i] = replace(contract, symbol=replace(contract.symbol, usr=identity))
        ast = ClangAstCfgCandidateGenerator(
            semantics, program_facts_provider=index.get_function_program_facts
        )
        for fn in ["resize_bad", "resize_good", "resize_backup"]:
            code = index.get_function_impl(fn, file_path=str(path), include_context=False)["code"]
            issues = ast.generate_issues(fn, code, str(path))
            assert any(i["rule"] == "clang_cfg_realloc_lost_original" for i in issues) == (
                fn == "resize_bad"
            )
        prefix = "zscope.c_cpp.cpp_clang_cfg."
        rules = [
            prefix + suffix
            for suffix in (
                "unsigned_underflow_before_sink",
                "integer_truncation_before_sink",
                "waitpid_status_read_without_success_check",
            )
        ]
        policy = EffectiveRuleSet.build(
            RuleCatalog.builtin(), language="c_cpp", backend="unified", enabled_ids=rules
        )
        assert all(policy.state_for(rule).reason == "enabled_by_config" for rule in rules)
        defaults = EffectiveRuleSet.build(
            RuleCatalog.builtin(), language="c_cpp", backend="unified"
        )
        for rule in (
            "clang_cfg_realloc_lost_original",
            "clang_cfg_same_object_released_twice",
            "clang_cfg_use_after_release",
            "clang_cfg_acquire_without_release_on_exit",
            "clang_cfg_out_param_used_before_success_check",
            "clang_cfg_alloc_result_deref_without_null_guard",
        ):
            assert defaults.state_for(rule).reason == "enabled_by_default", rule
        for rule in rules + [
            prefix + "resource_family_release_mismatch",
            prefix + "typed_resource_leak",
        ]:
            assert defaults.state_for(rule).reason == "enabled_by_default", rule
        ast.rule_policy = defaults.policy
        for fn, rule, expected in [
            ("sub_size", rules[0], True),
            ("sub_checked", rules[0], False),
            ("truncate_size", rules[1], True),
            ("truncate_checked", rules[1], False),
            ("wait_bad", rules[2], True),
            ("wait_good", rules[2], False),
            ("tight_mult", "clang_cfg_allocation_size_arithmetic_without_overflow_guard", False),
            ("tight_add", "clang_cfg_allocation_size_arithmetic_without_overflow_guard", False),
            ("tight_cast", rules[1], False),
            ("loose_cast", rules[1], True),
            ("positive_len", "clang_cfg_negative_length_cast_to_size_t", False),
            ("rev_sub", rules[0], False),
            ("cast_resize", "clang_cfg_realloc_lost_original", True),
            ("cast_store", "clang_cfg_slot_overwrite_without_existing_owner_cleanup", True),
            ("touch_leak", "clang_cfg_acquire_without_release_on_exit", True),
            ("touch_twice", "clang_cfg_same_object_released_twice", True),
            ("touch_once", "clang_cfg_acquire_without_release_on_exit", False),
            ("null_copy", "clang_cfg_alloc_result_deref_without_null_guard", True),
            ("guarded_compound", "clang_cfg_alloc_result_deref_without_null_guard", False),
            ("unchecked_compound", "clang_cfg_alloc_result_deref_without_null_guard", True),
            ("guarded_copy", "clang_cfg_alloc_result_deref_without_null_guard", False),
            ("store_guard", "clang_cfg_alloc_result_deref_without_null_guard", False),
            ("assigned_guard", "clang_cfg_alloc_result_deref_without_null_guard", False),
            ("offset_escape", "clang_cfg_acquire_without_release_on_exit", False),
            ("address_escape", "clang_cfg_acquire_without_release_on_exit", False),
            ("returned_box", "clang_cfg_acquire_without_release_on_exit", False),
            ("box_escape", "clang_cfg_acquire_without_release_on_exit", False),
            ("static_store", "clang_cfg_acquire_without_release_on_exit", False),
            ("custom_if_else_safe", "clang_cfg_same_object_released_twice", False),
            ("custom_twice", "clang_cfg_same_object_released_twice", True),
            ("custom_uaf", "clang_cfg_use_after_release", True),
            ("custom_null", "clang_cfg_alloc_result_deref_without_null_guard", True),
            ("pointer_bad", "clang_cfg_pointer_may_be_uninitialized_before_use", True),
            ("pointer_good", "clang_cfg_pointer_may_be_uninitialized_before_use", False),
            ("twice", "clang_cfg_same_object_released_twice", True),
            ("branches", "clang_cfg_same_object_released_twice", False),
            ("renewed", "clang_cfg_same_object_released_twice", False),
            ("reset", "clang_cfg_same_object_released_twice", False),
            ("after_free", "clang_cfg_use_after_release", True),
            ("after_replace", "clang_cfg_use_after_release", False),
            ("read_alloc", "clang_cfg_alloc_result_deref_without_null_guard", True),
            ("guarded_alloc", "clang_cfg_alloc_result_deref_without_null_guard", False),
            ("read_bad", "clang_cfg_out_param_used_before_success_check", True),
            ("read_checked", "clang_cfg_out_param_used_before_success_check", False),
            ("read_initialized", "clang_cfg_out_param_used_before_success_check", False),
            ("small", "clang_cfg_fixed_byte_limit_before_spec_count_check", True),
            ("enough", "clang_cfg_fixed_byte_limit_before_spec_count_check", False),
            ("short_copy", "clang_cfg_fixed_byte_limit_before_spec_count_check", True),
            ("full_copy", "clang_cfg_fixed_byte_limit_before_spec_count_check", False),
            ("advance", "clang_cfg_free_derived_pointer_alias", True),
            ("restore", "clang_cfg_free_derived_pointer_alias", False),
            ("stale_mapping", "clang_cfg_use_after_release", True),
            ("clear_mapping", "clang_cfg_use_after_release", False),
            ("stale_slot", "clang_cfg_use_after_release", True),
            ("clear_slot", "clang_cfg_use_after_release", False),
            ("overwrite_slot", "clang_cfg_slot_overwrite_without_existing_owner_cleanup", True),
            ("replace_slot", "clang_cfg_slot_overwrite_without_existing_owner_cleanup", False),
            ("multiply", "clang_cfg_allocation_size_arithmetic_without_overflow_guard", True),
            ("multiply_ok", "clang_cfg_allocation_size_arithmetic_without_overflow_guard", False),
            ("signed_length", "clang_cfg_negative_length_cast_to_size_t", True),
            ("nonnegative", "clang_cfg_negative_length_cast_to_size_t", False),
        ]:
            code = index.get_function_impl(fn, file_path=str(path), include_context=False)["code"]
            hits = [i for i in ast.generate_issues(fn, code, str(path)) if i["rule"] == rule]
            if fn.startswith("custom_"):
                assert len(hits) == int(expected), (
                    fn,
                    [i["evidence_pack"].get("ast_cfg") for i in hits],
                )
                assert all(i["evidence_pack"].get("native_memory_candidate") for i in hits), fn
            else:
                assert bool(hits) == expected, fn
        fallback = ClangAstCfgCandidateGenerator(semantics, rule_policy=policy.policy)
        code = "1 | void twice(char *p) {\n2 | free(p);\n3 | free(p);\n4 | }"
        assert any(
            i["rule"] == "clang_cfg_same_object_released_twice"
            for i in fallback.generate_issues("twice", code, str(path))
        )
        graph = GraphCandidateGenerator(index)
        prepared = []
        for fn in [
            "net_bad",
            "net_loose",
            "net_tight",
            "net_safe",
            "net_clamped",
            "clamp",
            "limited",
            "relay",
            "leaf",
        ]:
            facts = get(fn)
            impl = index.get_function_impl(fn, file_path=str(path), include_context=False)
            prepared.append((graph.prepare_function_view(fn, impl, program_facts=facts), facts))
        paths = graph.generate_for_prepared_views(prepared)
        bounds = [i for i in paths if i["rule"] == "caller_limit_indexes_fixed_local_array"]
        assert {i["function"] for i in bounds} == {"net_bad", "net_loose"}
        assert next(i for i in bounds if i["function"] == "net_bad")["evidence_pack"]["path"][
            "call_path"
        ] == ["net_bad", "relay", "leaf"]
    finally:
        backend.close()


def test_cpp_static_pointer_initializer_escapes_the_function(tmp_path):
    source = tmp_path / "storage.cpp"
    source.write_text(
        "#include <stdlib.h>\n"
        "void retained() { char *p = (char*)malloc(8); static char *saved = p; }\n"
        "void dropped() { char *p = (char*)malloc(8); }\n"
    )
    database = tmp_path / "compile_commands.json"
    database.write_text(
        json.dumps(
            [
                {
                    "directory": str(tmp_path),
                    "file": str(source),
                    "arguments": [native_compiler(), "-std=c++17", "-c", str(source)],
                }
            ]
        )
    )
    backend, index = native_index(tmp_path, source, database)
    try:
        detector = ClangAstCfgCandidateGenerator(
            program_facts_provider=index.get_function_program_facts
        )
        for name, leak in (("retained", False), ("dropped", True)):
            code = index.get_function_impl(name, file_path=str(source), include_context=False)[
                "code"
            ]
            rules = {i["rule"] for i in detector.generate_issues(name, code, str(source))}
            assert ("clang_cfg_acquire_without_release_on_exit" in rules) == leak
    finally:
        backend.close()
