"""Build the current TU and exercise the candidate generators through their normal entry points."""
import json
import subprocess

import pytest

from cpp_memory_tools import compiler
from test_single_slot_pool import native_index
from zscope.core.candidates.clang_ast_cfg import ClangAstCfgCandidateGenerator
from zscope.core.candidates.regex import RegexCandidateGenerator


SOURCE = """#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <stdarg.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <pthread.h>
#include <semaphore.h>

static int ready, pending, counter, locked_counter, solo, done, late;
static pthread_mutex_t gate = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
void guarded_once(void) {
    if (!ready) {
        int x = 0;
        ++x;
        x += 2;
        (void)x;
        pthread_cond_wait(&cv, &gate);
    }
}
void guarded_loop(void) {
    while (!ready) {
        if (ready == 0)
            pthread_cond_wait(&cv, &gate);
    }
}
void unrelated_loop(int n, struct timespec *t) {
    if (!ready)
        for (int i = 0; i < n; ++i)
            pthread_cond_clockwait(&cv, &gate, CLOCK_MONOTONIC, t);
}
void *reader(void *unused) {
    while (!counter) {}
    return NULL;
}
#define ENTER(x) ((void)0)
static inline void leave(pthread_mutex_t *m) { (void)m; }
void publish(pthread_t *tid) {
    pthread_create(tid, NULL, reader, NULL);
    ENTER(&gate);
    counter++;
    leave(&gate);
}
void *locked_reader(void *unused) {
    pthread_mutex_lock(&gate);
    locked_counter += 3;
    pthread_mutex_unlock(&gate);
    return NULL;
}
int read_after(pthread_t *tid) {
    pthread_create(tid, NULL, locked_reader, NULL);
    pthread_mutex_lock(&gate);
    locked_counter = 9;
    pthread_mutex_unlock(&gate);
    return locked_counter;
}
static struct { int value; pthread_mutex_t m; } published;
static pthread_mutex_t alternate;
void *member_writer(void *p) {
    pthread_mutex_lock(&published.m);
    ++published.value;
    pthread_mutex_unlock(&published.m);
    return NULL;
}
int member_read_after(pthread_t *id) {
    pthread_create(id, NULL, member_writer, NULL);
    pthread_mutex_lock(&published.m);
    int before = published.value;
    pthread_mutex_unlock(&published.m);
    return published.value + before;
}
int different_mutex(pthread_t *id) {
    pthread_create(id, NULL, member_writer, NULL);
    pthread_mutex_lock(&alternate);
    int n = published.value;
    pthread_mutex_unlock(&alternate);
    return n;
}
static int always_locked;
void *guarded_reader(void *unused) {
    pthread_mutex_lock(&gate);
    ++always_locked;
    pthread_mutex_unlock(&gate);
    return NULL;
}
void only_locked(pthread_t *tid) {
    pthread_create(tid, NULL, guarded_reader, NULL);
    pthread_mutex_lock(&gate);
    ++always_locked;
    pthread_mutex_unlock(&gate);
}
void initialize(void) { solo++; }
void *last_reader(void *arg) { return (void *)(long)late; }
void after_join(pthread_t tid) {
    pthread_create(&tid, NULL, last_reader, NULL);
    pthread_join(tid, NULL);
    late = 4;
}
static int exported_state;
void tick(void) { ++exported_state; }
int snapshot(void) { return exported_state; }
static int shutting_down;
void request_stop(void) { shutting_down = 1; }
int active(void) { if (!shutting_down) return 1; return 0; }
static int saved_fd;
void use_fd(void) { char ch; read(saved_fd, &ch, 1); }
void close_fd(void) { close(saved_fd); }
static int branch_fd;
void exclusive(int stop) {
    char ch;
    if (stop) close(branch_fd);
    else read(branch_fd, &ch, 1);
}
struct channel { int fd; pthread_mutex_t mu; sem_t sem; pthread_rwlock_t rw; pthread_cond_t cv; };
void use_channel(struct channel *c) { char x; read(c->fd, &x, 1); }
void stale(struct channel *c) { close(c->fd); }
void reset(struct channel *c) { close(c->fd); c->fd = -1; }
void dispose(struct channel *c) { close(c->fd); free(c); }
void prepare(struct channel *c) { pthread_mutex_init(&c->mu, NULL); sem_init(&c->sem, 0, 1); pthread_rwlock_init(&c->rw, NULL); pthread_cond_init(&c->cv,NULL); }
static void reclaim(struct channel *c) { free(c); }
void forgotten(struct channel *c) { reclaim(c); }
void destroyed(struct channel *c) {
    pthread_mutex_destroy(&c->mu);
    sem_destroy(&c->sem);
    pthread_rwlock_destroy(&c->rw);
    pthread_cond_destroy(&c->cv);
    free(c);
}
struct checked_channel { pthread_mutex_t lock; };
void failed_init(struct checked_channel *c) {
    if (pthread_mutex_init(&c->lock, NULL) != 0) { free(c); return; }
    pthread_mutex_destroy(&c->lock);
    free(c);
}
struct node { struct node *other; };
static struct node *chain;
void insert(void) {
    struct node *n = malloc(sizeof(*n));
    n->other = chain;
    chain = n;
}
void detach(void) {
    struct node *n = chain;
    chain = n->other;
}
void detach_later(void) {
    struct node *n;
    n = chain;
    chain = n->other;
}
void detach_and_release(void) {
    struct node *n = chain;
    chain = n->other;
    free(n);
}
struct node *transfer(void) {
    struct node *n = chain;
    chain = n->other;
    return n;
}
void via_output(struct node **out) {
    struct node *n = chain;
    chain = n->other;
    *out = n;
}
static int maybe(int *out, int v) { if (v < 0) return -1; *out = v; return 0; }
static int cleanup(int v) { return v > 0 ? -2 : 0; }
int overwrite(int v) {
    int out, state = maybe(&out, v);
    state = cleanup(v);
    return state;
}
int on_one_branch(int v) {
    int out, state = maybe(&out, v);
    if (v > 3) { state = 0; return state; }
    state = cleanup(v);
    return state;
}
int consumed(int v) {
    int out, state = maybe(&out, v);
    if (state < 0) return state;
    state = cleanup(v);
    return state;
}
int dependent(int v) {
    int out;
    maybe(&out, v);
    return out;
}
int independent(int v) {
    int out;
    maybe(&out, v);
    return 0;
}
void *thin(size_t n, size_t w) { return calloc(n,w); }
void *thin_realloc(void *p, size_t n) { if (!n) return NULL; return realloc(p,n); }
void *thin_aligned(size_t a, size_t n) { return aligned_alloc(a,n); }
void *discard_success(size_t n, size_t w) {
    void *allocated = calloc(n, w);
    if (allocated) return NULL;
    return allocated;
}
void *transformed(size_t n, size_t w) { return calloc(n+2,w); }
void *guard_result(size_t n, size_t w) {
    void *result = calloc(n,w);
    if (!result) return NULL;
    return result;
}
void *extra_guard(size_t n, size_t w, int enabled) {
    if (!enabled) return NULL;
    return calloc(n, w);
}
void *cast_return(size_t n, size_t w) {
    return (void *)(long)(unsigned short)(long)calloc(n, w);
}
void *wide_aligned(size_t a, size_t n) { return aligned_alloc(a,n*2); }
void *narrowed(size_t n, size_t w) { return calloc((unsigned char)n,w); }
static int branch_value, spinning, pulses, hidden, solo_macro;
void branch_update(int flag) {
    if (flag) {
        pthread_mutex_lock(&gate);
        branch_value = 1;
        pthread_mutex_unlock(&gate);
    }
    branch_value = 2;
}
static void trivial(int x) { (void)x; }
static void *spin_worker(void *p) {
    while (spinning) {
        trivial(spinning);
        pthread_mutex_lock(&gate);
        ++pulses;
        pthread_mutex_unlock(&gate);
        ++spinning;
    }
    return NULL;
}
void spin_start(pthread_t *id) {
    pthread_create(id, NULL, spin_worker, NULL);
    spinning = 3;
}
static void private_set(int x) { hidden = x; }
static int private_get(void) { return hidden; }
void export_set(int x) { private_set(x); }
int export_get(void) { return private_get(); }
void macro_single(int x) {
    ENTER(&gate);
    trivial(x);
    solo_macro = x;
    leave(&gate);
}
static int *g_view_ptr;
static unsigned g_view_len;
void publish_pair(int *p, unsigned n) {
    g_view_ptr = p;
    g_view_len = n;
}
void publish_locked(int *p, unsigned n) {
    pthread_mutex_lock(&gate);
    g_view_ptr = p;
    g_view_len = n;
    pthread_mutex_unlock(&gate);
}
static int watched;
extern void wrap_io(int descriptor);
extern void record_bytes(int descriptor, unsigned length);
static int outgoing;
void send_later(void) { record_bytes(outgoing, 2); }
void close_out(int descriptor) { outgoing = descriptor; close(descriptor); }
void consume_watch(void) { wrap_io(watched); }
void store_close(int descriptor) {
    watched = descriptor;
    close(descriptor);
}
void store_reassign(int descriptor) {
    watched = descriptor;
    descriptor = 4;
    close(descriptor);
}
struct device_fd { int value; };
static int wrapped_read(int x) { char c; return read(x, &c, 1); }
int consume_field(struct device_fd *p) { return wrapped_read(p->value); }
void alias_close(struct device_fd *p) { int f = p->value; close(f); }
void alias_safe(struct device_fd *p) { int f = p->value; close(f); p->value = -1; }
#define EMPTY_LOCK(x)
#define EMPTY_UNLOCK(x)
static int empty_state;
void empty_pair(int x) { EMPTY_LOCK(&gate); trivial(x); empty_state = x; EMPTY_UNLOCK(&gate); }
#define TRACE_BEGIN() ((void)0)
#define TRACE_END() ((void)0)
static int trace_state;
void trace_only(int x) { TRACE_BEGIN(); trace_state = x; TRACE_END(); }
struct socket_owner { pthread_mutex_t m; };
static struct socket_owner *root_owner;
void construct(void) {
    struct socket_owner *new_item = malloc(sizeof(*new_item));
    pthread_mutex_init(&new_item->m, NULL);
    root_owner = new_item;
}
static struct socket_owner *make_temp(void) {
    struct socket_owner *p = calloc(1, sizeof(*p));
    return p;
}
void free_scratch(void) {
    struct socket_owner *p = malloc(sizeof(*p));
    free(p);
}
void free_scratch_wrapper(void) {
    struct socket_owner *p = make_temp();
    free(p);
}
static struct socket_owner *make_ready(void) {
    struct socket_owner *p = make_temp();
    pthread_mutex_init(&p->m, NULL);
    return p;
}
void free_ready(void) {
    struct socket_owner *p = make_ready();
    free(p);
}
void prepare_mutex(struct socket_owner *p) { pthread_mutex_init(&p->m, NULL); }
void after_prepare(void) {
    struct socket_owner *p = make_temp();
    prepare_mutex(p);
    free(p);
}
void free_reloaded(int flag) {
    struct socket_owner *p = make_temp();
    if (flag) p = root_owner;
    free(p);
}
struct record_node { pthread_mutex_t lock; struct record_node *next; };
static struct record_node *records;
void register_record(void) {
    struct record_node *n = malloc(sizeof(*n));
    pthread_mutex_init(&n->lock, NULL);
    n->next = records;
    records = n;
}
void pop_record(void) {
    struct record_node *n = records;
    records = n->next;
    free(n);
}
void pop_record_clean(void) {
    struct record_node *n = records;
    records = n->next;
    pthread_mutex_destroy(&n->lock);
    free(n);
}
#define DROP(p) free(p)
void relinquish(void) { struct socket_owner *item = root_owner; DROP(item); }
void destroy_first(void) {
    struct socket_owner *item = root_owner;
    pthread_mutex_destroy(&item->m);
    DROP(item);
}
struct cell { struct cell *next; };
static struct cell *cells;
extern void *make_bytes(size_t);
void push_cell(void) {
    struct cell *item;
    item = make_bytes(sizeof(*item));
    item->next = cells;
    cells = item;
}
void unlink_cursor(int skip) {
    struct cell **cursor = &cells;
    while (skip-- && *cursor) cursor = &(*cursor)->next;
    struct cell *item = *cursor;
    *cursor = item->next;
}
struct cell *return_cursor(void) {
    struct cell **cursor = &cells;
    struct cell *item = *cursor;
    *cursor = item->next;
    return item;
}
void free_cursor(void) {
    struct cell **cursor = &cells;
    struct cell *item = *cursor;
    *cursor = item->next;
    free(item);
}
#define LOG_FAILURE(n) fprintf(stderr, "failed %zu", (n))
void *log_malloc(size_t size) {
    void *p = malloc(size);
    if (!p && size > 0) { LOG_FAILURE(size); return NULL; }
    return p;
}
void *log_calloc(size_t n, size_t w) {
    void *p = calloc(n,w);
    if (n > 0 && p == NULL && w > 0) { fprintf(stderr, "bad"); return NULL; }
    return p;
}
void *log_realloc(void *old, size_t n) {
    void *p = realloc(old,n);
    if (!p && n > 0) { LOG_FAILURE(n); return NULL; }
    return p;
}
static int level_limit, log_writes;
static void message(int level, const char *file, const char *format, ...) {
    if (level < level_limit) return;
    const char *base = strrchr(file, '/');
    switch (level) {
    case 2: fputs(base ? base : file, stderr); break;
    default: break;
    }
    va_list items;
    va_start(items, format);
    vfprintf(stderr, format, items);
    va_end(items);
}
static void stateful_message(const char *s) { ++log_writes; fputs(s, stderr); }
static int *external_state;
static void indirect_message(const char *s) { *external_state = 1; puts(s); }
extern void log_contract(const char *, ...);
extern void format_only(const char *, ...);
void *vlog_alloc(size_t n) {
    void *p = malloc(n);
    if (!p && n > 0) { message(2, __FILE__, "size %zu", n); return NULL; }
    return p;
}
void *vlog_array(size_t n, size_t w) {
    void *p = calloc(n,w);
    if (!p && n > 0 && w > 0) { message(1, __FILE__, "array"); return NULL; }
    return p;
}
void *vlog_resize(void *old, size_t n) {
    void *p = realloc(old,n);
    if (!p && n > 0) { message(1, __FILE__, "resize"); return NULL; }
    return p;
}
void *logged_global(size_t n) {
    void *p = malloc(n);
    if (!p) { stateful_message("size"); return NULL; }
    return p;
}
void *logged_store(size_t n) {
    void *p = malloc(n);
    if (!p) { indirect_message("size"); return NULL; }
    return p;
}
void *logged_contract(size_t n) {
    void *p = malloc(n);
    if (!p) { log_contract("size %zu", n); return NULL; }
    return p;
}
void *logged_format_only(size_t n) {
    void *p = malloc(n);
    if (!p) { format_only("size %zu", n); return NULL; }
    return p;
}
static int bad_allocs;
static void write_note(const char *message) { fputs(message, stderr); }
void *log_helper(size_t n) {
    void *item = malloc(n);
    if (!item && n > 0) { write_note("allocation failed"); return NULL; }
    return item;
}
void *count_failure(size_t n) {
    void *p = malloc(n);
    if (!p && n > 0) { ++bad_allocs; return NULL; }
    return p;
}
void *truncated_address(size_t size) {
    void *p = malloc(size);
    if (!(unsigned char)(uintptr_t)p && size > 0) return NULL;
    return p;
}
void *truncated_size(size_t size) {
    if (!(unsigned char)size) return NULL;
    return malloc(size);
}
static int put_data(char *out, int v) { if (v < 0) return -1; out[0] = (char)v; return 0; }
int dropped_output(char *out, int v) { put_data(out,v); return 0; }
int forwarded_output(char *out, int v) { put_data(out,v); return cleanup(v); }
int output_checked(char *out, int v) { return put_data(out,v); }
static int write_data(int fd) { return fd < 0 ? -1 : write(fd, "a", 1); }
static int send_data(int fd, int stop) { if (stop) return -1; return write_data(fd); }
static int finish_io(int fd) { return close(fd); }
int return_cleanup(int fd, int stop) { send_data(fd,stop); return finish_io(fd); }
int member_cleanup(struct device_fd *d, int stop) {
    send_data(d->value, stop);
    return finish_io(d->value);
}
int different_device(struct device_fd *one, struct device_fd *two, int stop) {
    send_data(one->value, stop);
    return finish_io(two->value);
}
int other_cleanup(int fd, int other, int stop) { send_data(fd,stop); return finish_io(other); }
int independent_scalar(int fd, int stop) { send_data(fd,stop); return cleanup(fd); }
static size_t total;
void *stored(size_t n) { total=n; return malloc(n); }
"""


@pytest.fixture(scope="module")
def compiled(tmp_path_factory):
    root = tmp_path_factory.mktemp("structure")
    source = root / "unit.c"
    source.write_text(SOURCE)
    command = [compiler(), "-std=gnu11", "-c", str(source), "-o", str(root / "unit.o")]
    subprocess.run(command, check=True)
    database = root / "compile_commands.json"
    database.write_text(json.dumps([{"directory": str(root), "file": str(source), "arguments": command}]))
    backend, index = native_index(root, source, database)
    try:
        yield index, source
    finally:
        backend.close()


WAIT = "clang_cfg_cond_wait_guarded_by_if"
SHARED = "clang_cfg_global_state_written_with_and_without_lock"
FD = "clang_cfg_fd_closed_without_owner_invalidation"
SYNC = "zscope.c_cpp.cpp_clang_cfg.typed_resource_leak"
DETACH = "clang_cfg_container_unlink_without_release"
STATUS = "error_probe_can_return_success"
ALLOC = "clang_cfg_external_size_allocation_without_limit"


@pytest.mark.parametrize("fn,rule,expected", [
    ("branch_update", SHARED, True), ("spin_worker", SHARED, True),
    ("private_set", SHARED, True), ("private_get", SHARED, True),
    ("empty_pair", "clang_cfg_macro_guarded_lock_may_compile_to_noop", True),
    ("trace_only", "clang_cfg_macro_guarded_lock_may_compile_to_noop", False),
    ("macro_single", "clang_cfg_macro_guarded_lock_may_compile_to_noop", True),
    ("publish_pair", "clang_cfg_global_pointer_length_pair_published_without_lock", True),
    ("publish_locked", "clang_cfg_global_pointer_length_pair_published_without_lock", False),
    ("close_out", FD, True), ("store_close", FD, True), ("store_reassign", FD, False),
    ("alias_close", FD, True), ("alias_safe", FD, False),
    ("relinquish", SYNC, True), ("destroy_first", SYNC, False),
    ("unlink_cursor", DETACH, True), ("return_cursor", DETACH, False), ("free_cursor", DETACH, False),
    ("log_malloc", ALLOC, False), ("log_calloc", ALLOC, False), ("log_realloc", ALLOC, False),
    ("log_helper", ALLOC, False), ("count_failure", ALLOC, True), ("dropped_output", STATUS, True),
    ("vlog_alloc", ALLOC, False), ("vlog_array", ALLOC, False), ("vlog_resize", ALLOC, False),
    ("logged_global", ALLOC, True), ("logged_store", ALLOC, True),
    ("logged_contract", ALLOC, False), ("logged_format_only", ALLOC, True),
    ("pop_record", SYNC, True), ("pop_record_clean", SYNC, False),
    ("free_scratch", SYNC, False), ("free_scratch_wrapper", SYNC, False),
    ("free_ready", SYNC, True), ("after_prepare", SYNC, True), ("free_reloaded", SYNC, True),
    ("truncated_address", ALLOC, True), ("truncated_size", ALLOC, True),
    ("forwarded_output", STATUS, True), ("output_checked", STATUS, False),
    ("member_cleanup", STATUS, True), ("different_device", STATUS, False), ("return_cleanup", STATUS, True), ("other_cleanup", STATUS, False), ("independent_scalar", STATUS, False),
    ("guarded_once", WAIT, True), ("guarded_loop", WAIT, False), ("unrelated_loop", WAIT, True),
    ("publish", "clang_cfg_macro_guarded_lock_may_compile_to_noop", True), ("reader", SHARED, True), ("read_after", SHARED, True),
    ("member_read_after", SHARED, True), ("different_mutex", SHARED, True), ("only_locked", SHARED, False), ("initialize", SHARED, False), ("after_join", SHARED, False),
    ("tick", SHARED, True), ("snapshot", SHARED, True), ("active", SHARED, True), ("exclusive", FD, False),
    ("close_fd", FD, True), ("stale", FD, True), ("reset", FD, False), ("dispose", FD, False),
    ("forgotten", SYNC, True), ("destroyed", SYNC, False), ("failed_init", SYNC, False),
    ("detach", DETACH, True), ("detach_later", DETACH, True), ("detach_and_release", DETACH, False),
    ("transfer", DETACH, False), ("via_output", DETACH, False),
    ("overwrite", STATUS, True), ("on_one_branch", STATUS, True), ("consumed", STATUS, False),
    ("dependent", STATUS, True), ("independent", STATUS, False),
    ("thin", ALLOC, False), ("thin_realloc", ALLOC, False), ("thin_aligned", ALLOC, False),
    ("guard_result", ALLOC, False), ("discard_success", ALLOC, True), ("wide_aligned", ALLOC, True), ("narrowed", ALLOC, True),
    ("extra_guard", ALLOC, True), ("cast_return", ALLOC, True), ("transformed", ALLOC, True), ("stored", ALLOC, True),
])
def test_compiled_candidate(compiled, fn, rule, expected):
    index, source = compiled
    get = index.get_function_program_facts
    provider = lambda build, usr: get(usr, str(source), build_context_id=build)
    generator = (RegexCandidateGenerator(program_facts_provider=get, callee_facts_provider=provider)
                 if rule == STATUS else ClangAstCfgCandidateGenerator(program_facts_provider=get))
    from zscope.semantics.contracts import ApiContract

    for name, role, carrier in (("make_bytes", "allocator", "return"), ("wrap_io", "io_read", "argument"),
                                ("record_bytes", "io_write", "argument"), ("log_contract", "pure_log", "argument"),
                                ("format_only", "format_sink", "argument")):
        contract = ApiContract.from_row({
            "kind": role, "source": "project_semantics:fixture", "contract": {
                "symbol": {"name": name, "usr": f"c:@F@{name}"},
                "carrier": {"kind": carrier, "argument_index": 0},
                "verification": {"identity_verified": True, "authority": "explicit_user_assumption"},
            },
        })
        assert contract is not None
        generator.semantics.contracts.add(contract)
    impl = index.get_function_impl(fn, file_path=str(source), include_context=False)
    code = "\n".join(f"{n} | {line}" for n, line in enumerate(SOURCE.splitlines(), 1)
                     if impl["start_line"] <= n <= impl["end_line"])
    found = [i for i in generator.generate_issues(fn, code, str(source)) if i["rule"] == rule]
    assert bool(found) is expected
    if rule == ALLOC:
        facts = get(fn, str(source))
        structure = facts["functions"][0]["candidate_structure"]
        if fn == "logged_contract":
            assert not structure["pure_allocator"] and structure["allocator_diagnostics"][0]["name"] == "log_contract"
        else:
            assert structure["pure_allocator"] is (not expected)
    if fn in {"alias_close", "store_close", "close_out", "unlink_cursor", "relinquish"}:
        witness = found[0]["evidence_pack"]["lifecycle_operation"]
        if rule == FD:
            assert witness["alias"] and witness["local_use"] is False
        if rule == DETACH:
            assert witness["allocation_call"]["name"] == "make_bytes"
        if rule == SYNC:
            assert witness["local_init"] is False
    if fn in {"dropped_output", "forwarded_output", "return_cleanup"}:
        deps = found[0]["evidence_pack"]["status_flow"]["output_dependencies"]
        assert any(d["kind"] == ("same_subject_cleanup" if fn == "return_cleanup" else "caller_output") for d in deps)
    if fn == "overwrite":
        flow = found[0]["evidence_pack"]["status_flow"]
        assert flow["captured_var"] == "state" and flow["first_call"]["callee_usr"] != flow["overwriting_call"]["callee_usr"]
        assert flow["return_site"]["line"] > flow["first_call"]["location"]["line"]
    if fn == "dependent":
        assert found[0]["evidence_pack"]["status_flow"]["observed_output_uses"]



@pytest.mark.parametrize("enabled", [False, True])
def test_mutex_macro_is_evaluated_in_its_own_compilation(tmp_path, enabled):
    source = tmp_path / "locking.c"
    source.write_text("""#include <pthread.h>
static int shared;
static pthread_mutex_t guard = PTHREAD_MUTEX_INITIALIZER;
#if USE_GUARD
#define ACQUIRE(p) pthread_mutex_lock(p)
#define RELEASE(p) pthread_mutex_unlock(p)
#else
#define ACQUIRE(p) ((void)0)
#define RELEASE(p) ((void)0)
#endif
static void *observe(void *unused) {
    pthread_mutex_lock(&guard);
    int n = shared;
    pthread_mutex_unlock(&guard);
    return (void *)(long)n;
}
void update(pthread_t *id) {
    pthread_create(id, NULL, observe, NULL);
    ACQUIRE(&guard);
    ++shared;
    RELEASE(&guard);
}
""")
    cmd = [compiler(), f"-DUSE_GUARD={int(enabled)}", "-c", str(source), "-o", str(tmp_path / "locking.o")]
    subprocess.run(cmd, check=True)
    database = tmp_path / "compile_commands.json"
    database.write_text(json.dumps([{"file": str(source), "directory": str(tmp_path), "arguments": cmd}]))
    backend, index = native_index(tmp_path, source, database)
    try:
        get = index.get_function_program_facts
        generator = ClangAstCfgCandidateGenerator(program_facts_provider=get)
        start = get("update", str(source))["functions"][0]["definition_start"]["line"]
        code = "\n".join(f"{n} | {v}" for n, v in enumerate(source.read_text().splitlines(), 1) if n >= start)
        rules = {row["rule"] for row in generator.generate_issues("update", code, str(source))}
        relevant = {SHARED, "clang_cfg_unsynchronized_shared_flag_or_counter", "clang_cfg_macro_guarded_lock_may_compile_to_noop"}
        assert (rules & relevant) == (set() if enabled else {"clang_cfg_macro_guarded_lock_may_compile_to_noop"})
    finally:
        backend.close()


@pytest.mark.parametrize("linked, locked_writer", [(False, False), (True, False), (True, True)])
def test_shared_symbol_in_linked_units(tmp_path, linked, locked_writer):
    from test_fast_precision_optimization import _record_status, _scan_status_cache, _status_database

    writer = """
int channel_state;
extern int observe(void);
static void hidden(int v) { channel_state = v; }
void publish(int v) { hidden(v); }
int main(void) { publish(1); return observe(); }
"""
    if locked_writer:
        writer = "#include <pthread.h>\nstatic pthread_mutex_t guard;\n" + writer.replace(
            "hidden(v);", "pthread_mutex_lock(&guard); hidden(v); pthread_mutex_unlock(&guard);"
        )
    db = _status_database(tmp_path, caller=writer, callee="""
extern int channel_state;
int observe(void) { return channel_state; }
""")
    if linked:
        _record_status(db)
    state, records = _scan_status_cache(db)
    assert state["activated"] and not state["failures"]
    assert bool(state["rule_execution"]["emitted_by_rule"].get(SHARED)) is linked
    if locked_writer:
        matches = [r["ticket"] for r in records if r["ticket"]["evidence"].get("rule") == SHARED]
        assert len(matches) == 1
        witness = matches[0]["evidence"]["concurrent_access"]
        assert witness["peer_owner"] and witness["peer_build_context_id"] and witness["peer_locks"]
        assert not witness["locks"] and witness["access"]["file"] == str(tmp_path / "b.c")


def test_lock_wrappers_from_a_linked_translation_unit(tmp_path):
    from test_fast_precision_optimization import _record_status, _scan_status_cache, _status_database, _status_index
    from zscope.semantics.contracts import ApiContract

    header = """#include <pthread.h>
void alpha(pthread_mutex_t *, const char *, int);
void omega(pthread_mutex_t *);
void opaque(pthread_mutex_t *);
int option_value(void);
void take_read(pthread_rwlock_t *);
void take_write(pthread_rwlock_t *);
void drop_rw(pthread_rwlock_t *);
"""
    (tmp_path / "sync.h").write_text(header)
    db = _status_database(tmp_path, caller="""#include "sync.h"
static pthread_mutex_t guard;
static int protected, mixed, after_branch, bare, uncertain, rw_value, reader_writes, after_option;
static pthread_rwlock_t rw;
static void leaf(void) { ++protected; }
static void middle(void) { leaf(); }
void protected_writer(void) {
    alpha(&guard, __FILE__, __LINE__);
    middle();
    omega(&guard);
}
int protected_reader(void) {
    alpha(&guard, __FILE__, __LINE__);
    int snapshot = protected;
    omega(&guard);
    return snapshot;
}
void mixed_writer(int flag) {
    if (flag) {
        alpha(&guard, __FILE__, __LINE__);
        mixed = 1;
        omega(&guard);
    } else {
        mixed = 2;
    }
}
void write_after_branch(int flag) {
    if (flag) {
        alpha(&guard, __FILE__, __LINE__);
        ++after_branch;
        omega(&guard);
    }
    after_branch = 1;
}
void option_writer(void) { option_value(); ++after_option; }
int option_reader(void) { return after_option; }
void bare_set(int n) { bare = n; }
int bare_get(void) { return bare; }
void opaque_set(void) { opaque(&guard); ++uncertain; }
int opaque_get(void) { return uncertain; }
void rw_set(int n) { take_write(&rw); rw_value = n; drop_rw(&rw); }
int rw_get(void) { take_read(&rw); int n = rw_value; drop_rw(&rw); return n; }
void wrong_mode(void) { take_read(&rw); ++reader_writes; drop_rw(&rw); }
int another_reader(void) { take_read(&rw); int n = reader_writes; drop_rw(&rw); return n; }
int main(void) { protected_writer(); return 0; }
""", callee="""#include "sync.h"
static int settings;
int option_value(void) { return settings; }
void alpha(pthread_mutex_t *p, const char *where, int line) { pthread_mutex_lock(p); }
void omega(pthread_mutex_t *p) { pthread_mutex_unlock(p); }
void opaque(pthread_mutex_t *p) { pthread_mutex_lock(p); }
void take_read(pthread_rwlock_t *p) { pthread_rwlock_rdlock(p); }
void take_write(pthread_rwlock_t *p) { pthread_rwlock_wrlock(p); }
void drop_rw(pthread_rwlock_t *p) { pthread_rwlock_unlock(p); }
""")
    _record_status(db)
    source = tmp_path / "a.c"
    with _status_index(db) as index:
        get = index.get_function_program_facts
        generator = ClangAstCfgCandidateGenerator(program_facts_provider=get)
        contracts = generator.semantics.contracts
        for name, role in [("alpha", "lock_acquire"), ("omega", "lock_release"),
                           ("take_read", "rwlock_read_lock"), ("take_write", "rwlock_write_lock"),
                           ("drop_rw", "rwlock_unlock")]:
            record = ApiContract.from_row({"kind": role, "source": "project_semantics:fixture", "contract": {
                "symbol": {"name": name, "usr": "c:@F@" + name,
                           "signature": "void (pthread_mutex_t *, const char *, int)" if name == "alpha" else ""},
                "carrier": {"kind": "argument", "argument_index": 0},
                "verification": {"identity_verified": True, "authority": "explicit_user_assumption"},
            }})
            assert record
            contracts.add(record)
        from zscope.core.candidates.cpp_domains.compiled_structure import _access_windows

        def windows(fn, obj):
            facts = get(fn, str(source))
            return [set(w["locks"]) for scope in facts["object_scopes"] if scope["object_usr"].endswith("@" + obj)
                    for site in scope["sites"] if site["owner"]["usr"] == facts["functions"][0]["owner"]["usr"]
                    for w in _access_windows(site, contracts, facts["build_context_id"])]

        for fn in ("leaf", "protected_reader"):
            assert windows(fn, "protected") and all(windows(fn, "protected"))
        assert set(map(bool, windows("mixed_writer", "mixed"))) == {False, True}
        assert not windows("opaque_set", "uncertain")
        for fn, expected in [("leaf", False), ("protected_reader", False), ("mixed_writer", True),
                             ("write_after_branch", True), ("bare_set", True), ("bare_get", True), ("opaque_set", False),
                             ("opaque_get", False), ("rw_set", False), ("rw_get", False),
                             ("wrong_mode", True)]:
            impl = index.get_function_impl(fn, file_path=str(source), include_context=False)
            code = "\n".join(f"{n} | {line}" for n, line in enumerate(source.read_text().splitlines(), 1)
                             if impl["start_line"] <= n <= impl["end_line"])
            matches = [i for i in generator.generate_issues(fn, code, str(source)) if i["rule"] == SHARED]
            assert bool(matches) is expected, fn
            if fn in {"mixed_writer", "write_after_branch"}:
                assert len(matches) == 1
                pair = matches[0]["evidence_pack"]["concurrent_access"]
                assert not pair["locks"] and pair["peer_locks"]
                lines = source.read_text().splitlines()
                expected_write = "mixed = 2;" if fn == "mixed_writer" else "after_branch = 1;"
                assert lines[pair["access"]["line"] - 1].strip() == expected_write
                assert pair["additional_accesses"] == [pair["peer"]]

    def scanned_objects():
        state, records = _scan_status_cache(db)
        assert state["activated"] and not state["failures"]
        return {r["ticket"]["evidence"]["concurrent_access"]["object_usr"].split("@")[-1]
                for r in records if r["ticket"]["evidence"].get("rule") == SHARED}

    # Normal multi-TU discovery can bind a simple forwarding definition even
    # without a manually registered contract. Relinking must invalidate it.
    objects = scanned_objects()
    assert {"mixed", "after_branch", "bare", "reader_writes", "after_option"} <= objects
    assert not {"protected", "rw_value"} & objects
    wrapper = tmp_path / "b.c"
    wrapper.write_text(wrapper.read_text().replace(
        "int line) { pthread_mutex_lock(p); }", "int line) { (void)p; }"
    ))
    _record_status(db)
    objects = scanned_objects()
    assert "bare" in objects and "mixed" not in objects


@pytest.mark.parametrize(("role", "canonical", "flags"), [
    ("lock_acquire", "lock", {"lock_mode": "exclusive"}),
    ("lock_release", "unlock", {}),
    ("rwlock_read_lock", "lock", {"lock_mode": "shared"}),
    ("rwlock_write_lock", "lock", {"lock_mode": "exclusive"}),
    ("rwlock_unlock", "unlock", {}),
    ("pure_log", "format_sink", {"pure_diagnostic": True}),
])
def test_project_effect_aliases(tmp_path, role, canonical, flags):
    from test_project_semantics import _document
    from zscope.config.project_semantics import validate_project_semantics

    document = _document(tmp_path)
    row = document["interfaces"][0]
    row["selector"]["signature"] = "void (pthread_mutex_t *)"
    row["effects"][0]["role"] = role
    effect = validate_project_semantics(document)["interfaces"][0]["effects"][0]
    assert effect["role"] == canonical and effect["protocol"] == flags
    assert row["effects"][0]["role"] == role
