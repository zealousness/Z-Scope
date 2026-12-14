"""Section and heading hints for the C/C++ reference manual, never contracts."""

from __future__ import annotations

import re

# The last column contains public spellings, not an ABI or a lifecycle rule.
# Longest phrases win. Context-specific vocabulary is applied before generic verbs.
VOCABULARY = {
    "memory": {
        "allocate": ("申请", "alloc malloc allocate memalign"),
        "zero": ("清零申请", "calloc zalloc alloc_zeroed malloc0"),
        "resize": ("调整容量", "realloc reallocate reallocarray resize grow"),
        "free": ("释放", "free dealloc deallocate"),
        "borrow": ("池内借出", "take get acquire new borrow checkout"),
        "return": ("池内归还", "put give release del recycle checkin return"),
        "reset": ("整池重置", "reset reset_pool rewind clear"),
        "map": ("映射", "mmap map map_view"),
        "unmap": ("解除映射", "munmap unmap unmap_view"),
    },
    "objects": {
        "create": ("创建", "create init initialize construct new"),
        "destroy": ("销毁", "destroy uninit deinit finalize destruct dispose delete fini"),
        "retain": (
            "增加或启用引用",
            "ref addref add_ref retain incref inc_ref ref_inc acquire_ref inc",
        ),
        "drop": ("减少或取消引用", "unref decref dec_ref ref_dec release_ref drop_ref release dec"),
        "count": ("引用数查询", "getref ref_count_get ref_count_compare"),
        "borrow_ref": (
            "借用引用",
            "borrow peek get_borrowed create_string_reference create_object_reference create_array_reference",
        ),
        "transfer": (
            "移交",
            "steal transfer adopt take_ownership detach detach_item_from_object detach_item_from_array",
        ),
        "hold": (
            "保留引用",
            "hold keep_ref set_ref add_item_reference_to_array add_item_reference_to_object",
        ),
    },
    "handles": {
        "open": ("打开", "open fopen opendir dlopen socket accept dup dup2 acquire new create"),
        "close": ("关闭", "close fclose closedir dlclose release del destroy"),
        "lookup": ("查找或检查", "lookup dlsym at valid is_valid valid_ptr getvalue"),
    },
    "locks": {
        "init": ("初始化锁", "init initialize create"),
        "destroy": ("销毁锁", "destroy release dispose deinit fini"),
        "try": ("尝试进入", "try trylock try_lock tryrdlock trywrlock timedlock try_enter"),
        "read_lock": ("读锁", "rdlock rd_lock read_lock lock_read lock_shared reader_lock"),
        "write_lock": ("写锁", "wrlock wr_lock write_lock lock_write writer_lock"),
        "lock": ("进入", "lock enter acquire spin_lock mutex_lock"),
        "unlock": ("退出", "unlock exit leave mutex_unlock spin_unlock"),
        "read_unlock": ("退出读锁", "rdunlock rd_unlock read_unlock reader_unlock unlock_shared"),
        "write_unlock": ("退出写锁", "wrunlock wr_unlock write_unlock writer_unlock"),
        "state": ("锁状态", "state is_locked locked held owns_lock"),
        "guard": ("作用域保护", "guard scoped_lock with_lock"),
    },
    "sync": {
        "init": ("初始化同步对象", "init create initialize"),
        "destroy": ("销毁同步对象", "destroy dispose release fini clear"),
        "wait": ("等待", "wait down acquire barrier_wait"),
        "try_wait": ("尝试等待", "trywait try_wait try_acquire"),
        "timed": ("限时等待", "timedwait timed_wait wait_until wait_for wait_timeout clockwait"),
        "notify": (
            "通知",
            "raise set signal broadcast post up notify notify_one notify_all wake wakeup",
        ),
        "state": ("查询同步状态", "getvalue is_set"),
    },
    "threads": {
        "start": ("创建或启动", "create start launch spawn"),
        "join": ("等待完成", "join wait wait_and_del"),
        "test": ("尝试收取结果", "test_and_del poll try_join"),
        "detach": ("分离", "detach"),
        "cancel": ("请求取消", "cancel request_stop terminate"),
        "dispatch": ("提交任务", "submit dispatch schedule queue_work"),
        "tls": ("线程局部存储", "get set key_create key_delete getspecific setspecific"),
        "end": ("结束或销毁", "destroy exit shutdown stop"),
        "identity": ("线程信息", "tid self running gettid thread_id setname yield"),
    },
    "callbacks": {
        "register": ("注册", "register register_callback set_callback set_handler hook install on"),
        "unregister": (
            "注销",
            "unregister unregister_callback remove_callback clear_callback unhook uninstall off",
        ),
        "replace": ("替换回调", "replace_callback swap_callback replace_handler"),
        "subscribe": ("订阅", "subscribe connect_signal"),
        "unsubscribe": ("退订", "unsubscribe disconnect_signal"),
        "produce": ("入队", "enqueue produce push submit send"),
        "consume": ("出队", "dequeue consume pop receive"),
        "resume": ("恢复或切换", "resume switch invoke update"),
        "yield": ("挂起", "yield suspend"),
        "callback": ("回调入口", "callback cb handler"),
    },
    "data": {
        "read": ("读取", "read fread readv pread recv recvfrom receive load_bin load_text"),
        "write": ("写入", "write fwrite writev pwrite send sendto"),
        "copy": ("拷贝或填充", "copy memcpy memmove memset strcpy strncpy strlcpy copy_bytes"),
        "string": (
            "字符串",
            "strlen strcat strncat strcmp strncmp strstr strequal strdup split trim replace",
        ),
        "format": (
            "格式化",
            "format printf fprintf sprintf snprintf vsprintf vsnprintf snprintf_alloc vsnprintf_alloc log",
        ),
        "parse": ("解析与转换", "parse sscanf strtol atoi toint tofloat convert encode decode"),
        "serialize": ("序列化", "serialize deserialize stringify marshal unmarshal pack unpack"),
    },
    "system": {
        "spawn": ("进程创建或执行", "exec execv execve spawn spawn_process fork run_process popen"),
        "wait_process": ("等待进程", "waitpid wait_process process_wait"),
        "clock": (
            "时间与休眠",
            "time now sleep usleep nanosleep gettimeofday clock_gettime hrtime ticks",
        ),
        "path": (
            "路径操作",
            "mkdir rmdir chdir rename realpath basename dirname abspath join_path normpath exists",
        ),
        "query": (
            "属性查询",
            "stat fstat lstat getpid getppid uname getenv numcores getcwd pagesize",
        ),
        "control": (
            "系统操作",
            "ioctl fcntl poll select bind connect listen shutdown setsockopt getsockopt",
        ),
    },
    "cpp": {
        "construct": ("构造", "constructor construct"),
        "destruct": ("析构", "destructor destruct"),
        "smart": ("智能指针", "make_shared make_unique make_intrusive get use_count"),
        "move": ("移动或交换", "move swap"),
        "reset": ("重置", "reset"),
        "disarm": ("解除守卫或交出对象", "release dismiss disarm"),
        "scope": ("作用域守卫", "make_scope_exit scope_exit defer"),
    },
    "custom": {
        "begin": ("开始", "begin prepare enter"),
        "commit": ("提交或完成", "commit finish complete end"),
        "abort": ("取消或回滚", "abort rollback discard"),
        "member": ("项目接口", ""),
    },
}

# Complementary public headings for a manual. Do not infer a required sequence.
RELATIONS = {
    "memory": "allocate:free zero:free borrow:return map:unmap allocate:reset",
    "objects": "create:destroy retain:drop",
    "handles": "open:close",
    "locks": "lock:unlock read_lock:read_unlock write_lock:write_unlock read_lock:unlock write_lock:unlock try:unlock init:destroy",
    "sync": "init:destroy wait:notify try_wait:notify timed:notify",
    "threads": "start:join start:detach dispatch:join dispatch:test",
    "callbacks": "register:unregister subscribe:unsubscribe produce:consume yield:resume",
    "data": "read:write",
    "system": "spawn:wait_process",
    "cpp": "construct:destruct",
    "custom": "begin:commit begin:abort",
}

# Membership in the same documented family, not an execution order. Only add
# these when each member is unique in the same build.
COOPERATIONS = {
    "memory": ("allocate resize free", "borrow return reset"),
    "objects": ("retain count drop", "create retain drop destroy"),
    "handles": ("open lookup close",),
    "locks": ("init lock unlock destroy", "read_lock write_lock unlock"),
    "sync": ("init wait notify destroy",),
    "threads": ("start join detach", "dispatch join test"),
    "callbacks": ("register replace unregister",),
    "data": ("read parse write",),
    "system": ("spawn wait_process control",),
    "cpp": ("construct disarm destruct",),
    "custom": ("begin commit abort",),
}

_CONTEXT = {
    "cpp": "ptr smartptr shared_ptr unique_ptr scope_exit intrusive_ref_cnt_ptr guard scoped raii",
    "locks": "mutex spinlock rwlock spin lock mtx rw_lock critical_section",
    "sync": "cond condition condition_variable cv signal event semaphore barrier sem latch fence",
    "threads": "thread pthread job jobs task worker pool_work tls tss key",
    "callbacks": "callback callbacks handler hook event_loop queue channel spsc mpsc coro coroutine fiber subscription listener",
    "handles": "file dir directory fd descriptor handle socket stream library module shm mq",
    "memory": "pool slab arena linalloc mempool allocator heap mapping buffer block",
    "objects": "object ref reference refcount ref_count strpool",
}
_GENERIC = {
    "memory": {"allocate", "free", "zero", "resize", "map", "unmap"},
    "objects": {"create", "destroy", "retain", "drop", "count", "borrow_ref", "transfer", "hold"},
    "handles": {"open", "close"},
    "locks": {
        "lock",
        "unlock",
        "try",
        "read_lock",
        "write_lock",
        "read_unlock",
        "write_unlock",
        "guard",
    },
    "callbacks": {
        "register",
        "unregister",
        "replace",
        "subscribe",
        "unsubscribe",
        "callback",
        "produce",
        "consume",
    },
    "cpp": {"scope", "smart"},
}
_AMBIGUOUS = frozenset(
    "new get set init send release acquire del create destroy reset guard off on unpack pack "
    "enter leave exit open close push pop peek replace join release complete end hold yield run "
    "prepare receive use_count default suspend clear state".split()
)
_SUFFIXES = (
    "deallocate",
    "allocate",
    "unlock",
    "calloc",
    "malloc",
    "realloc",
    "alloc",
    "free",
    "lock",
)
_WORDS: dict[str, list[tuple[str, str, str]]] = {}
for _category, _roles in VOCABULARY.items():
    _WORDS[_category] = sorted(
        [(word, role, label) for role, (label, words) in _roles.items() for word in words.split()],
        key=lambda item: -len(item[0]),
    )
_VERBS = frozenset(word for rows in _WORDS.values() for word, _, _ in rows)


def words(name: str) -> str:
    name = re.sub(r"([A-Z])([A-Z][a-z])", r"\1_\2", name)
    name = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    name = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")
    if name in _VERBS or name == "clock":
        return name
    for suffix in _SUFFIXES:
        if (
            name.endswith(suffix)
            and name != suffix
            and "_" not in name
            and not name.endswith("block")
        ):
            return name[: -len(suffix)] + "_" + suffix
    return name


def move_operation(name: str, declaration: str) -> str:
    """Name a move only when the first parameter is a non-const rvalue of this class."""
    parts = name.split("::")
    if len(parts) < 2:
        return ""
    owner = parts[-2].partition("<")[0]
    method = parts[-1].partition("<")[0]
    if method not in {owner, "operator="} or re.search(r"=\s*delete\b", declaration):
        return ""
    if not re.search(r"\(\s*(?:\w+::)*" + re.escape(owner) + r"(?:<[^()]*>)?\s*&&", declaration):
        return ""
    return "移动赋值" if method == "operator=" else "移动构造"


def data_forwarder(name: str, body: str) -> tuple[str, str, str] | None:
    """A transparent data wrapper can use a project spelling with no verb."""
    token = words(name.split("::")[-1])
    if not token or token.startswith(("test_", "example_", "debug_", "assert_")):
        return None
    target = re.fullmatch(r"\s*(?:return\s+)?(?:::|std::)?(\w+)\s*\([^;{}]*\)\s*;?\s*", body)
    if target:
        for word, role, _ in _WORDS["data"]:
            if target[1] == word and word in {
                "memcpy",
                "memmove",
                "memset",
                "strcpy",
                "strncpy",
                "strlcpy",
                "strlen",
                "strcat",
                "strncat",
                "strcmp",
                "strncmp",
                "strstr",
                "strdup",
                "printf",
                "fprintf",
                "sprintf",
                "snprintf",
                "vsnprintf",
                "vsprintf",
                "sscanf",
                "fread",
                "fwrite",
                "read",
                "write",
                "readv",
                "writev",
                "send",
                "sendto",
                "recv",
                "recvfrom",
                "pread",
                "pwrite",
                "strtol",
                "atoi",
            }:
                return "data", role, words(name)
    return None


def describe(name: str, text: str, signature: str = "") -> tuple[str, str, str] | None:
    """Suggest a heading for an indexed declaration. Ambiguous names stay unclassified."""
    qualified = name.split("::")
    short = re.sub(r"<.*>", "", qualified[-1])
    token = words(short)
    parent = re.sub(r"<.*>", "", qualified[-2]) if len(qualified) > 1 else ""
    if short == "operator=" and move_operation(name, text.partition("{")[0] or signature):
        return "cpp", "move", "::".join(qualified[:-1])
    if parent and short.lstrip("~") == parent:
        return (
            "cpp",
            "destruct" if short.startswith("~") else "construct",
            "::".join(qualified[:-1]),
        )
    if parent and token in {"release", "retain"} and re.search(r"ref_?c(?:ou)?nt", words(parent)):
        return "objects", ("drop" if token == "release" else "retain"), "::".join(qualified[:-1])
    if not token or token.startswith(("test_", "example_", "assert_", "debug_")):
        return None
    if re.search(r"(?:^|_)(?:is|can|has|set|mark|find|locate|check|num)(?:_|$)", token):
        if not token.endswith(
            (
                "_is_locked",
                "_is_valid",
                "_is_set",
                "_set_callback",
                "_set_handler",
                "_set_ref",
                "_use_count",
                "_tls_set",
            )
        ):
            return None
    context = "_" + words(parent) + "_" + token + "_"
    tag = next(
        (
            cat
            for cat, nouns in _CONTEXT.items()
            if any("_" + noun + "_" in context for noun in nouns.split())
        ),
        "",
    )
    if (
        parent
        and "allocator" in words(parent).split("_")
        and token in {"allocate", "deallocate", "reset", "resize", "reallocate"}
    ):
        tag = "memory"
    if token.endswith("_auto_lock"):
        return "locks", "guard", token.removesuffix("_auto_lock")
    if token.endswith("_guard") and re.search(r"_(?:mutex|mtx|lock|rwlock|spinlock)_", context):
        return "locks", "guard", token.removesuffix("_guard")
    if tag == "locks" and any(s in token for s in ("unlock", "lock", "try")):
        if token.endswith("lock") and re.search(r"\b\w*_(?:defer|with)\s*\(", text):
            return "locks", "guard", token.removesuffix("_lock")
    if token.endswith(("_destroy_block", "_release", "_unref")) and re.search(
        r"\b(?:refs?|refcount|ref_count)\b", text, re.I
    ):
        return (
            "objects",
            "drop",
            token.removesuffix("_destroy_block").removesuffix("_release").removesuffix("_unref"),
        )
    if token.endswith(("_addref", "_incref", "_decref", "_add_ref")):
        tag = "objects"
    if token.endswith(
        (
            "_register_callback",
            "_unregister_callback",
            "_set_callback",
            "_replace_callback",
            "_remove_callback",
            "_clear_callback",
        )
    ):
        tag = "callbacks"
    if token.endswith("_ref") and re.search(r"\b\w*get_?ref\w*\s*\(", text, re.I):
        return "objects", "count", token.removesuffix("_ref")
    if token.endswith(("_ref_count_inc", "_ref_count_dec")):
        return "objects", ("retain" if token.endswith("_inc") else "drop"), token.rpartition("_")[0]
    if token.endswith("_ref_count_compare"):
        return "objects", "count", token.removesuffix("_compare")
    if token.endswith("_select") and not re.search(r"\b(?:p?select|poll)\s*\(", text):
        return None
    if token.endswith("_and_grow"):
        return None
    if token.endswith(("_queue_work", "_queue_work_ex")):
        return "threads", "dispatch", token.split("_queue_work")[0]
    if token.endswith("_work_submit"):
        return "threads", "dispatch", token.removesuffix("_submit")
    if token.endswith("_async_send") and re.search(r"\b\w+_async_t\b", signature):
        return "sync", "notify", token.removesuffix("_send")
    if tag == "threads" and "_tls_" in context:
        return "threads", "tls", token.rpartition("_")[0]
    for section in dict.fromkeys(
        [
            tag,
            "data",
            "system",
            "memory",
            "objects",
            "handles",
            "locks",
            "callbacks",
            "cpp",
            "custom",
        ]
    ):
        if not section:
            continue
        for suffix, role, _ in _WORDS[section]:
            if token != suffix and not token.endswith("_" + suffix):
                continue
            if section != tag:
                if suffix == "dup" and not re.search(r"\b(?:fd|file|socket|descriptor)\b", text):
                    continue
                if suffix in {"inc", "dec"} or suffix == "select":
                    continue
                if section in _GENERIC and role not in _GENERIC[section]:
                    continue
                if (
                    section != "custom"
                    and suffix in _AMBIGUOUS
                    and suffix not in {"create", "destroy", "open", "close", "send", "receive"}
                ):
                    continue
            stem = token[: -len(suffix)].strip("_") or words(parent)
            if section == "locks" and suffix in (
                "mutex_lock",
                "mutex_unlock",
                "spin_lock",
                "spin_unlock",
            ):
                stem = token.rpartition("_")[0]
            if section == "custom" and (not stem or not re.search(r"\(|->|\.", text)):
                continue
            if (
                section == "handles"
                and re.search(r"\b(?:_Bool|bool|float|double)\b", signature)
                and "*" not in signature
            ):
                return None
            if section == "data" and not stem:
                continue
            if section == "cpp" and not (parent or "scope" in token or "make_" in token):
                continue
            if not stem and not parent and not tag and not short.isupper():
                continue
            if parent:
                stem = "::".join(qualified[:-1]) + (
                    ("::" + stem) if stem and stem != words(parent) else ""
                )
            return section, role, stem or token
    if "(*" in signature.replace(" ", "") or token.endswith(("_cb", "_callback")):
        return "callbacks", "callback", token.removesuffix("_cb").removesuffix("_callback")
    return None
