# 项目接口目录覆盖矩阵（2026-12-14）

本表对应[真实工程评测](2026-12-14-api-directory.md)与[宏专项记录](2026-12-14-api-directory-macros.md)。目录中有十个内置大类，另有项目自定义类别。每一组可以包含单项、配对和协作关系。入口类型与类别独立，函数式宏、包装、回调和 C++ 接口可按类型筛选。

## 现有角色与目录分类

下表列出仓库现有的 26 个角色标识及补充对象协议。映射只用于查找文档。目录分类不会给符号授予正式角色。样本列来自本次编译资料，自定义类别另用测试工程验证。

| 目录 | 现有角色索引 | 核对样本 |
| --- | --- | --- |
| 内存与存储 `memory` | `allocator`、`calloc`、`reallocator`、`deallocator` | LLVM Support 的 BumpPtrAllocatorImpl::Allocate → Reset |
| 对象与引用 `objects` | `ownership_transfer`、`reference_retention` | GLib 的 g_ref_count_inc ↔ g_ref_count_dec |
| 句柄与系统资源 `handles` | `io_acquire`、`io_release` | sx 的 sx_os_dlopen ↔ sx_os_dlclose |
| 锁与互斥 `locks` | `lock`、`unlock`、`lock_init`、`lock_destroy`、`lock_state` | sx 的作用域宏 sx_mutex_lock 和兼容版双宏 |
| 同步与等待 `sync` | `lock_wait`、`condition_init`、`condition_destroy`、`condition_signal` | libuv 的 uv_cond_wait ↔ uv_cond_signal |
| 线程与任务 `threads` | `thread_create`、`thread_release` | libuv 的 uv_thread_create ↔ uv_thread_join |
| 回调与异步 `callbacks` | `callback_register` | sx 的 sx_queue_spsc_produce ↔ sx_queue_spsc_consume |
| 数据与输入输出 `data` | `send_sink`、`recv_source`、`format_sink`、`copy` | sx_file_read 与 cJSON_strdup |
| 进程与系统操作 `system` | `command_sink`、`standard_operation` | GLib 的 g_get_monotonic_time 和 sx_os_stat |
| C++ 对象协议 `cpp` | 补充对象协议 | LLVM ADT 的 scope_exit 构造、析构和 release |
| 项目自定义 `custom` | 由用户命名 | 自建 canvas 接收者和 paint 事务样例，仅作命名建议 |

## 细分角色的正例与易混反例

下表覆盖 81 个说明角色，包括项目专有操作。反例可以是别的合法操作，检查的是它不能落到当前行的角色。例名用于词汇测试，不能单凭名称断言实现具备对应行为。项目专有成员另用真实 C++ 参数类型区分。

测试入口为 [test_api_directory.py](../../tests/test_api_directory.py) 的 `test_complete_vocabulary_and_confusers` 与 `test_cpp_overloads_declaration_clients_and_custom_receivers`。构建变体和实际调用关系的验证见[逐项记录](2026-12-14-api-directory.json)。

### 内存与存储

| 操作 | 目录角色 | 正例 | 易混反例 |
| --- | --- | --- | --- |
| 申请 | `allocate` | `XXALLOC` | `xx_realloc` |
| 清零申请 | `zero` | `xx_calloc` | `xx_malloc` |
| 调整容量 | `resize` | `xx_realloc` | `xx_calloc` |
| 释放 | `free` | `XXFREE` | `project_is_free` |
| 池内借出 | `borrow` | `slab_take` | `slab_available` |
| 池内归还 | `return` | `slab_put` | `slab_reset` |
| 整池重置 | `reset` | `arena_reset` | `arena_take` |
| 映射 | `map` | `mem_mmap` | `mem_unmap` |
| 解除映射 | `unmap` | `mem_unmap` | `mem_mmap` |

### 对象与引用

| 操作 | 目录角色 | 正例 | 易混反例 |
| --- | --- | --- | --- |
| 创建 | `create` | `obj_create` | `obj_create_count` |
| 销毁 | `destroy` | `obj_destroy` | `obj_release` |
| 增加或启用引用 | `retain` | `msg_addref` | `msg_getref` |
| 减少或取消引用 | `drop` | `msg_decref` | `msg_retain` |
| 引用数查询 | `count` | `msg_getref` | `msg_incref` |
| 借用引用 | `borrow_ref` | `obj_get_borrowed` | `obj_adopt` |
| 移交 | `transfer` | `obj_adopt` | `obj_get_borrowed` |
| 保留引用 | `hold` | `obj_keep_ref` | `obj_drop_ref` |

### 句柄与系统资源

| 操作 | 目录角色 | 正例 | 易混反例 |
| --- | --- | --- | --- |
| 打开 | `open` | `io_file_open` | `io_file_is_open` |
| 关闭 | `close` | `io_file_close` | `io_file_closed` |
| 查找或检查 | `lookup` | `obj_handle_at` | `obj_handle_new` |

### 锁与互斥

| 操作 | 目录角色 | 正例 | 易混反例 |
| --- | --- | --- | --- |
| 初始化锁 | `init` | `mtx_init` | `mtx_destroy` |
| 销毁锁 | `destroy` | `mtx_destroy` | `mtx_init` |
| 尝试进入 | `try` | `mtx_trylock` | `mtx_is_locked` |
| 读锁 | `read_lock` | `rwlock_rdlock` | `rwlock_wrlock` |
| 写锁 | `write_lock` | `rwlock_wrlock` | `rwlock_rdlock` |
| 进入 | `lock` | `mtx_enter` | `mtx_trylock` |
| 退出 | `unlock` | `mtx_exit` | `mtx_destroy` |
| 退出读锁 | `read_unlock` | `rwlock_rdunlock` | `rwlock_rdlock` |
| 退出写锁 | `write_unlock` | `rwlock_wrunlock` | `rwlock_wrlock` |
| 锁状态 | `state` | `mtx_held` | `mtx_lock` |
| 作用域保护 | `guard` | `mtx_guard` | `mtx_enter` |

### 同步与等待

| 操作 | 目录角色 | 正例 | 易混反例 |
| --- | --- | --- | --- |
| 初始化同步对象 | `init` | `sem_init` | `sem_destroy` |
| 销毁同步对象 | `destroy` | `sem_destroy` | `sem_init` |
| 等待 | `wait` | `sem_wait` | `sem_getvalue` |
| 尝试等待 | `try_wait` | `sem_trywait` | `sem_wait` |
| 限时等待 | `timed` | `sem_timedwait` | `sem_trywait` |
| 通知 | `notify` | `sem_post` | `sem_getvalue` |
| 查询同步状态 | `state` | `sem_getvalue` | `sem_post` |

### 线程与任务

| 操作 | 目录角色 | 正例 | 易混反例 |
| --- | --- | --- | --- |
| 创建或启动 | `start` | `worker_start` | `worker_started` |
| 等待完成 | `join` | `worker_join` | `worker_try_join` |
| 尝试收取结果 | `test` | `job_test_and_del` | `job_wait_and_del` |
| 分离 | `detach` | `worker_detach` | `worker_join` |
| 请求取消 | `cancel` | `worker_cancel` | `worker_cancelled` |
| 提交任务 | `dispatch` | `job_dispatch` | `job_test_and_del` |
| 线程局部存储 | `tls` | `sx_tls_get` | `worker_start` |
| 结束或销毁 | `end` | `worker_stop` | `worker_cancel` |
| 线程信息 | `identity` | `worker_tid` | `worker_join` |

### 回调与异步

| 操作 | 目录角色 | 正例 | 易混反例 |
| --- | --- | --- | --- |
| 注册 | `register` | `hook_register` | `hook_unregister` |
| 注销 | `unregister` | `hook_unregister` | `hook_register` |
| 替换回调 | `replace` | `hook_replace_callback` | `hook_set_callback` |
| 订阅 | `subscribe` | `listener_subscribe` | `listener_unsubscribe` |
| 退订 | `unsubscribe` | `listener_unsubscribe` | `listener_subscribe` |
| 入队 | `produce` | `queue_produce` | `queue_size` |
| 出队 | `consume` | `queue_consume` | `queue_peek` |
| 恢复或切换 | `resume` | `fiber_resume` | `fiber_yield` |
| 挂起 | `yield` | `fiber_yield` | `fiber_resume` |
| 回调入口 | `callback` | `demo_callback` | `callback_count` |

### 数据与输入输出

| 操作 | 目录角色 | 正例 | 易混反例 |
| --- | --- | --- | --- |
| 读取 | `read` | `project_read` | `can_read` |
| 写入 | `write` | `project_write` | `project_writer_count` |
| 拷贝或填充 | `copy` | `project_memcpy` | `project_copy_count` |
| 字符串 | `string` | `project_strlen` | `project_snprintf` |
| 格式化 | `format` | `project_snprintf` | `project_strlen` |
| 解析与转换 | `parse` | `project_convert` | `project_serialize` |
| 序列化 | `serialize` | `project_serialize` | `project_parse` |

### 进程与系统操作

| 操作 | 目录角色 | 正例 | 易混反例 |
| --- | --- | --- | --- |
| 进程创建或执行 | `spawn` | `os_spawn` | `os_process_wait` |
| 等待进程 | `wait_process` | `os_waitpid` | `os_wait_time` |
| 时间与休眠 | `clock` | `os_sleep` | `os_timer_count` |
| 路径操作 | `path` | `os_stat_path_basename` | `os_stat` |
| 属性查询 | `query` | `os_stat` | `os_basename` |
| 系统操作 | `control` | `os_ioctl` | `os_ioctl_flags` |

### C++ 对象协议

| 操作 | 目录角色 | 正例 | 易混反例 |
| --- | --- | --- | --- |
| 构造 | `construct` | `Guard::Guard` | `Guard::~Guard` |
| 析构 | `destruct` | `Guard::~Guard` | `Guard::Guard` |
| 智能指针 | `smart` | `SmartPtr::get` | `SmartPtr::reset` |
| 移动或交换 | `move` | `SmartPtr::swap` | `SmartPtr::get` |
| 重置 | `reset` | `SmartPtr::reset` | `SmartPtr::swap` |
| 解除守卫或交出对象 | `disarm` | `Guard::release` | `Guard::Guard` |
| 作用域守卫 | `scope` | `make_scope_exit` | `Guard::release` |

### 项目自定义

| 操作 | 目录角色 | 正例 | 易混反例 |
| --- | --- | --- | --- |
| 开始 | `begin` | `paint_begin` | `paint_commit` |
| 提交或完成 | `commit` | `paint_commit` | `paint_abort` |
| 取消或回滚 | `abort` | `paint_abort` | `paint_begin` |
| 项目接口 | `member` | `canvas_tint(canvas *)` | `canvas_probe(int *)` |
