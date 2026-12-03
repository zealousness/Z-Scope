# 任务书 1 独立验收结论与整改派发清单（第 1 轮）

- **日期**：2026-12-02
- **验收依据**：[任务书 1](../plans/task1_cpp_memory_resource_enhancement.md)
- **被验收回执**：[开发自测回执](task1_cpp_memory_resource_selftest.md)
- **验收执行环境**：WSL Ubuntu Linux 虚拟环境（`~/.venvs/zscope-audit-fixes-20261104`，Python 3.13.15，Clang 18.1.3，SVF Saber）
- **范围声明**：严格遵守任务书边界，**未执行完整 Range Benchmark**。
- **验收结论**：**不通过（退回整改；修复以下 6 项 P0 阻断项及 3 项 P1 问题后进入第 2 轮独立复验及受控小用例大模型端到端验证）**

---

## 1. 总体评价

本次实现在**工程红线与规则治理**方面整体规范：

- 全量 Task 1 diff 扫描未发现 `except Exception` / `pass` 静默吞错、Range 专属名称硬编码、强开 Saber `-uaf` 或 TODO 占位；`zscope/agents/*/AGENT.md`、`test/range/benchmark/ground_truth.json`、`zscope/rules/qualification_registry.yaml` 全部未改动；既有测试未见放松断言。
- 规则治理合规：6 条 `legacy_id: true` 规则合规升级为 `status: stable, default_enabled: true`；3 条新增与既有 `zscope.c_cpp.*` 规范规则合规维持 `status: experimental, default_enabled: false`。
- WSL 独立干净重编译 `zscope-clang-indexer`（协议 `zscope.clang-facts.v2`，能力 `zscope.memory-bounds-facts.v1`）产物 SHA-256 与自测回执逐字节一致（`102460ddb5be07aa6f8de77ddc32dc5716eb525993bd165f625543701f4ca94b`）；`compileall` 与 `mypy zscope`（398 个文件）零错误；36 个相关 pytest 测试集在显式补充 `/usr/lib/llvm-18/bin` 到 `PATH` 且未设 `ZSCOPE_ENABLE_CLANG_TOOLING` 下全部通过（**1,165 passed, 0 failed, 1 skipped**）。

但逐行 diff 审查与 **8 组真实工具链反例穿透**定位到 **6 项 P0 阻断缺陷** 与 **3 项 P1 严重质量问题**。其中 WP4.3 假设消解、WP1.2 配额外部源检测、WP3.3 `saber -dfree` 解析等核心能力在**真实 `ReadCodeTool` / 真实 `saber`** 下直接失效，仅因自测使用了脱离真实工具输出契约的手写 Mock 或单行玩具函数而未暴露，必须整改后复验。

---

## 2. WP1 – WP4 分项验收矩阵

| 工作包 | 验收结果 | 关键核查结论 |
|---|---|---|
| **WP1**（V3 闭环 + 4 类反证 + 去重 + 信任边界） | **不通过** | **P0-2**：真实 `ReadCodeTool` 返回 `N \| ` 行号前缀导致 `external_source_observed` 对独立 `read(...)` 与强转调用恒为 `False`，`unheld_lock_at_reported_unlock` 路径精确比对在绝对路径下失败；**P1-3**：Wrapper 去重限 `len==2` 且要求同 `sink_location`、`RULE_CONTRACT_REVISIONS` 漏登记 `clang_cfg_external_size_allocation_without_limit` |
| **WP2**（`memory-bounds-facts.v1` + 7 条 Matcher 迁移 + 盲区修复 + 第一梯队解禁） | **不通过** | **P0-4**：激活的 `clang_ast_resource_balance_summary` 与 `clang_ast_copy_size_relation` 在常规工厂函数/分支分配/`memcpy`/`snprintf` 上严重误报爆炸；**P0-5**：`IgnoreParenImpCasts()` 不剥离显式强转导致 `(char *)realloc` / `(char *)malloc` 全部漏报 |
| **WP3**（第二梯队解禁 + 弱 CWE 原生增强 + SVF/Saber 路径与 `-fileck`） | **不通过** | **P0-3**：真实 `saber -dfree` 输出 `Double Free :`（含空格）被新解析器 **100% 丢弃**；**P0-5**：`clang_ast_cfg.py` 在 `rule_policy` 存在时一刀切过滤自定义分配器、C++ `new`/`delete` UAF 与分支泄漏，并清空无 `program_facts` 降级路径；**P1-1**：`_guarded()` 常数精确相等且无反向比较导致常规安全守卫大面积误报 |
| **WP4**（V0 确认证书 + UBSan/多 TU 复现 + 假设消解） | **不通过** | **P0-1**：WP4.3 假设消解在真实 `ReadCodeTool` 下因缺 `build_context_id` 且哈希含 `N \| ` 前缀而 **100% 死锁不可用**；**P0-6**：WP4.2 仅完成日志文本解析函数，未实现 UBSan 执行、多 TU 链接复现与 `scan.reproduction: auto`；**P1-2**：`memcpy` 见证漏查可达块致死代码出候选，且禁 `sizeof`/`if` 致 V0 覆盖极窄 |

---

## 3. 整改派发清单（直接派发给 `gpt-6.2-astra`）

### 3.1 P0 阻断项（必须全部修复）

#### P0-1：WP4.3 主动发现假设消解在真实 `ReadCodeTool` 下 100% 死锁不可用

- **涉及文件**：
  - `zscope/agents/validator_agent/investigation.py`（L549-L558，L733-L746）
  - `zscope/core/validation/claims.py`（L41-L70）
  - `zscope/tools/read_code.py`（L30-L99）
  - `zscope/tools/source_access.py`（L270-L286）
  - `tests/test_validator_investigation_session.py`（L771-L817）
- **独立复现事实**：
  1. 真实 `ReadCodeTool`（`READ_CONTRACT`）既不接受 `build_context_id` 参数，也不在返回的 `data` 中输出 `build_context_id`。因此真实 `read_code` 调用记入 `tool_fact_catalog[ref]["build_context_ids"]` 恒为 `[]`。而 `investigation.py:553` 要求 `self.build_context_id in self.tool_fact_catalog[ref]["build_context_ids"]`，`claims.py:65` 要求 `observation.get("build_context_ids") == [build]`，二者在真实运行中**恒为 `False`**。
  2. 真实 `ProjectSourceAccess.snippet()` 返回带行号前缀的代码（如 `'6 |     if (n >= 8) return -1;\n'`），而 `investigation.py:743-746` 直接对带前缀的整行做 SHA-256，模型按提示引用完整源码行时永远无法命中哈希。
  3. 独立 WSL 探针对真实 `ReadCodeTool` 调用 `record_fact(discharge_assumption=..., source_line=...)`：无论传入纯源码行 `"if (n >= 8) return -1;"` 还是带行号前缀 `"6 |     if (n >= 8) return -1;"`，均返回 `{'success': False, 'error': 'assumption requires a current build-bound source line'}`。
  4. 开发方单测 `test_source_bound_input_fact_and_tool_read_survive_runner_replay` 仅因手写 Mock 返回了真实工具不存在的 `{"source": {"code": "if (n >= 8) return;", "build_context_id": "BUILD_1"}}` 才得以通过。
- **修复与验收标准**：
  1. 在 `investigation.py` 计算 `source_line_hashes` 时统一剥离 `read_code` 编号前缀（`^\s*\d+\s*\|\s?`），使模型引用规范源码行即可精确匹配；禁止放宽为子串模糊匹配。
  2. 明确真实 `read_code` 的当前构建/源码修订绑定方式（例如在 `ReadCodeTool` / `InvestigationSession` 侧按当前源码 `revision` + 会话当前 `build_context_id` 核验并记录可追溯的绑定信息，确保跨 build 仍严格拒绝、当前 build 真实 `read_code` 正常放行；同步保持 `claims.py` 对伪造/过期/跨 build 证人的拒绝门禁）。
  3. 新增使用**真实 `ReadCodeTool` + `ProjectSourceAccess`（禁止手写假 `read_code` 字典）**的端到端测试，验证单/多假设消解后 `replay_positive_claim` 放行，未引用/伪造源码行/残留假设/跨 build 仍严格阻断。

#### P0-2：WP1.2 配额外部源检测与 WP1.1 解锁点核查在真实 `ReadCodeTool` 下失效

- **涉及文件**：
  - `zscope/agents/validator_agent/investigation.py`（L569-L576，L736-L741）
  - `zscope/core/validation/claims.py`（L345-L355）
  - `tests/test_validator_investigation_session.py`（L824-L845）
- **独立复现事实**：
  1. `investigation.py:739-741` 直接在带 `"11 | "` 行号前缀的 `read_code` 输出上匹配 `(?:^|[;{}=]|\breturn\s+|\bif\s*\()\s*(?:read|recv|...)`。独立 WSL 探针实测真实 `ReadCodeTool`：
     - 独立语句 `11 |     read(fd, &n, sizeof(n));` → **`external_source_observed=False`**；
     - 带强转赋值 `19 |     n = (unsigned long)read(fd, &n, sizeof(n));` → **`external_source_observed=False`**；
     - 仅 `15 |     ssize_t r = read(fd, &n, sizeof(n));` 碰巧因 `=` 命中 `True`。
     - 同时正则漏掉 `strtoul`/`atoi`/`scanf`/`fscanf`/`getline`/`pread` 等常见外部输入解析，且 `claims.py:351` 中的 `verified_untrusted_entry` 在全仓没有任何生产方。
  2. `investigation.py:572` 校核 `unheld_lock_at_reported_unlock` 采用 `loc.get("file") == file` 精确字符串相等。真实 `ReadCodeTool` 始终返回工程相对路径（`sample.c`），而 Clang 候选 `obligation.location` 常为绝对路径（`/tmp/.../sample.c:23`）；实测相对路径通过、绝对路径直接失败（`read the reported unlock site to establish its lock state`）。
- **修复与验收标准**：
  1. 在 `investigation.py` 匹配外部源之前先逐行剥离 `read_code` 行号前缀，支持常见强转/条件/独立调用语句（如 `(size_t)read(...)`、`while (read(...) > 0)`、独立 `read(...);`），并保留对函数声明与注释的严格过滤；同步确认 `verified_untrusted_entry` 的真实来源或移除无生产方的死分支。
  2. 对 `unheld_lock_at_reported_unlock` 的文件路径按工程相对路径规范化比较（同时处理 `read_code` 省略 `end_line` 时的实际返回 `end_line`），不得因绝对/相对路径格式差异误拒。
  3. 补充使用**真实 `ReadCodeTool`**的测试覆盖上述全部正反例。

#### P0-3：WP3.3 真实 `saber -dfree` 输出解析 100% 漏解

- **涉及文件**：
  - `zscope/retrieval/svf_runner.py`（L875-L962）
  - `tests/test_cpp_memory_saber.py`
- **独立复现事实**：
  1. 在 WSL 中编译真实 double-free 用例（`void *p = malloc(16); free(p); free(p);`）并执行 `SvfRunner.run_saber()`：
     - `saber -dfree` 原始输出为：`\t Double Free : memory allocation at : (CallICFGNode: { "ln": 2, "cl": 28, "fl": "/tmp/.../df.c" })`（**`Double Free` 中间带空格**）。
     - `svf_runner.py:875-905` 中 `kinds` 仅定义了 `"DoubleFree"`（无空格）且取消了大小写不敏感匹配，导致 `result.bugs` 为 **`[]`（100% 丢失真实 `saber -dfree` 告警）**。
  2. 真实 SVF 3.x 输出的 `CallICFGNode` 仅含 `ln`/`cl`/`fl` 不含 `fn`，导致 `NeverFree` / `FileNeverClose` / `Double Free` 的 `source_func`/`sink_func` 在实跑中仍全为 `None`（均标 `partial`）。
  3. `run_saber()` 将原先一次调用拆为 3 次独立 `saber` 进程（`-leak` / `-dfree` / `-fileck`），会重复构造 3 次 SVFG/PAG；请在修复回执中明确说明 SVF 3.x 单进程多 flag 实际行为及耗时权衡。
- **修复与验收标准**：
  1. 修正 `_parse_saber_output()` 告警头匹配，兼容 `Double Free` / `DoubleFree`、`Use After Free` / `UseAfterFree`、`Free Not Malloc` / `FreeNotMalloc` 及大小写差异，并保留真实 `backend_path` 与原始告警行。
  2. 在 `tests/test_cpp_memory_saber.py` 中新增**真实 `saber -dfree` 正反例测试**（double-free 正例检出 `Double Free` + 单次 `free` 反例 0 误报），禁止仅靠伪造字符串验证。
  3. 如实核验 SVF 3.x `saber` 实跑时能否通过 `KnowledgeDB` 已有 `functions(file_path, start_line, end_line)` 映射补齐 `source_func`（或明确哪些场景保持 `partial`），不得伪造 `sink_func`。

#### P0-4：WP2.2 默认激活的 7 条 `cpp_clang_matcher` 规则在常规安全代码上严重误报爆炸

- **涉及文件**：
  - `zscope/core/candidates/adapters.py`（L438-L541）
  - `tests/test_cpp_memory_native.py`
- **独立复现事实**：
  7 条 `cpp_clang_matcher` 规则均为 `status: stable, default_enabled: true`，现已无条件在每个编译函数上执行。独立 WSL 探针实测 5 个完全安全的标准 C 习惯写法，全部产生误报候选：
  - `void *factory(size_t n) { void *p = malloc(n); if (!p) return NULL; memset(p, 0, n); return p; }` → 误报 **`clang_ast_resource_balance_summary`**（因只排除了 `return malloc(...)`，未识别局部变量 `return p;` 所有权返回）
  - `void branch_alloc(int c) { void *p; if (c) p = malloc(8); else p = malloc(16); free(p); }` → 误报 **`clang_ast_resource_balance_summary`**（因按静态调用次数 `len(acquires) > len(releases)` 计数，不区分互斥分支）
  - `void safe_memcpy_const(char *dst) { memcpy(dst, "ok", 2); }` → 误报 **`clang_ast_copy_size_relation`**（非固定数组指针默认容量取 `-1`，导致 `2 > -1` 恒真）
  - `void safe_memcpy_guarded(char *dst, const char *src, size_t n) { if (n <= 16) memcpy(dst, src, n); }` → 误报 **`clang_ast_copy_size_relation`**
  - `void safe_snprintf_ptr(char *dst, size_t cap, const char *s) { snprintf(dst, cap, "%s", s); }` → 误报 **`clang_ast_copy_size_relation`**
- **修复与验收标准**：
  1. 收敛 `clang_ast_resource_balance_summary`：基于原生 CFG/返回/出参/成员存储事实排除通过 `return p`、`*out = p`、结构体/全局存储或互斥分支赋值后单点释放的合法对象，不得仅按静态调用个数相减发射候选。
  2. 收敛 `clang_ast_copy_size_relation`：目标/源缓冲区不是已知固定数组或字面量时，不得用 `-1` 伪造“必然越界”；未知容量的指针调用仅在存在明确危险信号（如源为更大固定数组/常量、长度为无界外部输入或负/截断整型）时发射，并排除已由同变量容量守卫保护的调用（如 `snprintf(dst, cap, ...)`、`if (n <= cap) memcpy(...)`）。
  3. 将上述 5 个安全习惯写法全部加入 `tests/test_cpp_memory_native.py` 作为必过反例。

#### P0-5：显式强转、自定义分配器、C++ `new` 与无编译库降级路径出现大面积漏报回退

- **涉及文件**：
  - `native/clang-indexer/MemoryBoundsFacts.h`（L24-L62）
  - `zscope/core/candidates/clang_ast_cfg.py`（L93-L110）
  - `zscope/core/candidates/cpp_domains/native_memory.py`（L194-L284，L406-L438）
  - `zscope/core/candidates/cpp_domains/resource_lifecycle.py`（L1307-L1348）
- **独立复现事实**：
  1. `MemoryBoundsFacts.h:26` 使用 `IgnoreParenImpCasts()` 不剥离显式 `CStyleCastExpr` / `CXXStaticCastExpr`（C++ 必写、C 亦常见）。实测：
     - `p = (char *)realloc(p, n);` → `clang_cfg_realloc_lost_original` **漏报（`[]`）**；
     - `gslot = (char *)malloc(8); gslot = (char *)malloc(12);` → `clang_cfg_slot_overwrite_without_existing_owner_cleanup` **漏报**；
     - `int *p = (int *)malloc(8);` → `closed_memory_witnesses` **无见证**。
  2. `clang_ast_cfg.py:93-106` 只要 `self.rule_policy is not None`（即使无 `program_facts`！）就一刀切删除 4 条生命周期规则的非 `native_memory_candidate` 候选；而 `native_memory.py:lifetime_uses()` 仅硬编码系统 `malloc`/`calloc`/`free`：
     - 配置了 `user_config` 语义的 `my_alloc`/`my_free` 对应的 double-free、UAF、null-deref **全部漏报**；
     - C++ `int *p = new int; delete p; *p = 1;`（`new_uaf`）**漏报（`[]`）**；
     - C++ 带分支泄漏 `int *p = new int; if (flag) return; delete p;`（`new_branch_leak`）**漏报（`[]`）**（`clang_ast_cfg.py:100-106` 仅查 `event_kind == "call"`，过滤掉了 `event_kind == "acquire"` 的 `new`）；
     - 无 `compile_commands.json`（`program_facts_provider=None`）但传入 `rule_policy` 时，上述规则**全部被清空（`[]`）**，违背任务书 §1.1 明确要求的降级兼容原则。
- **修复与验收标准**：
  1. 在 `MemoryBoundsFacts.h` 中对调用/赋值右值的指针显式强转（`CStyleCastExpr` / `StaticCastExpr` / `BitCast` 等，注意不影响 `casts` 整型符号/缩窄转换采集）正确剥离并保留调用 `kind` 与 `offset`，**在 WSL 重建 `zscope-clang-indexer`**。
  2. `native_memory.py:lifetime_uses()` 接入 `ContractRegistry`（支持 `user_config` 自定义 `allocator`/`calloc`/`reallocator`/`deallocator` 与 C++ `new`/`new[]`/`delete`/`delete[]` 原生 `acquire`/`release` 事件）。
  3. `clang_ast_cfg.py:93-109` 仅在当前函数确实具备完整 `memory_bounds` 原生事实时，针对已被原生引擎完整覆盖的对象/规则执行去重替换；严禁在无 `program_facts` 时清空降级候选，并保留 C++ `acquire` 事件对应的泄漏候选。
  4. 将 `cast_realloc_bad`、`cast_overwrite`、`custom_double_free`、`custom_uaf`、`custom_null_deref`、`new_uaf`、`new_branch_leak` 及无 `program_facts` 降级场景全部补入定向测试。

#### P0-6：WP4.2 受控动态复现大幅未完成

- **涉及文件**：
  - `zscope/core/validation/dynamic_reproduction.py`
  - `zscope/core/validation/reproduction_planner.py`
  - `zscope/config/v3.py`
- **独立复现事实**：
  当前仅在 `dynamic_reproduction.py:1713-1746` 新增了 35 行的纯文本 UBSan 日志解析函数 `parse_ubsan_diagnostics`；任务书 WP4.2 明确要求的以下核心能力全部缺失（回执已如实披露）：
  1. `SANITIZER_FAMILY_TOKENS` 与实际 UBSan（`-fsanitize=undefined,bounds,signed-integer-overflow,null,alignment -fno-sanitize-recover=all`）编译运行工作流；
  2. `SessionReproductionPlanner.plan()` 基于当前有效 `zscope-link-record` 的多 TU 编译链接复现；
  3. `zscope/config/v3.py` 中 `scan.reproduction: auto` 接线（保持缺省关闭不变，显式开启时触发，未复现永不作安全反证）；
  4. WSL 2-TU C 程序（含真实 `zscope-link-record`）的 ASan（UAF / heap-OOB）+ UBSan（signed-integer-overflow）自动复现与修复版不误报测试。
- **修复与验收标准**：
  按任务书 WP4.2 与 §3.2 第 4 组完整补齐上述 4 项并在 WSL 实跑通过（严禁污染业务目录、严禁伪造业务输入或改写源码）。

---

### 3.2 P1 严重质量项（须一并修复）

#### P1-1：WP3.2 `_guarded()` 守卫识别过于死板导致常规安全代码大面积误报

- **涉及文件**：
  - `zscope/core/candidates/cpp_domains/native_memory.py`（L44-L85）
  - `zscope/core/candidates/cpp_domains/memory_bounds_integer.py`（L66-L102）
- **独立复现事实**：
  `_guarded()` 对常数边界使用**精确相等** `other.get("constant") != str(rhs)`（L54）且仅检查 `cmp["left"].get("usr") == uid`，不支持更严格常数上/下界蕴含和反向（Yoda）比较。独立 WSL 探针实测以下 6 个安全函数**全部误报**：
  - `if (n > 1024) return NULL; return malloc(n * 4);` → 误报 `clang_cfg_allocation_size_arithmetic_without_overflow_guard`
  - `if (n > 1024) return NULL; return malloc(n + 1);` → 误报 `clang_cfg_allocation_size_arithmetic_without_overflow_guard`
  - `if (n > 1024) return NULL; return malloc((unsigned short)n);` → 误报 `integer_truncation_before_sink`
  - `if (n < 1) return NULL; return malloc(n);` → 误报 `clang_cfg_negative_length_cast_to_size_t`
  - `if (h > n) return NULL; return malloc(n - h);` → 误报 `unsigned_underflow_before_sink`
  - `char buf[16]; if (n > 8) return; leaf(fd, buf, n);` → 误报 `caller_limit_indexes_fixed_local_array`
- **修复与验收标准**：
  1. `_guarded()` 同时支持两侧操作数（如 `h > n` 等价于 `n < h`）以及常数不等式蕴含（如检查上界 `bound` 时，`n < C` / `n <= C` 只要 `C <= bound` 即满足；检查下界 `minimum` 时，`n >= C` / `n > C` 只要 `C >= minimum` 即满足）。
  2. 将上述 6 个安全反例全部补入 `tests/test_cpp_memory_native.py` 验证 0 误报，同时保留对应不安全边界（如 `if (n > 70000)` 对 `uint16_t` 截断、或 `if (n > 32)` 对 `buf[16]`）仍正常检出。

#### P1-2：WP4.1 V0 Confirm 死代码出候选 + 适用面过窄

- **涉及文件**：
  - `zscope/core/candidates/cpp_domains/native_memory.py`（L530-L665）
  - `zscope/core/validation/review_checks.py`（L381-L520）
- **独立复现事实**：
  1. `closed_memory_witnesses()`（L592-L606）对 `memcpy`/`memmove` 漏检 `copy["block"] not in blocks`，实测死代码 `void dead_copy(void) { char d[2]; char s[4] = {0}; return; memcpy(d, s, 4); }` 仍发射 `zscope.c_cpp.cpp_clang_cfg.constant_array_bounds_violation` 候选与 `native_memory_witness`。
  2. `check_native_confirmation()`（`review_checks.py:604-633`）禁止函数内出现任何 `UnaryExprOrTypeTraitExpr`（即 `sizeof`）与任何 `IfStmt`，导致真实 C 代码中最基础的 `malloc(sizeof(int) * 4)`、`memcpy(d, s, sizeof(s))` 和 `void *p = malloc(8); if (!p) return;` 均无法获得 V0 Confirm。
- **修复与验收标准**：
  1. 在 `native_memory.py:592` 补齐 `copy["block"] not in blocks` 可达块检查，消除死代码候选并新增反例测试。
  2. 在不牺牲 soundness（依然拒绝未建模调用、非恒等逃逸、异常/RAII/副作用表达式）的前提下，允许纯编译期常量求值的 `sizeof`（`UnaryExprOrTypeTraitExpr`）以及明确的 `if (!p) return;` 判空守卫后无释放退出路径参与 V0 Confirm，并配齐正反例（含 `return p`、`*out = p`、alias 释放、`&a[N]` 尾后指针等近邻反例持续 0 误确认）。

#### P1-3：WP1.5 / WP1.6 细节问题与测试环境脆弱性

- **涉及文件**：
  - `zscope/reporting/issue_aggregation.py`（L181-L215）
  - `zscope/core/validation/review_checks.py`（L21-L33）
  - `tests/test_cpp_memory_review.py`（L70）、`tests/test_cpp_memory_families.py`（L40）、`tests/test_cpp_memory_certificates.py`（L47）
- **独立复现事实**：
  1. `_fold_wrapper_evidence()` 写死 `if len(group) != 2: continue`，且按 `source_sink_location_issue_key` 分桶要求 caller 与 wrapper 共享相同 `sink_location`：实测 2 caller + 1 wrapper 共 3 条告警时 `alias_count=0`；caller 锚定调用点（`log_a.c:12`）与 wrapper 锚定内部 sink（`log.c:8`）时 `alias_count=0`。
  2. `RULE_CONTRACT_REVISIONS` 漏登记 `clang_cfg_external_size_allocation_without_limit`：实测传入非法 `rule_revision=999` 仍返回 `status=supported` 签发反证收据，绕过规则契约版本门禁。
  3. 3 个新增测试直接用 `shutil.which("clang")` / `shutil.which("clang++")` 无 `clang-18` / `/usr/lib/llvm-18/bin` 回退，在默认 WSL `PATH` 下直接 `TypeError` 崩溃（3/9 失败）。
- **修复与验收标准**：
  1. `_fold_wrapper_evidence()` 支持多调用方折叠（`len(group) >= 2`）以及按直接调用边 + 相同 `build_context_id` + 同缺陷族归并不同锚点行的 wrapper finding，并保留跨 build / 非直接调用边不误合并的反例。
  2. 将 `clang_cfg_external_size_allocation_without_limit` 补入 `RULE_CONTRACT_REVISIONS`（绑定当前合法 revision 集合），新增非法 revision 拒签测试。
  3. 修复新增测试的编译器发现逻辑（优先 `clang`/`clang-18`/`/usr/lib/llvm-18/bin/clang`，缺失时 `pytest.skip` 而非 `TypeError`）。

---

## 4. 第 2 轮复验准入要求

开发方整改完成后，请更新 [task1_cpp_memory_resource_selftest.md](task1_cpp_memory_resource_selftest.md) 并逐项回传：

1. 重建后的 `zscope-clang-indexer` 实际构建命令、版本输出与 SHA-256；
2. 上述 **P0-1 ~ P0-6** 与 **P1-1 ~ P1-3** 的逐项修改文件清单及对应真实工具链自测结果（重点包含：真实 `ReadCodeTool` 假设消解/外部源/解锁点测试、真实 `saber -dfree` 正反例、2-TU ASan/UBSan 动态复现测试、强转/自定义契约/C++ `new`/降级路径测试、7 条 matcher 与 `_guarded()` 安全习惯写法反例）；
3. 默认 WSL `PATH` 下 `pytest`、`compileall`、`mypy zscope` 的原始通过/失败/跳过计数（仍严禁运行完整 Range Benchmark）。

待第 2 轮代码与 WSL 确定性复验全部清零后，再由验收方在提供受控 LLM 凭据环境下完成小规模构造用例（≤5 个）大模型端到端验收并签发最终结论。
