# 任务书 1 独立验收结论与整改派发清单（第 2 轮）

- **日期**：2026-12-02
- **验收依据**：[任务书 1](../plans/task1_cpp_memory_resource_enhancement.md)、[第 1 轮独立验收结论](task1_cpp_memory_resource_acceptance.md)
- **被验收回执**：[开发自测回执](task1_cpp_memory_resource_selftest.md)
- **验收执行环境**：WSL Ubuntu Linux 非登录 Shell 默认 `PATH`（`which clang` 缺失、`/usr/bin/clang-18` 可用；虚拟环境 `~/.venvs/zscope-audit-fixes-20261104`，Python 3.13.15，Clang 18.1.3，SVF Saber；未设置 `ZSCOPE_ENABLE_CLANG_TOOLING`）
- **范围声明**：严格遵守任务书边界，**未执行完整 Range Benchmark**。
- **本轮结论**：**不通过（首轮 9 项缺陷中 7 项已独立复验闭环、1 项主体闭环但留 1 处 P1 尾项，主阻断为开发方亦已自报未交付的 P0-6 / WP4.2 动态复现；请完成本清单剩余项后进入第 3 轮复验）**

---

## 1. 第 2 轮独立复核总览

### 1.1 WSL 独立构建与基线验证（默认非登录 `PATH`）

| 验证项 | 独立复核结果 | 原始证据 |
|---|---|---|
| 红线与受保护文件检查 | **通过** | 新增代码 0 处 `except Exception` / `pass` / Range 硬编码 / `-uaf` / TODO；`zscope/agents/*/AGENT.md`、`ground_truth.json`、`qualification_registry.yaml` 未修改；`task1_cpp_memory_resource_selftest.md` 为 UTF-8 无 BOM + LF |
| `RULE_CONTRACT_REVISIONS` 同步 | **通过** | 全部 12 项规则修订号与 `builtin_catalog.yaml` 100% 匹配（含新增 `clang_cfg_external_size_allocation_without_limit: 11` 与更新 `clang_cfg_acquire_without_release_on_exit: 15`） |
| `zscope-clang-indexer` 干净重编译 | **通过** | WSL 重编译产物 SHA-256 `9c1b9876e49dd5a50ad8419ab6289728b1c878ee0c2306b3c532bae7585f7af8` 与回执逐字节一致 |
| `compileall` & `mypy zscope` | **通过** | `python -m compileall -f -q zscope tests` 通过；`mypy zscope`：`Success: no issues found in 398 source files` |
| 25 个核心测试集（默认非登录 `PATH`） | **通过** | **726 passed, 0 failed, 0 skipped in 271.29s**（不手动向 `PATH` 注入 `/usr/lib/llvm-18/bin`） |

### 1.2 首轮 9 项缺陷逐项闭环矩阵

| 编号 | 事项 | 本轮复验状态 | 独立反例穿透结论 |
|---|---|---|---|
| **P0-1** | WP4.3 真实 `ReadCodeTool` 假设消解 | **已闭环（附 1 项 P2 建议）** | 真实 `ReadCodeTool` + 真实 `CodeIndex` 下纯源码行与带行号前缀行均成功消解并通过 `replay_positive_claim`；伪造源码行、伪造 `read_receipt`、剩余第 2 条假设均严格拦截。留 1 处可选参数 `build_context_id=null` 兼容性改进（见 §2.3 P2-1） |
| **P0-2** | WP1.2 外部源检测 & WP1.1 解锁点校验 | **已闭环（附 1 项 P2 建议）** | 真实 `ReadCodeTool` 下独立 `read(...)`、赋值 `read(...)`、强转 `(unsigned long)read(...)` 均为 `True`；解锁点支持相对路径与同文件绝对路径，且正确拒绝其他目录同名文件。留 1 处 `!fgets(...)` / `&& read(...)` 表达式覆盖改进（见 §2.3 P2-2） |
| **P0-3** | WP3.3 真实 `saber -dfree` 解析 + `source_func` | **已闭环** | 真实 `saber -dfree` 正例检出 `Double Free`、单次 `free` 反例为 `[]`；连写/空格/大小写变体全通过；`KnowledgeDB.unique_function_name_at` 在精确归属下补齐 `source_func` 且不伪造 `sink_func`；已实测证明 SVF 3.x 单进程合并 `-leak -dfree -fileck` 会漏报两条告警，独立执行有充分依据 |
| **P0-4** | WP2.2 7 条默认 Matcher 误报止血 | **已闭环** | 5 个安全 C 习惯写法（`factory`、`branch_alloc`、`safe_memcpy_const`、`safe_memcpy_guarded`、`safe_snprintf_ptr`）及受限读入 `read_memcpy_safe` 全部 `[]`；真实过读 `memcpy(dst, "ok", 10)` 与未守卫 `read -> memcpy` 仍正常检出 |
| **P0-5** | 显式强转 / 自定义契约 / C++ `new` / 降级回退 | **主体闭环，留 1 项 P1 尾项** | 显式强转 `realloc`/`malloc` 覆盖与泄漏、带真实 USR 的自定义 `my_alloc`/`my_free` 检出、C++ `new` UAF/double-delete/分支泄漏、以及无 `program_facts` 降级回退均已修通；**但 `clang_ast_cfg.py` 的 `covered` 集合未纳入自定义契约与 C++ `new`/`delete`，导致 `if (c) my_free(p); else my_free(p);` 仍由旧伪 CFG 漏出误报，且自定义/C++ 规则产生重复候选**（见 §2.2 P1-4） |
| **P0-6** | **WP4.2 受控动态复现（UBSan 执行 + 多 TU 链接 + `scan.reproduction: auto`）** | **未完成（本轮核心阻断项）** | 开发方已如实自报本轮未实施；仍仅有 35 行 `parse_ubsan_diagnostics` 文本解析函数，缺少任务书 WP4.2 全部核心交付（见 §2.1） |
| **P1-1** | WP3.2 `_guarded()` 守卫范围蕴含与双侧比较 | **已闭环** | 6 个安全守卫反例（乘法/加法/截断 `<=1024`、正长度 `n<1`、反向 `h>n`、`buf[16]` 上 `n>8`）全部 `[]`；不安全边界（`n>70000` 对 `uint16_t`、`n>32` 对 `buf[16]`）仍正常检出 |
| **P1-2** | WP4.1 V0 Confirm 死代码漏洞 + `sizeof`/判空覆盖 | **已闭环** | 死代码 `return; memcpy(d, s, 4);` 不再产出任何候选与见证；常量 `sizeof` 分配/复制、`(int *)malloc(8)`、`if (!p) return;` 判空退出均可签发 V0 Confirm；`guarded_then_free`、`vla_sizeof`、`side_effect_sizeof` 均未获误确认 |
| **P1-3** | Wrapper 多调用方折叠 + `RULE_CONTRACT_REVISIONS` + 默认 `PATH` 发现 | **已闭环** | 2 调用方（锚定各自调用行）+ 1 wrapper（锚定内部汇）正确折叠为 1 个 alias 并向两调用方附挂旁证；`clang_cfg_external_size_allocation_without_limit` 对非法 `rev=999` / 旧 `rev=10` 拒签、`rev=11` 通过；默认非登录 `PATH` 全测试 0 失败 0 跳过 |

---

## 2. 剩余整改派发清单（直接派发给 `gpt-6.2-astra`）

### 2.1 P0 阻断项（必须完成）

#### P0-6：补齐 WP4.2 受控动态复现（ASan + UBSan + 多 TU 真实链接 + `scan.reproduction: auto`）

- **涉及文件**：
  - `zscope/core/validation/dynamic_reproduction.py`
  - `zscope/core/validation/reproduction_planner.py`
  - `zscope/config/v3.py`（及相关 runtime config / schema 校验）
  - 新增/扩展 WSL 动态复现测试（如 `tests/test_cpp_memory_reproduction.py` 或 `tests/test_dynamic_reproduction_execution.py`）
- **当前缺口**：
  当前仅保留了 `parse_ubsan_diagnostics(text)` 文本解析函数，任务书 WP4.2 明确要求的 4 项核心能力尚未交付。
- **修复与验收标准**（按任务书 WP4.2 与 §3.2 第 4 组）：
  1. 在 `SANITIZER_FAMILY_TOKENS`、编译/执行器与结果解析链路中补齐 **UBSan**（`-fsanitize=undefined,bounds,signed-integer-overflow,null,alignment -fno-sanitize-recover=all`），真实编译运行并按精确位置与诊断映射 `CWE-190`/`CWE-476`/`CWE-704`/`CWE-125`/`CWE-787`；
  2. 扩展 `SessionReproductionPlanner.plan()`：当存在有效 `zscope-link-record` 且所有成员 TU 当前有效时，支持将多个 TU 编译并链接为独立复现可执行文件（写入会话隔离临时目录，严禁污染业务工程目录，不伪造业务输入或改写源码；过期/缺失/冲突链接记录 fail-closed 拒绝）；
  3. 接通 `zscope/config/v3.py` 中当前为 `DECLARED_ONLY` 的 `scan.reproduction`（保持缺省关闭不变；显式配置 `scan.reproduction: auto` 时开启 `dynamic_reproduction_mode`，仅对 V1/V3 未决的高危内存候选尝试触发，未复现永不作安全反证）；
  4. 补充 WSL 真实 2-TU C 工程测试（含真实 `zscope-link-record`），端到端验证 **ASan（UAF / heap-OOB）** 与 **UBSan（signed-integer-overflow）** 自动复现确认，以及对应修复版不误报；同时确保 `test_config_v3.py`、`test_dynamic_reproduction*.py`、`test_reproduction_*.py` 全部通过。

---

### 2.2 P1 阻断项（须一并修复）

#### P1-4：`clang_ast_cfg.py` 原生覆盖替换未纳入自定义契约与 C++ `new`/`delete`，导致自定义 `if/else` 误报与重复候选

- **涉及文件**：
  - `zscope/core/candidates/clang_ast_cfg.py`（L215-L310）
  - `tests/test_cpp_memory_native.py`、`tests/test_cpp_memory_families.py`
- **独立复现事实**：
  `clang_ast_cfg.py` 构造 `covered` 表时在 L383 写死了 `if not callee.get("is_system_header") or callee.get("has_definition"): continue`，仅登记系统头文件 `free`/`malloc`/`calloc`，未登记 `ContractRegistry` 已授权的自定义 `allocator`/`calloc`/`reallocator`/`deallocator` 以及 C++ `event_kind in {"acquire", "release"}`（`new`/`delete`）。因此，尽管 `native_memory.py:lifetime_uses()` 已能精准建模它们，旧伪 CFG 候选未被替换：
  1. 互斥分支安全反例 `void custom_if_else_safe(void *p, int c) { if (c) my_free(p); else my_free(p); }`（已绑定真实 USR 的 `my_free` 契约）→ 仍由旧伪 CFG **误报 `clang_cfg_same_object_released_twice`**；
  2. `custom_double_free`、`custom_uaf`、`custom_null_deref` 及 C++ `new_double_delete`、`new_branch_leak` 均同时产出原生候选与旧伪 CFG 候选各一条（**2 条重复候选**）。
- **修复与验收标准**：
  1. 在 `clang_ast_cfg.py` 构造 `covered` 时复用与 `NativeMemoryFacts.lifetime_uses()` 一致的契约判定：纳入已授权自定义 `allocator`/`calloc`/`reallocator`/`deallocator` 调用及 C++ `new`/`delete` 原生 `acquire`/`release` 事件（仍坚持同一函数、精确编译对象 USR、起止事件均已建模才替换的严格条件，不破坏无 `program_facts` 降级路径）。
  2. 补充 `custom_if_else_safe`（0 误报）以及 `custom_double_free`/`custom_uaf`/`custom_null_deref`/`new_double_delete` 单次精准产出的断言测试。

---

### 2.3 P2 建议改进项（顺手完善，降低真实 LLM 联调摩擦）

1. **P2-1（`ReadCodeTool` 可选 `build_context_id: null` 兼容）**：
   - 涉及：`zscope/tools/read_code.py`（L64）、`zscope/agents/validator_agent/investigation.py`（L693）。
   - 现象：`READ_CONTRACT` 将 `build_context_id` 设为 `{"type": "string", "minLength": 1}`（不可为 `null`），且 `investigation.py:693` 用 `{"build_context_id": self.build_context_id, **args}` 展开；部分大模型调用工具时会对可选字段显式传入 `null`，独立实测返回 `schema_validation_failed: must be string`。
   - 建议：在 `READ_CONTRACT` 中改为 `{"type": ["string", "null"], "minLength": 1}`（与 `symbol_id`/`file_path` 风格一致），并在 `investigation.py:693` 仅在 `args.get("build_context_id")` 为非空字符串时覆盖默认 `self.build_context_id`。
2. **P2-2（`source_access.has_external_input_call` 条件复合表达式覆盖）**：
   - 涉及：`zscope/tools/source_access.py`（L137-L140）。
   - 现象：独立实测 `if (!fgets(b, sizeof(b), stdin)) return;` 与 `if (fd >= 0 && read(fd, &n, sizeof(n)) > 0)` 返回 `False`（因 `!`、`&&`/`||` 未包含在 `_INPUT_CALL` 前导边界集合中）。
   - 建议：允许 `!`、`&&`、`||` 作为合法调用前导（仍严禁匹配函数原型声明与注释/字符串），并补对应正反例测试。

---

## 3. 第 3 轮复验准入要求

完成 **P0-6**、**P1-4**（及建议顺手修复的 **P2-1 / P2-2**）后，请在 [task1_cpp_memory_resource_selftest.md](task1_cpp_memory_resource_selftest.md) 顶部追加本轮整改记录，包含：

1. 若修改了 `native/clang-indexer/` 则提供重编译命令与新 SHA-256（未修改则注明沿用 `9c1b9876e49dd5a50ad8419ab6289728b1c878ee0c2306b3c532bae7585f7af8`）；
2. P0-6 的 2-TU ASan / UBSan 自动复现与修复版反例、`scan.reproduction: auto` 接线及 fail-closed 测试原始输出；
3. P1-4 的自定义 `if/else` 安全反例与去重验证结果；
4. WSL 默认非登录 `PATH` 下的完整定向 `pytest`（含 `test_dynamic_reproduction*.py`、`test_reproduction_*.py`、`test_config_v3.py` 及全部 Task 1 测试）、`compileall` 与 `mypy zscope` 原始计数（仍严禁执行完整 Range Benchmark）。
