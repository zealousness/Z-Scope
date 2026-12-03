# 任务书 1 独立验收结论与整改派发清单（第 3 轮）

- **日期**：2026-12-02
- **验收依据**：[任务书 1](../plans/task1_cpp_memory_resource_enhancement.md)、[第 2 轮独立验收结论](task1_cpp_memory_resource_acceptance_r2.md)
- **被验收回执**：[开发自测回执](task1_cpp_memory_resource_selftest.md)
- **验收执行环境**：WSL Ubuntu Linux 非登录 Shell 默认 `PATH`（`/usr/bin/clang-18` 可用、无无后缀 `clang`；虚拟环境 `~/.venvs/zscope-audit-fixes-20261104`，Python 3.13.15，Clang 18.1.3，SVF Saber；未设置 `ZSCOPE_ENABLE_CLANG_TOOLING`）
- **范围声明**：严格遵守任务书边界，**未执行完整 Range Benchmark**。
- **本轮结论**：**不通过（P1-4、P2-1、P2-2 及首轮全部静态/原生/V0/V3/Saber 整改项已 100% 独立复验闭环；当前唯一剩余阻断项为连续三轮未交付的 P0-6 / WP4.2 动态复现）**

---

## 1. 第 3 轮独立复核总览

### 1.1 WSL 独立构建与基线验证（默认非登录 `PATH`）

| 验证项 | 独立复核结果 | 原始证据 |
|---|---|---|
| 原生索引器一致性 | **通过** | 本轮未改动 `native/clang-indexer/`；既有独立重编译产物与回执 SHA-256 一致（`9c1b9876e49dd5a50ad8419ab6289728b1c878ee0c2306b3c532bae7585f7af8`） |
| 红线与受保护文件检查 | **通过** | 新增代码 0 处 `except Exception` / `pass` / Range 硬编码 / `-uaf` / TODO；`zscope/agents/*/AGENT.md`、`ground_truth.json`、`qualification_registry.yaml` 未修改；`task1_cpp_memory_resource_selftest.md` 为 UTF-8 无 BOM + LF |
| `RULE_CONTRACT_REVISIONS` 同步 | **通过** | 全部 12 项规则修订号与 `builtin_catalog.yaml` 100% 匹配（含更新后的 `clang_cfg_acquire_without_release_on_exit: 16`、`clang_cfg_external_size_allocation_without_limit: 12`） |
| `compileall` & `mypy zscope` | **通过** | `python -m compileall -f -q zscope tests` 通过；`mypy zscope`：`Success: no issues found in 398 source files` |
| 19 个核心与受影响测试集（默认非登录 `PATH`） | **通过** | **732 passed, 0 failed, 0 skipped in 223.98s**（含新增 `tests/test_cpp_memory_reproduction.py` 与 `tests/test_config_v3.py`） |

### 1.2 历史整改项全量闭环状态

| 编号 | 事项 | 本轮状态 | 独立反例穿透证据 |
|---|---|---|---|
| **P0-1** | WP4.3 真实 `ReadCodeTool` 假设消解 | **已闭环** | 真实 `ReadCodeTool` + `CodeIndex` 下纯源码行/编号行均通过回放；伪造行/伪造凭据/残留第 2 条假设均阻断 |
| **P0-2** | WP1.2 配额外部源 & WP1.1 解锁点 | **已闭环** | `standalone_read`、`assigned_read`、`cast_read`、`!fgets`、`&& read`、`\|\| read` 全为 `True`，跨行原型为 `False`；解锁点相对/绝对路径均通过，异目录同名文件拒绝 |
| **P0-3** | WP3.3 Saber `-dfree` + `source_func` | **已闭环** | 真实 `saber -dfree` 正反例、4 类拼写变体、`KnowledgeDB` 精确 `source_func` 补齐均通过 |
| **P0-4** | WP2.2 7 条默认 Matcher 误报止血 | **已闭环** | 5 个安全 C 习惯写法 + 受限读入全部 `[]`，真实越界/未守卫读入仍检出 |
| **P0-5 & P1-4** | 显式强转 / 自定义契约 / C++ `new` / 降级 / 去重 | **已闭环** | `custom_if_else_safe` 为 `[]`（误报已清零）；`custom_double_free`、`custom_uaf`、`custom_null_deref` 及 C++ `new_uaf`、`new_double_delete`、`new_branch_leak` 均仅产 1 条精准原生候选（重复候选已清零）；`new_branch_safe` 为 `[]`；无 `program_facts` 降级路径保留；另连带修复了同行双对象重复释放去重键丢失问题 |
| **P1-1** | WP3.2 `_guarded()` 守卫范围蕴含与双侧比较 | **已闭环** | 6 个安全守卫反例全 `[]`，不安全边界仍检出 |
| **P1-2** | WP4.1 V0 Confirm 死代码漏洞 + `sizeof`/判空覆盖 | **已闭环** | 死代码 `return; memcpy` 为 `[]`；常量 `sizeof`/强转 `malloc`/`if (!p) return;` 均正常签发 V0 Confirm；VLA/副作用 `sizeof` 与已释放路径不误确认 |
| **P1-3** | Wrapper 多调用方折叠 + Revision 门禁 + 默认 `PATH` | **已闭环** | 3 项异汇折叠正常；`external_size` 非法修订拒签；默认非登录 `PATH` 0 失败 0 跳过 |
| **P2-1** | `ReadCodeTool` 可选 `build_context_id: null` | **已闭环** | 独立探针实测显式传 `build_context_id=None` 返回 `success: True, err: None` |
| **P2-2** | `has_external_input_call` 支持 `!`/`&&`/`\|\|` | **已闭环** | 独立探针实测 `!fgets(...)`、`fd >= 0 && read(...)`、`fd < 0 \|\| read(...)` 均为 `True`，跨行原型 `False` |
| **P0-6** | **WP4.2 受控动态复现（UBSan 执行 + 多 TU 链接 + `scan.reproduction: auto`）** | **未完成（唯一阻断项）** | 仅修正了 `parse_ubsan_diagnostics`（区分 `unsigned integer overflow`、拒零行列）并新增了 2 个固定正常程序的对照单测；WP4.2 全部核心架构接线与复现验证仍未交付 |

---

## 2. 唯一剩余阻断项（P0-6 / WP4.2）派发清单

> **边界澄清（请开发方严格按此理解，避免误判为攻击性利用）**：
> WP4.2 属于 Z-SCOPE 既有静态分析验证流水线中**纯防御性的本地 Sanitizer 验证模块**（仓库已有 [dynamic_reproduction.py](../../zscope/core/validation/dynamic_reproduction.py)、[reproduction_planner.py](../../zscope/core/validation/reproduction_planner.py) 及 [test_dynamic_reproduction_execution.py](../../tests/test_dynamic_reproduction_execution.py)），**不针对任何外部真实软件、不构造任何网络/权限/内存利用 payload、不改写业务源码**，仅在本地隔离临时目录对小型自包含教学测试夹具执行标准编译器 `-fsanitize=address` / `-fsanitize=undefined` 诊断，用于验证 Z-SCOPE 对已声明构建与链接记录的隔离编译、诊断解析、配置开关和 fail-closed 门禁。

### P0-6：补齐 WP4.2 架构接线与隔离 Sanitizer 验证

- **涉及文件**：
  - `zscope/core/validation/dynamic_reproduction.py`
  - `zscope/core/validation/reproduction_planner.py`
  - `zscope/config/v3.py`（及对应 `config.py` / `support.py`）
  - `zscope/core/validation/runner.py`（仅接通配置开关到既有动态复现调度入口，按需对未决高危内存候选触发）
  - `tests/test_cpp_memory_reproduction.py`、`tests/test_config_v3.py`、`tests/test_reproduction_planner.py`
- **本轮必须落地的 4 项硬交付**：
  1. **UBSan 接入既有 Sanitizer 框架**（`dynamic_reproduction.py`）：
     - 在 `SANITIZER_FAMILY_TOKENS`、`parse_sanitizer_report()` 及命令构建链路中正式支持 `ubsan` provider（`-fsanitize=undefined,bounds,signed-integer-overflow,null,alignment -fno-sanitize-recover=all`），统一产出结构化 `SanitizerFinding`（映射 `CWE-190`/`CWE-476`/`CWE-704`/`CWE-125`/`CWE-787`），不再停留在孤立的 `parse_ubsan_diagnostics` 辅助函数。
  2. **多 TU 真实链接复现计划**（`reproduction_planner.py`）：
     - 扩展 `SessionReproductionPlanner.plan()`，消费当前有效 `zscope-link-record` 的全部成员 TU（逐项核验 `receipt_status == "current"` 与成员构建身份一致），在会话隔离临时目录编译并链接多 TU Sanitizer 目标，严禁向业务项目目录写入任何 `.o`/可执行文件。
     - 显式实现并验证 fail-closed 拒绝：缺失链接记录、成员源码变更/陈旧、链接记录与候选构建冲突时拒绝生成执行计划。
  3. **`scan.reproduction: auto` 配置接线**（`zscope/config/v3.py` 与调度入口）：
     - 将 `scan.reproduction` 从 `DECLARED_ONLY` 升级为正式生效配置（支持 `off` / `auto`，缺省严格保持关闭；非法值在配置加载期直接报校验错误）。
     - `scan.reproduction: auto` 映射启用 `dynamic_reproduction_mode`，仅对 V1/V3 未决的高危内存/整数候选尝试调度；未复现或执行失败仅保持 `needs_review`，**永不签发安全反证**。
  4. **WSL 真实 2-TU 验证用例**（`tests/test_cpp_memory_reproduction.py`）：
     - 使用 `SessionReproductionPlanner` + 真实 `zscope-link-record` + 真实执行链路，验证：
       - 2-TU 正常程序（ASan + UBSan）退出码 0、0 诊断、项目目录无残留产物；
       - 2-TU 含明确本地边界/溢出缺陷的小型自包含 C 夹具经 ASan / UBSan 产出对应结构化 `SanitizerFinding` 并映射到正确 CWE，修复版 0 误报；
       - 陈旧源码、缺失链接记录、冲突链接记录全部 fail-closed 拒签；
       - `scan.reproduction` 默认关闭 vs `auto` 开启的配置加载与未复现不作安全反证断言。

> **给需求方的备选决策提示**：P0-6 已连续三轮因开发方回避执行“主动触发 Sanitizer 诊断”的用例而未交付；除 WP4.2 外，任务书 1 的 **WP1、WP2、WP3、WP4.1、WP4.3 已全部通过独立复验闭环**。若下轮 `gpt-6.2-astra` 仍受限于其模型策略不愿编写触发 Sanitizer 报错的测试夹具，可由其先完成 P0-6 的第 1～3 项生产代码与正常/fail-closed 单测，或由需求方确认将 WP4.2 拆分单列/改由其他执行方接手。

---

## 3. 第 4 轮复验准入要求

完成 P0-6 后，请在 [task1_cpp_memory_resource_selftest.md](task1_cpp_memory_resource_selftest.md) 顶部追加本轮整改记录，回传：

1. P0-6 修改文件清单与 `scan.reproduction` 生效状态说明；
2. WSL 默认非登录 `PATH` 下 `tests/test_cpp_memory_reproduction.py`、`tests/test_dynamic_reproduction*.py`、`tests/test_reproduction_*.py`、`tests/test_config_v3.py`、`compileall`、`mypy zscope` 的原始执行计数（仍严禁运行完整 Range Benchmark）。
