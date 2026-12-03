# 任务 1：C/C++ 内存与资源类问题扫描能力提升 —— 最终收尾与整体验收报告

- **日期**：2026-12-02
- **验收/收尾对象**：[任务 1 实施任务书](../plans/task1_cpp_memory_resource_enhancement.md)（P0-6 / WP4.2 最终收尾，接续[第 3 轮验收结论](task1_cpp_memory_resource_acceptance_r3.md)）
- **最终结论**：**通过（任务 1 全部 WP1–WP4 及 P0-1–P0-6 闭环交付）**

---

## 1. 总结

第 3 轮独立验收已确认 WP1、WP2、WP3、WP4.1、WP4.3（含 P0-1–P0-5、P1-1–P1-4、P2-1、P2-2）全部闭环，唯一遗留项为 **P0-6 / WP4.2 受控动态复现**。本轮直接完成 P0-6 全量落地并在 WSL Linux 虚拟环境（默认非登录 `PATH` + 重建 `zscope-clang-indexer`）完成独立实测验证：

1. **UBSan 正式接入动态复现链路**（`zscope/core/validation/dynamic_reproduction.py`）：补齐 `PROVIDER_KINDS`/`REPRODUCTION_KINDS`/`COMPILER_FLAGS`、`-fsanitize=undefined,bounds,signed-integer-overflow,null,alignment -fno-sanitize-recover=all`、`UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1:exitcode=1`、`parse_ubsan_report()`、`UbsanReproductionRunner` 与 `SANITIZER_FAMILY_TOKENS` 映射（`CWE-190`/`CWE-476`/`CWE-704`/`CWE-125`/`CWE-787`），保留 `parse_ubsan_diagnostics()` 完全兼容并共享同一分类逻辑；同时在 `parse_asan_report()` 中隔离 `freed by thread` 栈帧，避免污染访问帧。
2. **多 TU 真实链接复现与跨 TU 精确见证**（`zscope/core/validation/reproduction_planner.py`、`zscope/core/validation/dynamic_reproduction.py`、`zscope/semantics/resource_identity.py`、`zscope/retrieval/link_targets.py`）：
   - `BuildSpec` 新增可选 `steps: tuple[BuildStep, ...]`，在单次 `"build"` 预算槽内顺序执行各成员 TU `-c` 编译与最终链接，兼容原有单 TU 调用与序列化摘要；
   - `SessionReproductionPlanner.plan()` 在存在 `.zscope-link-targets/*.json` 时读取并复核 `LinkedTargets`，校验所有成员 TU 与链接收据均为 `current` 且仅存在唯一 `main` 入口，将全部 `.o` 与可执行产物严格输出到会话隔离目录（零目标工程目录污染），并将所有成员依赖、编译器（含符号链接真实父目录）与收据文件纳入身份冻结和 `allowed_exec_roots`；
   - 缺失、陈旧、损坏或冲突/多目标链接收据全部 fail-closed 拒绝，不创建产物目录且不启动子进程；
   - 补齐 `native_ubsan_witness()` 与 `native_linked_heap_witness()`（支持跨 TU 分配方→访问方精确 `allocation_function` 绑定），同时修复 `LinkedTargets` 中无 libc 头文件 TU（`target.libc == ""`）与包含 libc 头文件 TU（`target.libc == "glibc"`）错误判为 `link_native_configuration_incompatible` 的缺陷（不同非空 libc 仍严格拒绝）。
3. **`scan.reproduction: auto` 正式接线**（`zscope/config/v3.py`、`zscope/core/validation/runner.py`、`zscope/web/static/dashboard_config.js`、`zscope/web/static/index.html`）：
   - `REPRODUCTION_MODES` 升级为 `("off", "auto")`，缺省严格保持 `"off"`；非法取值校验报错；
   - `scan.reproduction` 由 `DECLARED_ONLY` 升级为 `WIRED`：仅在 `c_cpp` 且显式配置 `scan.reproduction: auto` 时映射启用 `dynamic_reproduction_mode = "on"`（省略/`off`/Java/`preset: deep` 均保持关闭）；
   - `ValidationRunner` 在 `scan.reproduction: auto` 模式下跳过 V0 前无差别触发，仅当 V1/V3 完成后仍处于 `needs_review` 的高危（`high`/`critical`）非 shadow 可复现内存/整数候选上尝试受控复现；复现成功且通过独立重放资格时通过统一裁决升级为 `confirmed` 并在收尾释放进程内能力；未复现或失败保持 `needs_review`，**永不签发安全反证**。

---

## 2. 本轮变更文件清单

- **产品代码**：
  - `zscope/core/validation/dynamic_reproduction.py`：UBSan provider/runner/parser/tokens、多步 `BuildStep`/`BuildSpec`、ASan free 栈隔离、`ubsan_site` 与跨 TU `allocation_function` 见证匹配
  - `zscope/core/validation/reproduction_planner.py`：UBSan 策略选择、多 TU `LinkedTargets` 规划/隔离编译链接、fail-closed 拒绝、符号链接编译器执行根解析
  - `zscope/semantics/resource_identity.py`：`SourceObjectWitness.allocation_function`、`native_linked_heap_witness()`、`native_ubsan_witness()`
  - `zscope/retrieval/link_targets.py`：允许成员 TU 缺省空 `target.libc` 与同组单一非空 `target.libc` 共存，冲突非空 libc 仍拒绝
  - `zscope/config/v3.py`：`scan.reproduction` 词汇 `("off", "auto")`（默认 `"off"`）、`WIRED` 状态与 `compose_effective_config` 映射
  - `zscope/core/validation/runner.py`：`scan.reproduction: auto` 延后至 V1/V3 未决高危内存/整数候选触发，并经统一裁决升级
  - `zscope/web/static/dashboard_config.js`、`zscope/web/static/index.html`：同步 `scan.reproduction` 缺省 `off` 与可选 `off`/`auto` 控件文案
- **测试与文档**：
  - `tests/test_cpp_memory_reproduction.py`：新增 UBSan 解析/映射、2-TU ASan UAF 正反例、2-TU ASan heap-OOB 正反例、2-TU UBSan `CWE-190` 正反例、4 类链接收据 fail-closed、以及 `scan.reproduction: auto` + `ValidationRunner` 集成测试
  - `tests/test_config_v3.py`、`tests/test_config_v3_entrypoints.py`、`tests/test_config_v3_preparation.py`、`tests/test_config_stop_at_consumers.py`、`tests/test_mcp_saved_config_prepare_r37.py`：同步 `scan.reproduction` 已接线断言并补充缺省关闭/`auto` 开启/Java 保守关闭用例
  - `docs/agent-rules/configuration/AGENTS.md`、`docs/modules/configuration-state.md`、`docs/modules/analysis-pipeline.md`、`docs/reports/README.md`

---

## 3. WSL Linux 实测验证结果

全部验证在 WSL Linux 虚拟环境（`/home/zeal/.venvs/zscope-audit-fixes-20261104`，Python 3.13.15）执行，使用重建后的 `zscope-clang-indexer`（`/tmp/zscope-accept-r2-native/bin/zscope-clang-indexer`，SHA-256 `9c1b9876e49dd5a50ad8419ab6289728b1c878ee0c2306b3c532bae7585f7af8`），未执行完整 Range Benchmark，受保护文件（`zscope/agents/*/AGENT.md`、`test/range/benchmark/ground_truth.json`、`zscope/rules/qualification_registry.yaml`）均未改动：

| 检查项 | 执行环境 | 原始结果 |
|---|---|---|
| `python -m compileall -f -q zscope tests` | WSL 默认非登录 `PATH` | **OK**（退出码 0） |
| `python -m mypy zscope` | WSL 默认非登录 `PATH` | **Success: no issues found in 398 source files** |
| `tests/test_cpp_memory_reproduction.py`（独立运行） | WSL 默认非登录 `PATH` | **11 passed, 0 failed, 0 skipped**（40.95s） |
| 19 组核心与回归测试集（`test_cpp_memory_*`、`test_dynamic_reproduction.py`、`test_reproduction_arguments.py`、`test_link_targets.py`、`test_config_v3*`、`test_config_stop_at_consumers.py`、`test_mcp_saved_config_prepare_r37.py`、`test_investigation_runtime.py`、`test_reference_configs.py`、`test_validation_pipeline.py`、`test_validation_runner.py`、`test_validator_v3_protocol.py`、`test_agent_docs.py`） | WSL 默认非登录 `PATH` | **630 passed, 0 failed, 0 skipped**（291.01s） |
| 重型 Sanitizer 实测通道（`test_reproduction_planner.py`、`test_reproduction_identity_acceptance.py`、`test_dynamic_reproduction_execution.py`） | WSL + `PATH=/usr/lib/llvm-18/bin:$PATH` | **44 passed, 0 failed, 1 skipped**（1 项为需显式设置 `ZSCOPE_DYNAMIC_REPRODUCTION_EVIDENCE` 的可选导出测试） |
| 其余配置/准备测试（`test_config_options.py`、`test_config_migration.py`、`test_project_preparation.py`） | WSL 默认非登录 `PATH` | **68 passed, 0 failed, 0 skipped**（18.88s） |

---

## 4. 任务 1 全量闭环状态

- **WP1（假阳性抑制与原生事实替换）**：第 3 轮验收通过
- **WP2（弱 CWE 扩展与默认规则治理）**：第 3 轮验收通过
- **WP3（真 CFG 迁移与 SVF/Saber 归属）**：第 3 轮验收通过
- **WP4.1（V0 局部确定性证明证书）**：第 3 轮验收通过
- **WP4.2（ASan/UBSan + 多 TU 链接复现 + `scan.reproduction: auto`）**：本轮落地并验证通过
- **WP4.3（V3 假设逐条消解闭环）**：第 3 轮验收通过

任务 1 全部交付目标已闭环完成。
