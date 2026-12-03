# 任务书 2 独立验收结论与整改派发记录（第 1–2 轮）

- **日期**：2026-12-02
- **验收依据**：[任务书 2](../plans/task2_cpp_latency_accuracy_investigation.md)
- **被验收回执**：[开发自测回执](task2_cpp_latency_accuracy_selftest.md)
- **验收执行环境**：WSL Ubuntu Linux 虚拟环境（`~/.venvs/zscope-audit-fixes-20261104`）
- **当前状态（最终签发）**：**整体验收通过并正式结项**（第 2 轮已完成 `gpt-6.2-astra` 开发交付 WP-T2-1 ~ WP-T2-4 全部闭环复核；主审核 Agent 已完成真实模型受控小集 Exp-A ~ Exp-D 共 8 组 A/B 对照实验并出具最终策略拍板，详见 [任务书 2 受控小集真实模型 A/B 对照实验与最终签发报告](task2_cpp_latency_accuracy_ab_experiments.md)）
- **历史轮次**：第 1 轮（有条件退回整改，4 项 P1 + 3 项 P2）→ 第 2 轮（开发交付通过）→ **对照实验与最终签发（整体验收通过）**

---

## 第 2 轮独立复验结论（2026-12-02，通过）

### 逐项复核结果（P1-1 ~ P1-4 与 P2-1 ~ P2-3）

| 编号 | 复核源码落点 | WSL 独立复核事实 | 结论 |
|---|---|---|---|
| **P1-1** | `zscope/core/validation/runner.py`（L2996）、`zscope/reporting/assembler.py`（L520-L522）、`scripts/diagnose_scan_profile.py`（L164-L175） | 主路径统一写入 `validator_v3_stop_reason` 并投影到 `candidate_terminal_states`（含 `validator_v3_iterations_completed`、`validator_v3_error_kind`）；离线诊断兼容新终态字段与旧报告最后一条 `investigation_synthesis` 历史记录。`test_v3_stop_reasons_reach_terminal_only_and_historical_reports` 独立通过。 | **通过** |
| **P1-2** | `zscope/framework/llm_client.py`（L1462-L1464、L1517、L1973-L2006） | `model_max_tokens` 与 `clamped` 已收窄到单模型循环内，400 先记 `_record_attempt_failure` 再 `break` 切换备选模型且不触发退避。`test_400_falls_back_with_original_limit_and_records_each_attempt`（6 组参数组合）全过。 | **通过** |
| **P1-3** | `tests/test_scan_session_instances.py`（L436-L523）、`tests/test_hierarchical_discovery.py`（L711-L738） | `test_multifile_scan_profile_smoke` 独立复跑通过（`1 passed in 19.77s`，`SCAN_TERMINAL_RECORDS=12`，`provider_reported_tokens=720`，`conservation_passed=true`）；`test_parallel_layers_match_serial_and_cancel` 独立实测 `1.6514s / 0.4432s = 3.73x`（稳超 `> 3.0x` 且产物逐字节一致）。 | **通过** |
| **P1-4** | `zscope/orchestration/hierarchical_discovery.py`（L1000-L1073）、`docs/modules/execution-orchestration.md`（L266） | `function` / `feature` 层改为有界滑动窗口（`wait(..., FIRST_COMPLETED)`），阻塞取消时 `wait=False, cancel_futures=True` 提前返回且层末强制 `check_current(force=True)` 后按稳定 `unit["id"]` 发布。反例 `test_slow_leaf_does_not_delay_later_fast_leaves` 独立实测 `0.6213s -> 0.3325s`，7 个快叶子均先于慢叶子完成且结果逐字节一致；`test_cancellation_returns_while_a_leaf_request_is_blocked` 与 `test_invalidated_layer_does_not_publish_completed_leaves` 均通过。 | **通过** |
| **P2-1** | `zscope/common/scan_profile.py`（L14-L28、L103-L107）、`zscope/orchestration/scan_session.py`（L203、L911-L925）、`zscope/orchestration/parallel_analyzer.py`（L905、L1296） | 新增 `project_semantics_ready_s`、`instance_input_checks_s` 与仅计残余协调时间的 `entry_instance_orchestration_s`，`_run_batch` 统一走 `_ensure_code_index`。小工程独立复测 `unaccounted_gap_s` 从 **68.5%（5.133 / 7.493s）降至 0.53%（0.046 / 8.707s）**；确定性时钟单测 `test_instance_orchestration_only_counts_residual_wall_time` 通过。 | **通过** |
| **P2-2** | `zscope/core/validation/runner.py`（L220） | `investigation_error` 已加入 `_TRANSIENT_VALIDATOR_STOP_REASONS`，`initial` 与 `v2b_adjudication` 均覆盖禁缓存单测并通过。 | **通过** |
| **P2-3** | `tests/test_validation_runner.py`（L1268-L1349）、`zscope/orchestration/hierarchical_discovery.py`（L708、L1046-L1052）、`zscope/framework/llm_client.py`（L137-L143） | `closable_or_high_risk` 经 V1 `missing_fact_request` 升级 V3 单测通过；`cross_build_hits` 缓存刷新失败单计 `cache_refresh_unavailable` 单测通过；两类网关 `max_tokens` 上限文案正则单测通过。 | **通过** |

### 第 2 轮 WSL 独立复核原始数据

- **15 文件定向回归**：`441 passed, 6 skipped in 181.25s`（`0 failed`；6 项 skip 为 `test_report_json_io.py` 可选 `ijson` 流式读取用例）。
  - 含 `hierarchy serial=1.6514s parallel=0.4432s speedup=3.73x`、`slow-leaf serial/parallel seconds 0.6213 0.3325`。
- **多文件原生索引冒烟**（`test_multifile_scan_profile_smoke`）：`1 passed in 19.77s`，`SCAN_TERMINAL_RECORDS=12`，`scan_wall_seconds=8.7067s`，`unaccounted_gap_s=0.0462s`（0.53%），`provider_reported_tokens=720`，`estimated_failed_tokens=0`，`conservation_passed=true`。
- **编译与全项目类型检查**：定向 `compileall` 退出码 0；`python -m mypy zscope` 输出 `Success: no issues found in 398 source files`。
- **离线归档与红线检查**：`scripts/diagnose_scan_profile.py --report docs/reports/benchmarks/20261106-three-depth-review --format markdown` 准确还原 `1.48 / 1.25 / 0.99` 并行度、`123 / 125 / 216` 截断及 `TP 65/79/82`；`docs/reports/benchmarks/`、`test/range/benchmark/ground_truth.json` 与 `zscope/agents/*/AGENT.md` 均零修改；`tests/test_agent_docs.py` 通过。

### 交接与后续安排

- `gpt-6.2-astra` 在任务书 2 中的全部开发与定向自测交付（WP-T2-1 ~ WP-T2-4）**正式结项通过**，无需再返工。
- 受控小集真实大模型四组对照实验（Exp-A 并发 2 vs 8、Exp-B V1 thinking default vs disabled、Exp-C 分层发现串行 vs 并行、Exp-D V3 `all` vs `closable_or_high_risk`）已全部完成并签署最终结论，完整原始数据、归因分析与策略拍板见 [任务书 2 受控小集真实模型 A/B 对照实验与最终签发报告](task2_cpp_latency_accuracy_ab_experiments.md)。

---

## 第 1 轮历史验收记录（2026-12-02，已闭环）

- **第 1 轮验收结论**：有条件退回整改（以下 4 项 P1 与 3 项 P2 均已在第 2 轮闭环）。

## 1. 总体评价（第 1 轮）

本次交付整体红线纪律良好、核心骨架扎实：

- 未触碰 `docs/reports/benchmarks/`、`test/range/benchmark/ground_truth.json` 与 `zscope/agents/*/AGENT.md`；未发现为降耗时而跳过候选、截断队列、放松门禁或静默吞异常的有害实现。
- `execution.max_workers` 接线（`WIRED`）、`concurrency.hierarchical_workers` Schema 同步、`CompleteFactStore` 在真实 `#include <stdlib.h>` 下的 single-flight 与缓存复用、`scripts/diagnose_scan_profile.py` 只读还原 2026-11-06 归档数据、`mypy zscope` 与 `compileall` 均经 WSL 独立复核通过。
- 但逐行代码审查与 WSL 独立实测定位到 **4 项 P1 阻断缺陷**（2 处功能/回归 bug、2 处复跑失败单测、1 处 Deep 并行队头阻塞）以及 **3 项 P2 改进项**，需先完成整改再签发。

---

## 2. 整改派发清单（直接派发给 `gpt-6.2-astra`）

### 2.1 P1 阻断项（必须全部修复）

#### P1-1：`validator_v3_stop_reason` 传播链路断裂，离线诊断漏统计所有正常/代理捕获异常的 V3 停止原因

- **涉及文件**：
  - `zscope/agents/validator_agent/agent.py`（L770-L800）
  - `zscope/core/validation/runner.py`（L2958-L3007）
  - `zscope/reporting/assembler.py`（L443-L534）
  - `scripts/diagnose_scan_profile.py`（L164-L165）
- **独立复现事实**：
  - `ValidatorAgent._finish_investigation()` 在捕获异常（如 `OSError`）及正常完成/轮数耗尽/畸形输出时均返回 `AgentResponse(success=True, data={"stop_reason": ...})`。
  - `ValidationRunner._run_v3_targeted_investigation()` 仅在 `not response.success`（L2959）或非 v3 schema（L2976）分支写入 `item.raw_issue["validator_v3_stop_reason"]`，主路径漏写。
  - `ReportAssembler._candidate_terminal_states()` 仅投影 `validator_pass_history`，不投影 `validator_v3_stop_reason`。
  - `scripts/diagnose_scan_profile.py` 仅读取 `row.get("validator_v3_stop_reason")`。
  - WSL 探针实测传入 `OSError` 后：`revised["stop_reason"] == "investigation_error"`、`validator_pass_history` 有记录，但 `raw_issue.get("validator_v3_stop_reason") is None`，`candidate_profile()` 输出 `v3_stop_reasons = {}`。
- **修复与验收标准**：
  1. `runner.py` 在 `_run_v3_targeted_investigation()` 主路径统一写入 `item.raw_issue["validator_v3_stop_reason"] = str(revised.get("stop_reason") or "")`。
  2. `diagnose_scan_profile.py` 提取 V3 stop reason 时同时兼容 `row.get("validator_v3_stop_reason")` 与 `validator_pass_history` 中最后一条 `pass == "investigation_synthesis"` 的 `stop_reason`（确保历史报告与仅含 `candidate_terminal_states` 的报告均可准确统计）。
  3. 补充 `ValidationRunner._run_v3_targeted_investigation -> diagnose_scan_profile.candidate_profile` 端到端单测，分别验证 `decision_complete`、`investigation_exhausted`、`malformed_output` 与 `investigation_error` 四类分布均非空且精确计数。

#### P1-2：`LLMClient` 处理 HTTP 400 破坏多模型 fallback 并跳过失败轨迹记录

- **涉及文件**：
  - `zscope/framework/llm_client.py`（L1455，L1965-L1989）
- **独立复现事实**：
  - 配置 `models=["model-a", "model-b"]`，`model-a` 返回不可钳位的 `HTTP 400: max_tokens rejected` 时，L1989 直接 `raise RuntimeError("All models failed...")` 退出外层 `for model in self.models:` 循环，未尝试备选 `model-b`（实测 `seen_models = ['model-a']`），也未调用 `self._record_attempt_failure(...)`。
  - `clamped = False` 定义在模型循环外（L1455），且 L1975 直接覆写参数 `max_tokens = error.limit`，会将单个模型的钳位状态泄漏到后续备选模型。
- **修复与验收标准**：
  1. 将 `clamped` 与当前模型有效 `model_max_tokens` 作用域收窄到 `for model in self.models:` 单次模型迭代内，不污染备选模型。
  2. 收到不可钳位（或已钳位 1 次仍失败）的 HTTP 400 时，先记录 `self._record_attempt_failure(...)`，再 `break` 切换下一个备选模型；所有备选模型耗尽后由外层统一抛出 `RuntimeError`（仍严禁进入 `retry_until_available` 退避循环）。
  3. 补充多模型 HTTP 400 fallback 单测：验证 `model-a` 报 400 后自动切到 `model-b` 成功且 `model-b` 保持原始 `max_tokens`，同时账本准确记录 `model-a` 的 400 错误分类且 `total_backoff_sleep_ms == 0`。

#### P1-3：两条新增自测用例在当前 WSL 复跑失败

- **涉及文件**：
  - `tests/test_scan_session_instances.py`（L451，`test_multifile_scan_profile_smoke`）
  - `tests/test_hierarchical_discovery.py`（L711-L738，`test_parallel_layers_match_serial_and_cancel`）
- **独立复现事实**：
  1. `test_multifile_scan_profile_smoke` 失败：`AssertionError: assert 10 <= 8`（`SCAN_TERMINAL_RECORDS=8`，`provider_reported_tokens=480`）。共享工作区并行 Task 1 减少了重复 double-free 候选，暴露该冒烟测试硬编码 `10 <= count <= 15` 过于脆弱。
  2. `test_parallel_layers_match_serial_and_cancel` 失败：`serial=0.5939s, parallel=0.2169s, speedup=2.74x`，未通过 `assert speed > 2.8`（自测回执中已低至 `2.92x`）。原因是 `time.sleep(0.06)` 过短，容易被 WSL 线程启动与临时目录 JSON 写盘开销稀释。
- **修复与验收标准**：
  1. 调整 `test_multifile_scan_profile_smoke` 夹具（例如增加独立缺陷样本使当前工作区稳定产出目标区间内候选）或合理放宽硬编码数量下限并保持对四组 metadata、账本守恒及终态非空的严格校验，在当前共享工作区稳定通过。
  2. 调整 `test_parallel_layers_match_serial_and_cancel` 单叶子模拟延迟（如 `0.15s`–`0.2s`），使 4 worker 实测加速比稳定达到任务书预期的 `> 3.0x`（理想 ~3.5x），且串并行产物去 `elapsed_seconds` 后仍逐字节一致。

#### P1-4：Deep 分层发现采用固定批次屏障，存在 120s 超时队头阻塞

- **涉及文件**：
  - `zscope/orchestration/hierarchical_discovery.py`（L798-L841）
- **问题分析**：
  - 当前 `for start in range(0, len(layer), width): ... deltas = [future.result() for future in futures]` 按固定 `width` 分波次锁步等待。
  - Deep 历史基线存在 **164 次 120s `unit_deadline_exceeded`**；按 8 并发分波次时，几乎每一波只要出现 1 个慢单元/超时单元，其余 7 个 worker 就会整批空等至 120s 才启动下一批，大幅稀释并行收益并扭曲后续 Exp-C 对照实验。
- **修复与验收标准**：
  1. 将 `function` 与 `feature` 层的批次屏障改为**有界滑动窗口**（使用 `concurrent.futures.wait(..., return_when=FIRST_COMPLETED)` 维持最多 `width` 个在飞任务，随完成随补交新任务）。
  2. 保持全部不变量：每提交/完成节点按 `check_current()` 节流复核、取消令牌触发时立即停止补交新单元并抛出 `CancellationError`、层末执行 `check_current(force=True)` 后按稳定 `unit["id"]` 顺序统一写盘与归并 `summaries`/`candidates`/`gaps`/`reuse`。
  3. 补充队头阻塞反例单测：构造 1 个慢叶子（如 `0.30s`）+ 7 个快叶子（如 `0.04s`），验证 `width=4` 下快叶子不被慢叶子阻塞，总耗时接近 `0.30s`（显著低于批次屏障下的 `0.30s + 0.04s` 或多波次串行等待），且结果与单线程逐字节一致。

---

### 2.2 P2 改进项（建议一并收口）

#### P2-1：补齐小工程扫描中 64%–68.5% 的 `unaccounted_gap_s` 盲区

- **独立探针数据**：`scan_wall_seconds=7.493s`，`unaccounted_gap_s=5.133s`（68.5%）；主要未计时消耗已精确定位：
  - `ParallelAnalyzer.require_current_instance_inputs`：`2.082s`（单次 2 文件小工程竟耗 2 秒，且完全未入阶段计时）；
  - `require_project_semantics_ready`：`0.417s`；
  - `ParallelAnalyzer.analyze_entry_instances` 外层编排及 `scan_session.py` L911-L925 直接构造 `CodeIndex`（未走 `@timed("indexing_and_clang_s") _ensure_code_index`）：约 `2.6s`。
- **建议修复**：`_run_batch` 统一通过 `@timed("indexing_and_clang_s")` 包装 `CodeIndex` 构造，并为 `require_current_instance_inputs` 及语义就绪检查增加明确计时归属或细分指标，降低真实扫描中的大块未归因缺口。

#### P2-2：`_TRANSIENT_VALIDATOR_STOP_REASONS` 补入 `"investigation_error"`

- **涉及文件**：`zscope/core/validation/runner.py`（L217-L223）。
- **原因**：`v2b_adjudication` 同样经由 `ValidatorAgent.investigate()`，若发生瞬态错误产出 `stop_reason="investigation_error"`，当前集合未包含该值会导致结果被误缓存。建议直接加入 `_TRANSIENT_VALIDATOR_STOP_REASONS`。

#### P2-3：测试覆盖与细节补口

1. 在 `tests/test_validation_runner.py` 补充 `validation_v3_selection_policy="closable_or_high_risk"` 下 V1 返回 `uncertain` + 有效 `missing_fact_request` 后触发升级（`reason="v1_missing_fact_request"` 且调用 V3）的回归单测（逻辑已由验收探针验证通过，当前缺单测锁定）。
2. 在 `zscope/orchestration/hierarchical_discovery.py`（L843-L860）区分 `cross_build_hits` 缓存刷新失败与新摘要写盘失败：刷新失败继续计入 `reuse["cache_refresh_unavailable"]`，不混为 `cache_write_unavailable` gap。
3. 在 `zscope/framework/llm_client.py`（L129-L135）适度扩展 `ProviderParameterError` 的 `max_tokens` 上限提取正则，兼容 `"exceeds maximum allowed value N"` 与 `"valid range of max_tokens is [1, N]"` 等常见网关文案。

---

## 3. 第 1 轮已通过的独立核验记录

| 核验项 | WSL 独立实测证据 | 结论 |
|---|---|---|
| 红线与只读边界 | `git status --short docs/reports/benchmarks test/range/benchmark/ground_truth.json "zscope/agents/*/AGENT.md"` 输出为空 | 通过 |
| Markdown 编码与文档测试 | 8 篇改动/新增 `.md` 全部 UTF-8 无 BOM、LF、末尾换行；`tests/test_agent_docs.py` 通过 | 通过 |
| 静态类型与字节码编译 | `python -m mypy zscope`：`Success: no issues found in 398 source files`；定向 `compileall` 退出码 0 | 通过 |
| 配置接线（WP-T2-2.1） | `execution.max_workers` 已改为 `WIRED`，`hierarchical_workers` 已入 `CONCURRENCY_KEYS` 与 `public_json_schema()`；`test_config_v3*` / `test_config_stop_at_consumers` 全过 | 通过 |
| `CompleteFactStore` 真实头文件缓存（WP-T2-2.4） | 构造含 `#include <stdlib.h>` 与 `-I` 的 C 文件并挂载真实 `CodeIndex` + `zscope-clang-indexer`：`probe_cached=True`，首次 `collect` 触发 1 次 `clang -E`，第 2 次 `collect` 与第 3 次 `load` 均为 0 次额外探针；修改源码即失效 | 通过 |
| V3 策略升级逻辑（WP-T2-2.5） | 探针实测 `closable_or_high_risk` 在 `medium` 候选收到 V1 `missing_fact_request(value_range)` 后正确升级并调用 V3（缺单测见 P2-3） | 代码通过（补单测） |
| 离线归档诊断（WP-T2-3） | `python scripts/diagnose_scan_profile.py --report docs/reports/benchmarks/20261106-three-depth-review --format both` 只读还原并行度 `1.48 / 1.25 / 0.99`、截断 `123 / 125 / 216`、评分 `TP 65/79/82`、`raw FP 19/34/38`、`effective FP 2/10/12`，原目录零修改 | 通过 |
| 定向单测复跑 | `test_config_v3*`、`test_llm_client_*`、`test_review_fact_checks`、`test_diagnose_scan_profile`、`test_autonomous_validation`、`test_validation_runner`（独立复跑 81/81 通过）、`test_report_json_io`（3 passed, 6 skipped 缺 `ijson`）均通过；**但上述 2 条新增测试失败（见 P1-3）** | 部分失败 |

> 注：批量执行 12 个测试文件期间，因共享工作区并行中的 Task 1 正在同步写入 `claims.py` / `test_validation_runner.py`，曾出现 1 次瞬态失败（`test_v3_tool_backed_fact_closure_reenters_promotion_policy`），随后独立复跑 `tests/test_validation_runner.py` 全部 81/81 通过，不归咎于任务书 2。

---

## 4. 第 2 轮复验与最终签发门禁

1. 开发方完成 **P1-1 ~ P1-4**（建议同时收口 **P2-1 ~ P2-3**）后，在 WSL 复跑受影响测试、新增反例单测、`compileall` 与 `mypy zscope`，并追加更新自测回执。
2. 主审核 Agent 复核第 2 轮 diff 与 WSL 回归全部绿灯后，再使用真实模型配置在小工程（或 ≤10 入口固定小集）开展 **Exp-A ~ Exp-D** 受控 A/B 对照实验并签发最终验收报告。
