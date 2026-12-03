# 任务书 2 受控小集真实模型 A/B 对照实验与最终签发报告

- **日期**：2026-12-02
- **对应任务书**：[任务书 2](../plans/task2_cpp_latency_accuracy_investigation.md)
- **前序验收记录**：[独立验收结论（第 1–2 轮通过）](task2_cpp_latency_accuracy_acceptance.md) · [开发自测回执](task2_cpp_latency_accuracy_selftest.md)
- **执行主体**：主审核 Agent（独立复核与受控对照实验执行方）
- **最终结论**：**任务书 2 整体验收通过并正式结项**。WP-T2-1 ~ WP-T2-4 在真实大模型与真实 C 编译/SVF/语义契约链路上全部闭环验证通过；同时通过四组受控 A/B 实验输出明确默认策略拍板，并新定位 2 项高优先级结构性性能瓶颈（列入后续任务书 3 候选）。

---

## 1. 结论总览与默认策略拍板

| 实验组 | 单变量对比 | 核心性能变化 | 质量与召回变化 | 默认策略拍板 |
|---|---|---|---|---|
| **Exp-A**（`fast` 并发） | `execution.max_workers: 2 -> 8` | 墙钟 `920.83s -> 688.03s`（**1.34x**，`-25.3%`）；V1 `849.08s -> 607.99s`（**1.40x**）；峰值并发实测达 `8`，但平均并行度仅 `1.51x -> 2.11x` | `TP 3/5 -> 3/5`（不变）；`effFP 0 -> 0`；`rawFP 0 -> 1`（同根附加规则，无新增真实误报） | **保持 `execution.max_workers` 已接线能力**；但要解锁 `fast`/`balanced` 高并发，必须在下一阶段解除 `parallel_analyzer.py:2812` 的按函数组串行验证瓶颈。 |
| **Exp-B**（`fast` V1 思考） | `validation_v1_thinking_mode: default -> disabled` | 墙钟 `688.88s -> 216.38s`（**3.18x**，`-68.6%`）；V1 `605.83s -> 138.58s`（**4.37x**）；截断 `2 -> 0`；Tokens `-28.2%` | **`TP 3/5 -> 2/5`（-1 真实确认漏洞，`Recall 60% -> 40%`）**：关闭思考后模型在 `_parse_task_buffer:57` 误否决 `RANGE-001` | **保持默认 `"default"`，禁止将 `fast` 全局默认改为 `"disabled"`**；后续可探索仅在有 V3 兜底的 `balanced`/`deep` V1 或非终审轮次开展混合策略实验。 |
| **Exp-C**（`deep` 分层并行） | `concurrency.hierarchical_workers: 1 -> 8` | 墙钟 `4,525.23s -> 2,761.99s`（**1.64x**，`-39.0%`）；**`hierarchical_discovery_s` `2,416.74s -> 663.28s`（3.64x，`-72.6%`）**，叶子层 `1,408.76s -> 224.71s`（**6.27x**），Feature 层 `864.39s -> 234.11s`（**3.69x**） | **`TP 2/2 -> 2/2`（Recall 100%）**；`rawFP 1 -> 0`（Actionable Precision `66.7% -> 100%`）；`effFP 0 -> 0`；但 120s 单元超时由 `3` 增至 `10` 次 | **确认并行化收益成立，建议保留并行调度**；但生产默认 `hierarchical_workers` 建议收敛至 `4`（而非 `8`），并优先治理 `FEATURE`/`MODULE` 层的 8192 输出截断与 `HC_*` 候选零确认问题。 |
| **Exp-D**（`balanced` V3 准入） | `validation_v3_selection_policy: all -> closable_or_high_risk` | 墙钟 `2,227.66s -> 2,034.62s`（`-8.7%`）；V3 墙钟 `1,524.14s -> 1,321.67s`（`-13.3%`）；V3 调用 `492 -> 438`（`-11.0%`）；总 Tokens `-11.0%` | **`TP 4/5 -> 4/5`（零召回损失，稳定确认 `RANGE-005`）**；**`rawFP 1 -> 0`（Actionable Precision `80% -> 100%`）**；`effFP 0 -> 0` | **可保持 `"all"` 或保守启用 `"closable_or_high_risk"`（零回归）**；但该策略仅过滤 2/60 候选，真正削减 V3 成本须针对“V1 已 `rejected` 仍进 V3（占 70% 预算、0 新增 TP）”重构分流策略。 |

---

## 2. 实验设计与隔离边界

为严格遵守任务书 2“严禁执行完整 Range Benchmark、保证答案零泄漏、可复现、可对照”的要求，本次四组共 8 个 Arm 全部按以下统一协议在 WSL Ubuntu Linux 虚拟环境（`~/.venvs/zscope-audit-fixes-20261104`）执行：

1. **冻结运行时快照**：将待验收的 `zscope/`、`scripts/` 与同源编译的 `zscope-clang-indexer` 复制至独立目录运行，彻底隔离共享工作区内其他并行任务的文件变更，避免触发 `instance_semantics_dependencies_changed`。
2. **固定真实 Range 小集（无答案隔离）**：
   - **3 文件子集**（用于 **Exp-A / Exp-B / Exp-D**）：取自 `test/range` 的 `src/parser.c`、`src/plugin.c`、`src/utils.c`（785 LOC，6 个代表入口，63 条静态候选），对应真实 Ground Truth 共 **5 个漏洞**（`RANGE-001`、`RANGE-005`、`RANGE-011`、`RANGE-017`、`RANGE-049`）。
   - **2 文件子集**（用于 **Exp-C**）：取自 `test/range` 的 `src/plugin.c`、`src/utils.c`（417 LOC，26 个函数构成 39 个分层单元：26 `FN` + 11 `FEATURE` + 2 `MODULE`，21 条静态候选 + 分层发现新增 11–13 条 `HC_*` 候选），对应真实 Ground Truth 共 **2 个漏洞**（`RANGE-005`、`RANGE-049`）。
   - 扫描目录仅包含源码、头文件、`CMakeLists.txt` 与由 `zscope.cli.link_record` 记录真实 ELF 链接后的重绑定项目语义（28/60 过滤契约，`linked_target_count=1`），**绝不拷入 `benchmark/` 或 `ground_truth.json`**；评分一律在扫描进程退出后由 `zscope.benchmarking.protocol.score_report()` 事后离线计算。
3. **统一模型与冷启动隔离**：
   - 后端：`unified`（真实 `clang-18`、`clangd`、`zscope-clang-indexer`、`llvm-link`、`wpa`、`saber`）。
   - 模型：`volcengine/deepseek-v4.1-flash`（`max_tokens=8192`，`base_url_max_concurrent_requests=16`，密钥仅经环境变量注入子进程内存，不写入任何报告或配置）。
   - 每个 Arm 使用完全独立的冷工作目录与冷索引/冷缓存，消除跨 Arm 缓存污染。

---

## 3. 全量对照实验原始数据（8 Arms）

### 3.1 总览对比表

| Arm | 预设 & 关键参数 | 子集(GT) | 扫描墙钟(s) | 未归因缺口 | 有效并行度(峰值HTTP) | LLM调用(截断) | 总 Tokens | 守恒 | 确认TP | raw FP / eff FP | Actionable Prec / Recall | 含review TP |
|---|---|---:|---:|---:|---:|---:|---:|:---:|---:|---:|---:|---:|
| `expA_w2` | `fast`, `w=2` | 3文件(5) | 920.83 | 0.57s (0.06%) | 1.51x (2) | 66 (1) | 656,731 | True | 3/5 | 0 / 0 | 100.0% / 60.0% | 5/5 |
| `expA_w8` | `fast`, `w=8` | 3文件(5) | 688.03 | 0.55s (0.08%) | 2.11x (8) | 66 (3) | 668,274 | True | 3/5 | 1 / 0 | 75.0% / 60.0% | 5/5 |
| `expB_default` | `fast`, `w=8`, `think=default` | 3文件(5) | 688.88 | 0.57s (0.08%) | 2.09x (8) | 66 (2) | 671,217 | True | 3/5 | 0 / 0 | 100.0% / 60.0% | 5/5 |
| `expB_disabled` | `fast`, `w=8`, `think=disabled` | 3文件(5) | **216.38** | 0.55s (0.26%) | 1.67x (8) | 63 (**0**) | 481,993 | True | **2/5** | 0 / 0 | 100.0% / **40.0%** | 5/5 |
| `expC_h1` | `deep`, `w=8`, `hier=1` | 2文件(2) | 4,525.23 | 0.43s (0.01%) | 1.18x (5) | 467 (25) | 12,433,218 | True | 2/2 | 1 / 0 | 66.7% / 100.0% | 2/2 |
| `expC_h8` | `deep`, `w=8`, `hier=8` | 2文件(2) | **2,761.99** | 0.45s (0.02%) | 2.10x (8) | 474 (20) | 13,012,645 | True | **2/2** | **0 / 0** | **100.0% / 100.0%** | 2/2 |
| `expD_all` | `balanced`, `w=8`, `v3=all` | 3文件(5) | 2,227.66 | 0.56s (0.02%) | 2.03x (8) | 560 (4) | 12,005,135 | True | 4/5 | 1 / 0 | 80.0% / 80.0% | 5/5 |
| `expD_filtered` | `balanced`, `w=8`, `v3=closable_or_high_risk` | 3文件(5) | **2,034.62** | 0.55s (0.03%) | 1.94x (8) | 505 (3) | 10,688,750 | True | **4/5** | **0 / 0** | **100.0% / 80.0%** | 5/5 |

> 注：8 组扫描的 `total_backoff_sleep_ms`、`total_cooldown_wait_ms`、`total_semaphore_wait_ms` 均为 `0.0`，HTTP 4xx/5xx 均为 `0`；仅 `expC_h1`（3 次）与 `expC_h8`（10 次）出现 120s 单元超时引发的客户端主动取消（`http_error_breakdown: {'cancelled': ...}`），对应失败估算 Token（`213,565` / `596,914`）已完整入账并全部通过 `conservation_passed=True` 校验。

### 3.2 分阶段墙钟瀑布明细（单位：秒）

| Arm | indexing + svf + static | orchestration + checks | hierarchical_discovery | validation_prepare | validation_v1 | validation_v3 | explainer + persist | unaccounted_gap |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `expA_w2` | 21.92 | 37.83 | 0.00 | 8.80 | 849.08 | 0.00 | 2.65 | 0.57 |
| `expA_w8` | 22.20 | 39.55 | 0.00 | 13.20 | 607.99 | 0.00 | 4.54 | 0.55 |
| `expB_default` | 22.16 | 41.93 | 0.00 | 13.44 | 605.83 | 0.00 | 4.94 | 0.57 |
| `expB_disabled` | 22.25 | 38.01 | 0.00 | 13.20 | **138.58** | 0.00 | 3.79 | 0.55 |
| `expC_h1` | 16.40 | 82.93 | **2,416.74** | 5.75 | 501.38 | 1,501.04 | 0.56 | 0.43 |
| `expC_h8` | 16.42 | 70.29 | **663.28** | 5.16 | 506.45 | 1,499.37 | 0.53 | 0.45 |
| `expD_all` | 21.84 | 57.88 | 0.00 | **97.99** | 520.87 | 1,524.14 | 4.33 | 0.56 |
| `expD_filtered` | 21.45 | 59.06 | 0.00 | **92.57** | 536.04 | **1,321.67** | 3.22 | 0.55 |

---

## 4. 逐项实验深度诊断与根因发现

### 4.1 Exp-A（`fast`，`max_workers: 2 -> 8`）：接线生效，但暴露 P0 验证队列分组串行瓶颈

- **已验证生效**：`execution.max_workers: 8` 正确接通 `validator_workers=8`、`entry_workers=8` 与 `llm_max_inflight=16`；`concurrency_profile` 实测峰值活跃验证线程与在飞 HTTP 请求均从 `2` 提升至 `8`。
- **为什么 8 worker 平均并行度仅 `2.11x`（墙钟仅快 1.34x）**：
  - 源码定位至 [`zscope/orchestration/parallel_analyzer.py`](../../zscope/orchestration/parallel_analyzer.py) 第 2812–2827 行 `_run_scan_validation_queue()`：外层采用 **单线程串行 `for index, (scope, issues) in enumerate(groups):`** 逐个函数分组调用 `group_helper.validation_runner.run(state)`。
  - 每个函数组内仅用 `min(len(issues), validator_workers)` 线程并发；真实 C 工程中大多数函数只包含 1–3 条候选（`expC_h1` 中 34 条候选拆成 18 个分组，日志直接出现大量 `Validating 1 issue(s) with 1 validator worker(s)`），导致 8 个 worker 中经常有 5–7 个空转等待。
  - 这同样解释了为何 `expD_all`（`balanced`, `w=8`）平均并行度被压在 `2.03x`、`expC_h8`（`deep`, `w=8`）验证阶段 `avg_active_validator_workers` 仅 `1.10`。
- **召回与精度稳定性**：`expA_w2` 与 `expA_w8` 均稳定确认 `RANGE-001`、`RANGE-011`、`RANGE-017`（`TP=3/5`，`effFP=0`）；`expA_w8` 多确认 1 条同函数同根规则 `arithmetic_size_before_sink@_serialize_task:223`（`truth_covered_additional=1`，属模型非确定性波动，不构成真实误报）。

### 4.2 Exp-B（`fast`，`v1_thinking: default -> disabled`）：3.18x 提速但伴随真实漏洞误否决

- **速度与截断收益显著**：
  - V1 延迟从 P50 `19,295ms` / P95 `46,971ms` / Max `59,459ms` 骤降至 P50 `5,702ms` / P95 `7,376ms` / Max `8,150ms`；
  - `finish_reason=length` 截断从 `2` 次（浪费 `113.7s`）降至 **`0` 次**；
  - V1 阶段提速 **4.37x**（`605.83s -> 138.58s`），全流程提速 **3.18x**（`688.88s -> 216.38s`），Tokens 下降 **28.2%**。
- **质量硬伤（禁止设为 `fast` 默认的决定性证据）**：
  - 关闭 thinking 后，确认召回率从 `3/5`（60%）跌至 `2/5`（40%），丢失真实高危漏洞 **`RANGE-001`**（`external_length_field_reaches_copy @ _parse_task_buffer:57`）。
  - 对比两臂完整裁决理由：`expB_default` 正确识别 `_parse_task_buffer` 外部输入 `header->payload_length` 无界到达 `memcpy` 并给 `verified -> confirmed`；而 `expB_disabled` 缺失思维链推理后直接将 `MIN(payload_len, sizeof(command) - 1)` 目的端截断误判为已完全防御，错误给出 **`verdict=rejected`（降级留存 `needs_review`）**。
  - 同时，另外 2 条高危候选（`_parse_task_buffer:93` 与 `_serialize_task:223`）在 `expB_disabled` 中虽给出 `verified`，但因无思维链导致证据闭环不完整而停留在 `needs_review`。
- **结论**：`fast` 模式没有 V3 复核兜底，**绝不可默认关闭 V1 thinking**。

### 4.3 Exp-C（`deep`，`hierarchical_workers: 1 -> 8`）：分层发现实测 3.64x 提速，同时暴露超时放大与 `HC_*` 零确认问题

- **并行化收益得到真实 LLM 验证**：
  - `hierarchical_discovery_s` 从 **`2,416.74s` 降至 `663.28s`（3.64x，`-72.6%`）**，整次 `deep` 扫描从 `4,525.23s` 降至 `2,761.99s`（**1.64x，节省 29.4 分钟**）；
  - 分层细项：`leaf_functions_s`（26 单元）从 `1,408.76s -> 224.71s`（**6.27x**），`feature_compose_s`（11 单元）从 `864.39s -> 234.11s`（**3.69x**），`module_compose_s`（2 单元，顺序拓扑层）为 `193.11s -> 244.21s`；
  - 对照组间验证阶段耗时高度一致（`validation_v1 + v3`：`2,002.4s` vs `2,005.8s`，偏差仅 `0.17%`），证明加速完全由分层并行贡献；且 `expC_h8` 取得 **`TP=2/2`、`rawFP=0`、`effFP=0`（Precision 100% / Recall 100%）**。
- **埋点精准定位 3 项 Deep 模式剩余痛点**：
  1. **高并发下 120s 单元超时与截断放大**：`hierarchical_workers=8` 时上游单次 LLM 延迟略有上扬（P50 `11.3s -> 15.4s`，Max `55.9s -> 65.5s`），且所有 `FEATURE` 和 `MODULE` 单元仍频繁撞上 `max_tokens=8192` 截断（`h1` 22 次 / `1,122.8s`，`h8` 16 次 / `867.1s`），导致超过 120s 时限被取消的单元从 `3` 次（`unit_timeout_wasted_s=360.1s`，`failed_est=213.6K`）增至 `10` 次（`unit_timeout_wasted_s=1,200.4s`，`failed_est=596.9K`）。虽因第 2 轮修复的滑动窗口机制未拖慢整体墙钟，但造成了额外 Token 浪费；故推荐默认 `hierarchical_workers=4` 并单独治理分层发现 8192 截断。
  2. **`HierarchicalDiscovery` 新增 `HC_*` 候选转化率仍为 0%**：`expC_h1` 产出 13 条 `HC_*` 候选、`expC_h8` 产出 11 条 `HC_*` 候选，**最终全部滞留 `needs_review`（`0 confirmed`、`0 rejected_with_evidence`）**，复现了 2026-11-06 归档中“180 条主动发现候选 0 确认”的结构现象。全部 2 个确认 TP（`RANGE-005` 与 `RANGE-049`）均源自静态/图/AST-CFG 候选（`cross_function_recursive_lock` 与 `clang_cfg_slot_overwrite_without_existing_owner_cleanup`）。
  3. **`require_current_checks_s` 在 2 文件小集上仍占 `88.8s–110.2s`**：WP-T2-1 细项埋点显示即便仅 2 个源文件，分层与实例输入一致性校验（`instance_input_checks_s` `48.3s–59.2s`、`require_current_checks_s` `88.8s–110.2s`）仍有显著 CPU/IO 优化空间。

> 附注：为何 `deep`（`expC`）确认了 `RANGE-049`（`_plugin_register:51`），而 `balanced`（`expD`）虽在 V3 返回 `verdict=verified, stop_reason=decision_complete` 却将其留在 `needs_review`？经核对两预设生效配置，`balanced` 启用了 `checked_proofs`（`review_fact_store` 强核验门禁），而 `deep` 预设未启用 `checked_proofs`，因此二者在 `_plugin_register:51` 的晋升门禁存在差异，并非分层发现或并发改动导致。

### 4.4 Exp-D（`balanced`，`v3_policy: all -> closable_or_high_risk`）：零召回损失 + 100% 精度，但暴露 2 项核心低效根因

- **实验对照结果**：
  - `expD_filtered` 在保持 **`TP=4/5`**（V3 均稳定从 V1 `uncertain` 中确认 `RANGE-005`）的同时，消除 1 条同根重复上报（`rawFP: 1 -> 0`，Actionable Precision 从 **`80.0% -> 100.0%`**）；
  - 墙钟节省 `-8.7%`（`2,227.66s -> 2,034.62s`），V3 阶段节省 `-13.3%`（`1,524.14s -> 1,321.67s`），V3 LLM 调用与总 Tokens 均节省 `-11.0%`（`492 -> 438` calls，`12.01M -> 10.69M` tokens）。
- **为何 `closable_or_high_risk` 只过滤掉 2/60 候选（节省仅 ~11%）**：
  - 全量 63 条终态核查表明：除 1 条 V0 确认与 2 条 V1 直接确认外，其余 60 条候选中 **58 条** 的 `readonly_closable_gap=True`（或 `impact_level=high`），仅 2 条 `medium` 候选因 `readonly_closable_gap=False` 被拦截。
  - 更深层的浪费在于：**60 条进入 V3 的候选中，有 43 条（71.7%）在 V1 已经明确判为 `rejected`**，仅因缺少确定性反证（`deterministic_counterfact_not_replayed`）被强行送入多轮 V3 Agent 调查，最终 **38 条仍以 `rejected_with_evidence` 结案、0 条转化为新增确认 TP**；V3 全部新增确认 TP（`RANGE-005`）均来自 V1 `uncertain` 候选！
- **新定位 P0 缓存缺陷：`clang_preprocessor_probe` 在真实 Range 源码上 0% 命中率（1,412 次调用、耗时 39.25s）**：
  - WP-T2-1 的 `subprocess_profile` 埋点直接揭示：在 `expD_all` / `expD_filtered` 中，WP-T2-2.4 对 `clang_ast_dump` 与 `clang_cfg_dump` 的扫描内复用表现良好（均 `20 calls / 43 hits = 68.3%` 命中率，仅耗 `1.30s` / `2.70s`）；
  - **但 `clang_preprocessor_probe` 竟被触发 `1,412` 次（`expD_all`）/ `1,319` 次（`expD_filtered`），缓存命中 `0` 次（`0.0%`），白耗 `39.25s` / `37.03s` 并把 `validation_prepare_s` 推高至 `97.99s`（`review_fact_store_prepare_s=157.47s` 累计）！**
  - **精确源码根因**：[`zscope/retrieval/indexing_identity.py`](../../zscope/retrieval/indexing_identity.py) 第 676 行 `_runtime_lookup_candidates()` 拒绝任何包含 `".."` 路径段的头文件查询（`any(part in {".", ".."} for part in name.split("/"))`），抛出 `ValueError("job_runtime_output_lookup_unverifiable")`。而真实 `test/range` 所有核心 C 文件均使用 `#include "../include/common.h"` / `#include "../internal/parser.ph"`，导致 [`zscope/retrieval/validation_facts.py`](../../zscope/retrieval/validation_facts.py) 第 409–412 行 `_native_lookup_paths()` 捕获异常返回空集、`self._probe_stamps[uid]` 恒为空、`probe_cached()` 100% 返回 `False`，致使 `review_checks.py:257` 与 `CompleteFactStore.load():699` 每次校验均重拉 `clang -E -dD`。

---

## 5. 可观测性与诊断脚本真实场景验收结论

1. **阶段时间守恒**：8 组覆盖 `fast` / `balanced` / `deep` 的真实扫描中，`unaccounted_gap_s` 稳定控制在 **`0.43s–0.57s`（占比 `0.01%–0.26%`）**，彻底消除历史 6.28 小时未归因黑洞。
2. **Token 与失败账本守恒**：8 组扫描 `conservation_passed` **全部为 `True`**；在 `expC_h1`/`expC_h8` 发生真实 120s 超时取消时，`estimated_failed_tokens`（`213,565` / `596,914`）与 `hierarchical_discovery.completed_unit_tokens` / `ledger_total_tokens` 均准确分账。
3. **离线诊断脚本实测**：`scripts/diagnose_scan_profile.py` 在 WSL 中以只读模式分别解析 2026-11-06 历史归档与本次 `expC_h8` 实时扫描产物，输出与原始元数据逐项一致（`2761.99s / 2.10x / 474 calls / 20 trunc / 0.45s gap`），零产物修改。

---

## 6. 最终验收结论与下一阶段优化建议（任务书 3 候选）

### 6.1 任务书 2 最终验收结论

- **整体验收结论：通过（正式结项）**。
- 开发交付（WP-T2-1 ~ WP-T2-4，已于第 2 轮独立复验通过）与主审核 Agent 受控真实模型四组对照实验（Exp-A ~ Exp-D，8 Arms 全部顺利闭环）共同证明：全阶段可观测性体系、并发配置接线、分层滑动窗口并行化、HTTP 400 快速失败与离线归因脚本均达到任务书 2 既定目标，且未破坏任何证据门禁或评分红线。

### 6.2 按 ROI 排序的下一阶段优化路线（建议纳入任务书 3）

1. **P0（收益最大，覆盖 `fast` / `balanced` / `deep` 全档）— 解除跨函数验证队列串行分组屏障**：
   - **落点**：[`zscope/orchestration/parallel_analyzer.py`](../../zscope/orchestration/parallel_analyzer.py)（L2812–L2827 `_run_scan_validation_queue`）。
   - **目标**：将按 `(scope, issues)` 分组串行循环改造为共享扫描级 `validator_workers` 池的跨函数并发验证调度（保持按原序归并与每候选绑定各自 `scope` 上下文），把 `max_workers=8` 的有效验证并行度从 `~2.0x` 推升至 `5x–7x`。
2. **P0（立竿见影，大幅压缩 `balanced` `validation_prepare_s`）— 修复相对路径 `../` include 导致的 `clang_preprocessor_probe` 0% 缓存命中缺陷**：
   - **落点**：[`zscope/retrieval/indexing_identity.py`](../../zscope/retrieval/indexing_identity.py)（L670–L681 `_runtime_lookup_candidates`）与 [`zscope/retrieval/validation_facts.py`](../../zscope/retrieval/validation_facts.py)（L374–L414）。
   - **目标**：在验证 `target_file` 与规范化路径均受控且无越界/符号链接歧义的前提下，支持常见工程相对父目录 include（如 `../include/common.h`），使 `probe_cached()` 在真实 C/C++ 工程中生效，消除数千次重复 `clang -E -dD` 调用。
3. **P1（削减 `balanced`/`deep` ~50%–70% V3 成本）— 拆分 V1 已 `rejected` 候选与 V1 `uncertain` 候选的 V3 路径**：
   - **依据**：Exp-D 实测 71.7%（43/60）的 V3 调用花在 V1 已 `rejected` 的候选上且 0 新增 TP。
   - **目标**：为 V1-`rejected` 候选提供轻量级确定性反证回放或受限轮次快速闭环（或按需降档），把完整多轮 V3 调查预算集中到 V1-`uncertain` 与高危未闭环候选。
4. **P1（治理 `deep` 超时与零收益开销）— 收敛 `hierarchical_workers` 默认值、治理 `FEATURE`/`MODULE` 8192 截断与评估 `HC_*` 候选通道**：
   - 将 `deep` 默认 `hierarchical_workers` 设为 `4` 以避免高并发触发 120s 超时放大；压缩 `FEATURE`/`MODULE` 分层摘要输出结构消除 100% 截断率；并专项审计为何 `HC_*` 候选 100% 止步于 `needs_review`。
5. **P2（探索性）— 混合思考模式验证**：
   - 在 `fast` 保持 `validation_v1_thinking_mode="default"` 不变的前提下，评估在有 V3 兜底的 `balanced` 中对 V1 启用更紧凑思考预算是否能在不损失最终确认召回率的前提下换取 ~3x V1 提速。
