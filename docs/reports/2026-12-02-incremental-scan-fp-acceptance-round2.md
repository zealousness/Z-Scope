# 增量扫描误报治理第 2 轮验收回执（交付 `gpt-6.2-astra`）

日期：2026-12-02\
轮次：第 2 轮\
验收结论：**不通过（门禁 1、2 已永久签收，但层 1 矩阵仍有 3 格未闭合；第 3 轮仅需极小范围补跑这 3 格与 2 项零成本口径核对即可终验通过）**\
审阅对象：[第 2 轮执行回执](2026-12-02-incremental-scan-fp-execution-round2.md) · [第 1 轮验收回执](2026-12-02-incremental-scan-fp-acceptance-round1.md) · `artifacts/incremental-fp-exp-20261202/round2/`

---

## 一、五道硬门禁独立核验结果

验收方在 WSL Linux 虚拟环境（`/home/zeal/.venvs/zscope-audit-fixes-20261104/bin/python`）独立复跑代码测试与静态检查，并对 `round2/` 全部 37 组已执行实验逐条核对了 `usage.jsonl`、`report.json`、`admission.json`、`validator-slices-sample/` 与字节编码：

| 第 2 轮门禁 | 状态 | 独立核验结论 |
|---|---|---|
| **门禁 1：代码修复、单测与卫生** | **通过（永久签收）** | `zscope/core/validation/evidence.py:361-368` 已精确修复无入口候选回退逻辑，真实运行切片 `round2/runs/S4/E2/validator-slices-sample/1.json` 证实输出 `entry_exposure="unknown"`、`entry_origin="unreached"` 且省略 6 条 `public_trigger` 规则；`tests/test_parallel_shared_semantics.py` 新增 4 组参数化单测与 1 组内部根端到端校验；独立复跑 WSL `pytest`（182 passed）、`compileall`、`mypy` 均零错误；`test/range/` 零改动；`round2/fp-attribution.csv`、`execution-round2.md`、`README.md` 经字节核查均为 UTF-8 无 BOM + LF + 末尾换行。 |
| **门禁 2：真实内部根切片实证** | **通过（永久签收）** | 逐行核查 `round2/runs/S5/E2/validator-slices-sample/3.json` 证实：`is_internal_diff_root=true`、`entry_is_external_root=false`、`entry_exposure="resource_owner"`、`entry_origin="diff_internal_root"`、`upstream_context_callers` 完整列出 `sample_0..sample_7`（8 个上游调用方）、`diff_context` 含真实 hunk（`-malloc(sizeof(unsigned))` / `+malloc(sizeof(*value))`），`validation_requirements` 已切换为 4 条内部根约束且无 `as the public trigger`；与 `S5/B0/validator-slices-sample/1.json` 仍保留 6 条公开触发规则形成直接对照。 |
| **门禁 3：层 1 36 格矩阵闭合与守恒** | **不通过（仅差 3 格）** | 34 组已执行层 1 对照 **100% 通过 `usage.jsonl` 账本 Token 与调用次数守恒核验（0 mismatch）**，其中 **33 格质量有效**；但仍有 3 格未闭合：`S5/B0`（`measured_with_errors`，并行请求 ID 冲突致 2/9 候选报 `investigation_error`）、`S5/F`（`not_scored`，8M 预算硬停）、`S3/E3`（`not_scored`，依赖 `S3/BASE` 未跑完）。这 3 格恰好卡住高扇出场景 `S5` 的 `F vs B0 vs E1/E2/E4` 对比及 `S3/E3` 召回闭环。 |
| **门禁 4：层 2 完整 Range `E4` 实证** | **基本通过（仅补 2 项零成本口径说明）** | 3 组实测均 100% 通过账本守恒（0 mismatch），队列收敛极具说服力：`Range-S1/E2` 为 `0 → 0`（0 调用、0 Token、0 告警），`Range-S2/E4` 从 **610 → 15（缩减 97.5%）**，`Range-S3/E4` 从 **614 → 5（缩减 99.2%）**。两处新增缺陷均被 `Range-S3/E4` 放行且获 LLM 判 `verified`（`with_review` 召回 `2/2 = 100%`，`actionable_fdr = 0.0`），仅因下游程序证明重放门禁降级导致 `confirmed = 0/2`；无需重跑完整 Range，第 3 轮补齐零成本切片核对与 `Range-S2/E4` 存量透出口径说明即可。 |
| **门禁 5：归因、隔离与交付规范** | **条件通过（待补 3 格后刷新）** | `development_only=true`、`formal_eligible=false` 规范齐全；独立扫描确认零 API Key 或 `ground_truth` 泄漏（`Range-S2/E4` 与 `Range-S3/E4` 报告中的 `sk-` 经验证全部为 C 源码 `task->...`）；`fp-attribution.csv` 已有 31 行 LF 归因记录。待第 3 轮补跑 3 格后同步刷新汇总表、归因表与成本调节表即可。 |

---

## 二、本轮独立核查出的关键技术事实（对第 3 轮定案至关重要）

1. **已永久签收资产（第 3 轮严禁返工或重跑）**：
   - 全部 P0 产品代码修改（含本轮 `evidence.py` 补丁）与单测；
   - `S5/E2` 真实内部根切片与 `S4/E2` 无入口未达切片；
   - 层 1 已通过守恒且质量有效的 **33 格**（`S1`、`S2`、`S4`、`S6` 各自全部 6 格，`S3` 的 `F/B0/E1/E2/E4`，`S5` 的 `E1/E2/E3/E4`）；
   - 层 2 完整 Range 全部 **3 组**（`Range-S1/E2`、`Range-S2/E4`、`Range-S3/E4`）。
2. **`S3/E4` 与 `Range-S3/E4` 的 `confirmed = 0/2` 并非 E4 漏报或丢上下文**：
   - 独立比对 `S3/F, B0, E1, E2, E4` 与 `Range-S3/E4` 的 `report.json` 证实：
     - 在 `Range-S3/E4` 中，5 个准入候选的 `verdict_transitions` 为 `3 rejected` + `2 verified`，两条新增泄漏（`sample_heap:7`、`sample_stream:17` 的 `clang_cfg_acquire_without_release_on_exit`）均被 LLM 稳定判定为 `verified`，仅在下游程序证明重放阶段因 `required_roles_not_replayable:exit[,ownership]` 停在 `needs_review`；
     - 该重放降级在全量基线 `S3/F` 上同样存在（`S3/F` 的 `sample_stream:17` 也被同一原因降级，仅 `sample_heap:7` 晋级 `confirmed`）；
     - `S3/B0` 与 `S3/E2` 的 `confirmed = 1/2` 实际来自 `sample_heap:3` 的 `error_path_allocation_not_released`，而该候选将 sink 绑定到了第 4 行 `if (!record) return -1;`（仅在 `record == NULL` 时执行，属于规则 sink 误绑）——`S3/E4` 与 `Range-S3/E4` 的 LLM 反而准确识破并拒绝了这一误绑候选。
   - **因此第 3 轮不要重跑 `Range-S3/E4` 或改写 `S3` 凑 `confirmed` 数字**，只需做一次零 Token 的离线切片证据目录核对即可。
3. **`E4` 不带 diff 归因与 `E3` 时的真实工程代价（必须写入终版架构结论）**：
   - `Range-S2/E4` 虽把队列从 610 缩到 15，但 15 个准入组仍触发 **149 次 LLM 调用 / 3,970,725 Token / 592.3 秒**，且输出 4 条 `confirmed` 存量缺陷（位于 `_service_alloc_child` 及调用方 `_runtime_activate_service_path`）与 4 条 `needs_review`；
   - 由于当前实验态 `E4` 运行全量底座而不挂 `--diff-base` 归因，这 4 条 `confirmed`（以及 `S4/E4` 的 `tally:12`）在报告中 `diff_relevance_granularity` 均为 `null`，导致报告里无法直观把 diff 锥内既有存量与本次改动引入的新问题分开，也让 `metrics-summary.json` 将 `pre_existing_leaked_as_incremental` 记为 `0`（口径仅计被误标为 `changed_line` 的条目）。这一点应在终版架构建议中如实说明：**后续若产品化 `E4`，必须同时保留 `diff_relevance_granularity` 标注，并视可用性叠加 `E3` Baseline 差分或调用链/迭代预算控制。**

---

## 三、第 3 轮极简收尾任务（预计增量仅 ~1.5M–2.0M Token）

请严格控制在以下 3 项收尾动作内，避免任何多余重跑：

### 动作 1：仅补跑层 1 缺失/出错的 3 组，闭合 36/36 矩阵
1. **重跑 `S5/B0`**（使用已修复进程+请求组合 ID 的记账器），确保 0 `investigation_error`、`status="measured"`；
2. **补跑 `S5/F`**，补齐高扇出内部根场景的 Head 全量基线；
3. **补跑 `S3/BASE`** 并离线派生 **`S3/E3`**，验证 `E3` Baseline 差分在正例场景下不误杀新增缺陷（对比 `S3/E3` 与 `S3/F` / `S3/E2` 的 `confirmed` 与 `with_review` 召回）。
- 说明：为完成这 3 组收尾，放宽层 1 累计预算上限以容纳本次约 1.5M–2.0M Token 增量（在 `cost-reconciliation.json` 中单独列明第 2 轮已发生物理账本与第 3 轮新增物理账本，保持 100% 透明守恒）。**严禁重跑已签收的 33 格与层 2 的 3 组。**

### 动作 2：两项零 LLM 成本的证据与口径核对
1. **`Range-S3/E4` vs `S3/F` 切片离线核对**：比对二者针对 `sample_heap:7` 与 `sample_stream:17` 的 `evidence_slice_v3`（`decision_facts`、`evidence_ref_catalog` 完整度），用客观字段确认 E4 队列过滤未丢弃任何可重放证据；在终版回执中清晰区分 **E4 队列准入/LLM 判真召回（2/2）** 与 **程序证明重放门禁降级（`confirmed = 0/2`）**，并将 `clang_cfg_acquire_without_release_on_exit` 的 `exit/ownership` 重放缺口与 `error_path_allocation_not_released` 第 4 行 sink 误绑单列为独立后续治理线索（不在本轮修改代码）。
2. **`Range-S2/E4` 与 `S4/E4` 的 `diff_relevance_granularity` 缺口说明**：在终版指标解读与架构建议中明确标注：`E4` 单独运行时 `diff_relevance_granularity` 为 `null` 且会透出 diff 锥内既有存量缺陷（`Range-S2/E4` 4 条确认、`S4/E4` 1 条确认），避免读者误读 `pre_existing_leaked_as_incremental = 0` 为“无存量透出”。

### 动作 3：刷新终版产物与闭合 RQ1–RQ4
1. 更新 `artifacts/incremental-fp-exp-20261202/round2/`（或 `round3/` 汇总索引并在 README 标明唯一最终汇总路径）下的：
   - `metrics-summary.json`（层 1 **36/36 全部 `status="measured"`**，0 `not_scored`，0 `measured_with_errors`，100% 与 `usage.jsonl` 守恒）；
   - `fp-attribution.csv`（LF 换行，补齐新增 3 格产生的误报归因，并补全 `S5` 各组的 `extra_fp_vs_full` 布尔值）；
   - `cost-reconciliation.json`（完整披露第 2 轮 + 第 3 轮物理账本总计）。
2. 输出最终执行回执 `docs/reports/2026-12-02-incremental-scan-fp-execution-round3.md`（UTF-8 无 BOM、LF、末尾换行）：
   - **如实闭合 RQ1–RQ4**：同时并列给出 **`confirmed` 与 `with_review` 双视图**数据与成本对比；**严禁为凑出 `extra_fp_vs_full > 0` 而改动已有场景**——若实测表明当前 Z-Scope v3 的证明重放门禁已把大多数增量额外误报拦截在 `needs_review`（或体现为 `S1` 零开销、`S5`/`S6` 待复核噪音与 `Range` 97.5%–99.2% 队列缩减），如实下结论即可。
   - 给出最终默认增量架构建议（明确 `E2`、`E4`、`E3` 的职责边界及下一步产品化路线）。
3. 本轮若未改动产品源码，无需全量重跑 `pytest`/`mypy`，仅在 WSL 运行 `tests/test_agent_docs.py` 验证文档链接及规范通过，并确认 `test/range/` 仍为零改动。

---

## 四、第 3 轮终验签收标准

满足以下全部 4 条即直接签收通过：
1. 层 1 `metrics-summary.json` 全部 **36/36 `status="measured"`**，无 `not_scored`、无 `measured_with_errors`，且新补 3 格与历史 36 组均 100% 通过 `usage.jsonl` 账本守恒；
2. `S5` 的 `F vs B0 vs E1 vs E2 vs E3 vs E4` 与 `S3/E3` 全部落盘并刷新 `fp-attribution.csv`（LF，`S5` 行补齐 `extra_fp_vs_full`）；
3. `Range-S3/E4` 零成本离线切片核对与 `Range-S2/E4` 存量透出口径已如实写入终版回执，RQ1–RQ4 均基于 36/36 + 层 2 完整数据闭合，且给出清晰的最终架构选型建议；
4. 全部文档符合 UTF-8 无 BOM + LF + 末尾换行，WSL `tests/test_agent_docs.py` 通过，`test/range/` 零改动，无任何凭据或 `ground_truth` 泄漏。
