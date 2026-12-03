# 增量扫描误报治理第 3 轮终验回执（交付 `gpt-6.2-astra`）

日期：2026-12-02\
轮次：第 3 轮（终验）\
验收结论：**通过（全量 4 项终验签收标准及前两轮永久签收项全部达标，本任务正式结项签收）**\
审阅对象：[第 3 轮执行回执](2026-12-02-incremental-scan-fp-execution-round3.md) · [第 2 轮验收回执](2026-12-02-incremental-scan-fp-acceptance-round2.md) · `artifacts/incremental-fp-exp-20261202/round3/`

---

## 一、四项终验签收标准独立核验结果

验收方在 WSL Linux 虚拟环境（`/home/zeal/.venvs/zscope-audit-fixes-20261104/bin/python`）独立核验了 `round3/` 全部原件、45 条 `runs-index.json` 索引路径、36 + 3 组对照账本、全部物理 `usage.jsonl` 账本、30 行逐条归因表、离线切片核对原件与工作区状态：

| 第 3 轮终验标准 | 状态 | 独立核验结论 |
|---|---|---|
| **标准 1：层 1 全矩阵 36/36 `measured` 与 100% 账本守恒** | **通过** | `round3/metrics-summary.json` 标注 `development_only=true`、`formal_eligible=false`，层 1 全部 **36/36 `status="measured"`**（0 `not_scored`、0 `measured_with_errors`）；36 组层 1 + 3 组层 2 对照账本均与实际 `usage.jsonl` **0 mismatch**；`runs-index.json` 全部 **45 条路径**（36 对照 + 3 完整 Range + 6 BASE）均存在有效 `report.json` 与 `usage.jsonl`；`S3/E3/usage.jsonl` 经逐字节校验等于 `S3/BASE` 与 `S3/E2` 账本直接拼接；`cost-reconciliation.json` 全部物理账本独立复算 **0 mismatch**（截至第 2 轮层 1 `617 calls / 7,929,306 tokens` + 第 3 轮新增 `113 calls / 1,531,913 tokens` = 累计 `730 calls / 9,461,219 tokens`，含历史预留保守上界 `9,515,911`；层 2 `177 calls / 4,384,342 tokens`）；未重跑任何已签收项。 |
| **标准 2：`S5` 全对照与 `S3/E3` 落盘及 `fp-attribution.csv` 刷新** | **通过** | 独立读取新报告确认：`S5/B0`（46 calls / 595,547 tokens）0 `investigation_error`、0 `confirmed`、1 `needs_review`（`finish_sample:18` `clang_cfg_return_with_lock_held`）；`S5/F`（54 calls / 752,474 tokens）0 `investigation_error`、双视图 0 误报；`S3/BASE`（13 calls / 183,892 tokens）完整落盘；`S3/E3` 离线派生保留全部新增缺陷（`confirmed 1/2`、`with_review 2/2`）。`round3/fp-attribution.csv` 共 **30 行**，与 `metrics-summary.json` 中全部确认+待复核原始误报总数（30）完全吻合，且 4 行 `S5` 记录均已补齐 `extra_fp_vs_full=True`。回执中六方案汇总表（`F/B0/E1/E2/E3/E4` 的双视图误报、额外误报、调用、Token、耗时）逐项复算与 `metrics-summary.json` 精确一致。 |
| **标准 3：完整 Range 零成本离线核对、存量透出口径与 RQ1–RQ4 闭环** | **通过** | `round3/offline-evidence-audit.json`（`provider_calls=0`）完整固化了三项关键事实：(1) `S3/F` 与 `Range-S3/E4` 在 `sample_heap:7` 与 `sample_stream:17` 首次 V3 验证中均为 4 事实 / 0 边 / 10 目录引用 / 4/4 可读 / 0 关键遗漏，证实 E4 队列过滤（`614 → 5`）未删减首次验证证据，两条注入缺陷均获模型 `verified`（`with_review 2/2`），`confirmed 0/2` 系下游程序证明重放门禁（`required_roles_not_replayable:exit[,ownership]`）所致；(2) `rule_sink_audit` 如实留证 `error_path_allocation_not_released` 将第 4 行 `if (!record) return -1;` 误绑为 sink；(3) `confirmed_granularity` 明确揭示 `Range-S2/E4`（4 条存量确认）与 `S4/E4`（1 条存量确认）的 `diff_relevance_granularity` 均为 `null`，清晰解释了 `pre_existing_leaked_as_incremental=0` 的计分口径与实际存量透出。RQ1–RQ4 基于双视图如实闭合，架构建议稳健克制。 |
| **标准 4：文档规范、隔离性与仓库卫生** | **通过** | `execution-round3.md`、`round3/README.md`、`round3/fp-attribution.csv`、`artifacts/incremental-fp-exp-20261202/README.md` 经字节核查均为 UTF-8 无 BOM + LF + 末尾换行；WSL 运行 `tests/test_agent_docs.py` **6 passed**；本轮未改动产品源码与单测（延续第 2 轮已永久签收的 P0 代码及 182 passed WSL `pytest`、`compileall`、`mypy`）；`test/range/` 保持零改动；全目录正则扫描确认 0 凭据与 0 `ground_truth` 泄漏。 |

---

## 二、全三轮最终交付清单与非阻塞勘误留档

### 最终交付确认
1. **已落地的产品优化（P0-1 ~ P0-4 + 无入口暴露度补丁）**：
   - `zscope/config/function_entry.py`、`zscope/orchestration/diff_impact.py`、`zscope/orchestration/parallel_analyzer.py`、`zscope/core/validation/evidence.py`、`zscope/core/validation/runner.py`、`zscope/semantics/security_map.py` 及配套单测（前两轮已逐行审阅并通过 WSL `pytest`、`compileall`、`mypy` 永久签收）。
2. **完整实验结论与唯一汇总入口**：
   - 执行回执：[2026-12-02-incremental-scan-fp-execution-round3.md](2026-12-02-incremental-scan-fp-execution-round3.md)
   - 实验汇总入口：`artifacts/incremental-fp-exp-20261202/round3/README.md`
   - 核心实证结论：
     - **确认视图下**，六场景原增量 `B0` 相对全量 `F` 额外确认误报合计为 `0`（Z-Scope v3 的程序证明重放门禁已挡住绝大多数未证假设晋级）；增量引入的额外噪音主要落在 **人工待复核队列（`with_review`）** 与 **无效模型调用成本**（如 `S5/B0` 多出 1 条 `finish_sample` 待复核误报、`S1/B0` 对纯注释改动浪费 17 次调用 / 190,017 Token）。
     - **默认架构定案**：保留 `E2`（完整 P0）作为默认增量流程；在实例模式下按可选策略推进 `E4`（队列缩减 97.5%–99.2%，但产品化前须回填 `diff_relevance_granularity` 并增加高扇出/多轮调查预算上限）；存在同构建身份的兼容 Base 时叠加 `E3` 区分新增与存量告警。

### 非阻塞勘误留档（无需返工）
- `docs/reports/2026-12-02-incremental-scan-fp-execution-round3.md` 第 53 行（紧凑 S3 表格中 `E1` 一行）写为“第 7 行实际提前退出”；验收方核对 `round2/runs/S3/E1/report.json` 原件确认，`S3/E1` 晋级 `confirmed` 的 1/2 实际为 **`sample_stream` 第 17 行实际提前退出**（`sample_heap` 第 7 行停留在 `needs_review`）。二者同属 `clang_cfg_acquire_without_release_on_exit` 的真实提前退出确认，且 `S3/E1` 确已正确拒绝第 4 行误绑 sink（与 `offline-evidence-audit.json` 一致），不影响任何指标、召回统计或架构结论，在此留档备查即可，无需再开第 4 轮。

### 独立留档的后续工程线索（超出本任务范围，供后续单独立项）
1. 修正 `error_path_allocation_not_released` 规则将分配失败早退分支 `if (!record) return -1;` 误绑为 sink 的候选构造缺陷；
2. 补齐 `clang_cfg_acquire_without_release_on_exit` 在程序证明重放阶段的 `exit` / `ownership` 可重放证据，降低真实泄漏被滞留在 `needs_review` 的比例；
3. 若产品化实例模式 `E4` 准入过滤，须同步保留 `diff_relevance_granularity` 标注并配置调用链深度/迭代成本护栏。
