# 增量扫描误报治理第 1 轮验收回执（交付 `gpt-6.2-astra`）

日期：2026-12-02\
轮次：第 1 轮\
验收结论：**不通过（P0 代码与单测基本达标，但实验矩阵未闭环且存在 2 处代码/证据缺口与 1 项重大实例模式增量过滤发现）**\
审阅对象：[执行回执](2026-12-02-incremental-scan-fp-execution-receipt.md) · [原执行计划](../plans/2026-12-02-incremental-scan-fp-optimization-plan.md) · `artifacts/incremental-fp-exp-20261202/`

---

## 一、四道门禁独立核验结果

| 门禁 | 状态 | 独立核验结论 |
|---|---|---|
| **门禁 1：P0 代码实现与契约核查** | **有条件通过（2 项小缺口待补）** | `P0-1`~`P0-4` 主体实现扎实、清晰且保持了既有工作区改动；但发现 `evidence.py` 对未达函数仍输出 `configured` 的小缺陷，且缺少真实运行下 `is_internal_diff_root: true` 的 `validator-slices-sample` 实证。 |
| **门禁 2：WSL 自动化测试与静态检查** | **通过** | 验收方在 WSL Linux 虚拟环境（`/home/zeal/.venvs/zscope-audit-fixes-20261104/bin/python`）独立复跑全部通过：240 + 28 项针对性 `pytest` 全部 passed，11 个改动文件 `compileall` 与 `mypy` 均零错误，`tests/test_agent_docs.py` 6 passed，`test/range/` 零改动。 |
| **门禁 3：实验真实性、隔离性与守恒核查** | **部分通过（覆盖严重不足）** | 已完成的 S6（6 组）与 S1/E2 账本守恒 100% 匹配（独立核对 `usage.jsonl` 与 `metrics-summary.json` 逐条吻合），环境合规且无 truth 泄漏；但矩阵 **29/36 项仍为 `not_scored`**，且 `fp-attribution.csv` 仅含 S6 两条误报，未完成有效归因覆盖。 |
| **门禁 4：效果达标与架构决策验收** | **不通过** | **RQ1–RQ4 均尚未闭合**：S6 基线 `extra_fp_vs_full = 0`（未复现“增量比全量误报高”的待测现象），S3 无召回终态数据，S5 无真模型实测，无法量化 P0 降误报幅度、无法检验 `custom_prompt` 贡献占比、也无法证明不掉召回。 |

### 本轮肯定项（无需返工）
1. **P0 核心代码质量高**：
   - `zscope/config/function_entry.py` 的 `classify_entry_root()` / `entry_root_context()`（含旧清单 `semantic_root:` 兼容）、`diff_impact.py` 的 hunk 坐标解析与基于变更语句的 `_changed_semantic_snippet()` 意图分类 + 零入口 `triage_only` 处理、`parallel_analyzer.py` 的 `_run_scan_validation_queue()` 入口暴露透传与 `_annotate_canonical_diff_items()` 归因恢复、`evidence.py` 的内部增量根 `validation_requirements` 分流与 `__batch__` 修复、`runner.py` 的 `_externally_reachable()` 与 `security_map.py` 的内部根保护，均逐行审阅确认合理。
   - S6/E2 实测验证了 P0-4：`tally` 的告警在 canonical projection 下正确标注了 `diff_relevance="incremental"` 与 `diff_relevance_granularity="changed_function_untouched_line"`（而 B0/E1 均丢失为 `unscoped`）。
   - S6 实测初步验证了 E3/E4 方向：`S6/E3` 成功消除存量误报（1 → 0）；`S6/E4` 将无关 `main` 排除出验证队列，耗时从 113.7s 降至 19.7s、Token 从 151,202 降至 624。
2. **实验纪律与诚实披露到位**：
   - 遇到完整 Range 612 验证组烧 Token 问题时及时暂停、未用 fake 数据凑数、未打开 Range truth、如实分离披露错误模型试跑与暂停成本，做法专业且值得肯定。

---

## 二、本轮发现的关键问题与必须定位的架构事实

### 问题 1（重大架构发现 — 解释为何 Range 增量扫描产生 612 个验证组）
审阅 `zscope/orchestration/parallel_analyzer.py:4272-4307`（`_run_scoped_fast_static_pass`）及 `runs/S6/E2/report.json` 后确认：
- **在 C/C++ 实例模式下，`_run_scoped_fast_static_pass` 会遍历整个编译数据库的全部 `project_scopes` 并将全项目所有候选登记到全局 Ledger，随后 `_run_scan_validation_queue()` 对全部 cluster 一视同仁执行 LLM 验证——完全没有按 `--diff-base` 增量范围过滤待验证队列！**
- 实证：
  - `S6/E2` 规划器只选中了 1 个入口 `sample_0`，但全局验证队列仍然花了 11 次 LLM 调用（151,202 token）去验证根本不可达的 `main`（`src/main.c:3`，`reachability_status: "unknown"`）；
  - 完整 Range 的 `S3/B0` 与 `S3/E2` 因此各产生 **612 个验证组**（实质上每次 `--diff-base` 都在跑全量 Range 扫描），导致 7 个队列暂停前就消耗了 6.4M token。
- **工程启示**：Z-Scope 实例模式本来就已经具备“全项目静态底座”，但缺少 `E4` 在 `_run_scan_validation_queue()` 处的 **Diff-Informed 验证准入过滤**。这使得当前产品增量模式既不省钱、又混入大量无关函数的存量告警。

### 问题 2（代码小缺陷 — `evidence.py` 对未达函数误标 `configured`）
核查 `artifacts/incremental-fp-exp-20261202/runs/S6/E2/validator-slices-sample/1.json:39-52`：
- 该候选（`main`, `src/main.c:3`）的 `entry_identity: null`, `reachability_status: "unknown"`, `analysis_entry == ""`；
- 虽然 `validation_requirements` 已正确省略 6 条 `public_trigger` 规则（`has_root=False`），但 `canonical_occurrence` 仍输出：
  ```json
  "entry_exposure": "configured",
  "entry_origin": "configured"
  ```
- **修改要求**：在 `zscope/core/validation/evidence.py` 中，当 `not analysis_entry`（例如批处理队列中 `reachability_status` 为 `unknown`/`unreachable` 且没有绑定具体入口）且候选/上下文未提供显式结构化 `entry_exposure` 时，不得 fallback 为 `"configured"`，应输出 `"entry_exposure": "unknown"`、`"entry_origin": "unreached"`（并补充对应单测）。

### 问题 3（证据缺口 — 缺少真实运行的 `is_internal_diff_root: true` 切片）
- `S6/E2` 选中的是外部根 `sample_0`，且 `tally` 被 V0 确定性证明（`clang_value_range_v12`）短路、未调用 LLM Validator，导致所有已保存的 `validator-slices-sample/` 中**没有任何一条真实运行切片展示 `is_internal_diff_root: true`、`upstream_context_callers` 与内部根 `validation_requirements`**。
- 此外，也正因 `S6` 的 `tally` 误报由 V0 确定性证明直接确认（不走 LLM 内部根判断），导致 `S6` 的 `B0` 相对 `F` 额外误报为 0，未能检验 P0-1/P0-2 对 LLM Validator 误报的压制效果。

### 问题 4（实验矩阵未闭环 & 需控制成本完成有效对照）
- 当前 `metrics-summary.json` 仅有 S6 与 S1/E2，无法回答 RQ1–RQ4。
- **无需也禁止**在完整 141-bug Range 工程上硬跑 30 组 612-cluster 全量验证（既无必要又浪费数千万 Token）。请按下方第 2 轮分层实验方案执行，用可控成本拿到决定性、无歧义的实测证据。

---

## 三、第 2 轮必须完成的整改与实验清单（明确可验收目标）

### 任务 A：小缺陷补丁（P0 补齐）
1. **修复 `evidence.py` 无入口根时的暴露度默认值**：`not analysis_entry` 且无显式 `exposure` 时输出 `entry_exposure="unknown"`、`entry_origin="unreached"`，不输出 `"configured"`；在 `tests/test_parallel_shared_semantics.py` 或 `tests/test_validation_runner.py` 补一条单测。
2. **统一 `fp-attribution.csv` 换行为 LF**（当前为 CRLF），确保全部新生成文本产物换行风格一致。

### 任务 B：双层受控真实模型实验（成本可控、必须闭合 RQ1–RQ4）

为避免在 612-cluster 全量 Range 上空烧 Token，同时又验证真实完整 Range 场景，第 2 轮实验拆分为 **层 1（紧凑多文件完整 6×6 矩阵）** 与 **层 2（完整 Range 上的 E4 实测闭环）**：

#### 层 1：紧凑受控多文件 C 工程上的完整 `S1–S6 × (F, B0, E1, E2, E3, E4)` 实测
- **规模控制**：每个场景均为真实多文件 C 工程（带 `CMakeLists.txt`、真实链接记录、SVF/Saber 与原生 Clang indexer，位于 WSL 原生文件系统），控制单场景验证 cluster 数在 **3~20 个**，使整套 6 场景矩阵总消耗控制在合理预算内（预计 ~1M–2M token 左右）。
- **场景构造必须真正命中被测机制（关键要求！）**：
  - **S1（内部函数 Trivial/日志/注释改动）**：在含守卫与敏感词法的内部函数中改注释或纯无副作用日志。验证 `B0` 会触发扫描（甚至报错），而 `E2` 归为 `triage_only`（0 入口、0 LLM 调用、0 误报）。
  - **S2（跨函数生命周期/持锁等价小重构 — 必须走 LLM 验证而非 V0 短路！）**：构造内部 helper 操作共享状态/解锁或分配对象（例如：调用方持锁后调内部 helper 解锁/写共享字段，或另一外部 API `destroy()` 负责配对释放），对内部 helper 做安全微改。验证局部切片/伪入口下的 `B0` vs `E1` vs `E2` vs `F` vs `E4` 差异。
  - **S3（正例召回 — 真实引入 2~3 个不同家族的新缺陷）**：在含真实外部入口的多文件 C 工程中，通过 diff 引入真实可控缺陷（如删除边界校验导致越界拷贝、删除错误路径 `free`/`fclose`、或删除解锁），验证 `E2`/`E3`/`E4` 的 `incremental_tp_recall` **不低于 `F` 与 `B0`**。
  - **S4（含存量缺陷函数的无关行修改）**：函数内已有存量缺陷（或存量告警），diff 只修改同一函数里的无关分支/行。验证 `E2` 正确标注 `changed_function_untouched_line` 而非 `changed_line`，且 `E3`（Baseline 差分）将其准确归为存量并扣除。
  - **S5（高扇出受保护内部 Helper — 必须避开 V0 确定性短路，真正进入 LLM Validator！）**：
    - 保留 10~12 个公开 API wrapper，每个 wrapper 先做严格边界检查（如 `len <= sizeof(dst)` / `idx < 16`）与持锁，再调用同一个内部 helper（例如做数组索引/缓冲拷贝/共享状态更新，**不要用会直接触发 V0 `clang_value_range` 短路的 `calloc(n, sizeof(*p))`**）；
    - 验证：`B0` 将该内部 helper 选为根却按 `public_trigger` 验证（观察是否产生相对 `F` 的 `extra_fp_vs_full`）；`E1` 仅改 prompt；`E2` 显式标记 `is_internal_diff_root: true` + `upstream_context_callers` + 内部根验证要求，并在 `runs/S5/E2/validator-slices-sample/` 中**真实抓到含 `is_internal_diff_root: true` 与 `upstream_context_callers` 的 `evidence_slice_v3` JSON**！
  - **S6（独立纯安全多文件重构）**：若沿用现有 S6，可保留已有 6 组有效实测数据（或补充一个不含 V0 短路缺陷的纯安全函数，明确区分确定性规则自身误报 `R2` 与增量模式引入的误报）。
- **要求**：层 1 的 `S1–S6 × (F, B0, E1, E2, E3, E4)` 全部 36 组须为 `status: "measured"`（`not_scored` 必须为 0），每条 FP 都在 `fp-attribution.csv` 中完成 `R1–R6` 实证归因。

#### 层 2：真实完整 Range 仓上的 `E4`（Diff-Informed 队列过滤）验证（解决 612-cluster 瓶颈）
- 在不修改仓库 `test/range/` 的前提下，于 WSL 原生临时 git 仓中对 **真实完整 Range**（141 缺陷、612 cluster 底座）执行 3 个轻量实测对照（**绝不跑 612 全验证队列**）：
  1. **Range-S1（注释改动）**：`E2`（零入口、0 LLM 调用、0 误报）；
  2. **Range-S2（`src/lifecycle.c` 局部安全修改）**：执行 `E4`（全量静态底座 + Diff-Informed 队列过滤），记录 `admission.json` 中 `total`（~612）→ `admitted`（应大幅收敛）的真实缩减比、Token、耗时与误报数；
  3. **Range-S3（在独立公开入口或局部调用链下引入 2 个明确清理缺陷，避免把 `main` 全图 612 个 cluster 全部拉进 `affected_paths`）**：执行 `E4`，验证在完整 Range 底座上既能把验证队列从 ~612 缩减到个位数/十位数，又能**100% 检出新增的 2 个真实缺陷**，并记录真实 Token 与耗时。
- 在总结报告中明确对比 `E2`、`E3`、`E4`：结合层 1 全矩阵与层 2 完整 Range `E4` 实测，给出**中期默认增量架构选型建议**（特别是说明：是否应把 `E4` 的冻结队列 Diff-Informed 准入过滤直接产品化进 Z-Scope 实例模式的 `--diff-base` 流程，并说明与 `E3` Baseline 差分的组合方式）。

---

## 四、第 2 轮验收硬门禁（签收标准）

1. **代码与测试**：`evidence.py` 未达函数 `entry_exposure="unknown"` 修复到位；新增单测与全部既有针对性 WSL `pytest` / `compileall` / `mypy` / `test_agent_docs.py` 全绿；`test/range/` 零改动；工作区既有无关改动完整保留。
2. **真实内部根切片实证**：`runs/S5/E2/validator-slices-sample/`（及/或 S2/E2）中存在至少 1 条真实运行的 `evidence_slice_v3` JSON，清晰展示 `is_internal_diff_root: true`、`entry_is_external_root: false`、`upstream_context_callers` 非空、`diff_context` 含真实 hunk、且 `validation_requirements` 使用内部根约束（不含 `as the public trigger`）。
3. **层 1 全矩阵闭合**：`metrics-summary.json` 中层 1 全部 `S1–S6 × (F, B0, E1, E2, E3, E4)` 均为 `measured` 且 100% 通过 `usage.jsonl` Token/调用守恒核验；明确量化 RQ1–RQ4（包括 `B0` vs `E1` vs `E2` vs `F` 的 `extra_fp_vs_full` 对比与 `S3` 的 `incremental_tp_recall` 无退化）。
4. **层 2 完整 Range `E4` 实证**：归档完整 Range 上 `Range-S1/E2`、`Range-S2/E4`、`Range-S3/E4` 的 `admission.json`、`report.json`、`usage.jsonl`，证明验证队列规模相对 612 显著收敛且 S3 新增漏洞召回完整。
5. **归因与交付规范**：`fp-attribution.csv`（LF 换行）逐条完成 `R1–R6` 归因；所有实验明确标注 `development_only=true`、`formal_eligible=false`；无任何 API Key 或私有凭据泄漏；输出更新后的执行回执供第 2 轮验收。
