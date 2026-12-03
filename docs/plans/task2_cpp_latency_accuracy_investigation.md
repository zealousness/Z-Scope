# 任务书 2：C/C++ 扫描耗时异常调查落地、性能根因修复与精度/召回诊断方案

- **执行开发方**：`gpt-6.2-astra`（仅负责按本任务书落地可观测性埋点、已确诊 P0 耗时/并发/异常根因修复、离线诊断脚本开发及小规模定向自测，并提交结构化自测回执）
- **独立审查与最终验收方**：主审核 Agent（负责代码审查、独立诊断复核、受控对照实验验收与签发最终结论）
- **适用范围**：Z-SCOPE C/C++ 调度、并发配置、分层发现、验证队列、LLM 客户端与离线诊断脚本（`zscope/config/`、`zscope/orchestration/`、`zscope/core/validation/`、`zscope/framework/llm_client.py`、`zscope/retrieval/validation_facts.py`、`scripts/`）
- **范围硬边界**：**严禁执行完整 Range Benchmark（动辄数小时~24小时）**；所有对照自测只能在构造小工程或 ≤15 个代表入口的固定小集上完成。

---

## 0. 给 `gpt-6.2-astra` 的强约束与反模式红线（必须逐条遵守）

1. **严禁有害的防御性实现**：
   - **禁止**为了“降耗时”而偷偷跳过候选、截断队列、加硬 token 上限中断扫描、或放松 Validator/claims 证据门禁（产品运行时无 scan-wide token 硬上限，不可用丢失召回换速度）。
   - **禁止**加宽泛 `try/except Exception: pass` 把线程池异常、超时、HTTP 400 或埋点错误静默吞掉；所有异常必须显式分类记账。
   - **禁止**用冗余的全局变量、多层包装器、或未请求的 feature flag / 环境变量开关堆砌复杂度；所有埋点应直接复用现有 `scan_metrics` / `ScanTokenUsageLedger` / 报告 metadata。
   - **禁止**在改造并发逻辑时破坏线程安全（例如多线程竞写共享 `dict`/`list`、SQLite 写冲突、或取消令牌 `CancellationToken` 无法传播），也不允许用一把粗粒度全局锁把线程池又变回事实串行！
2. **严禁篡改历史数据与评分口径**：
   - **禁止**修改 `docs/reports/benchmarks/` 下任何既有报告、JSON、CSV，也不得修改 `test/range/benchmark/ground_truth.json` 或放宽评分匹配规则。
   - **禁止**捏造、外推或手填对照实验数字；所有对比数据必须来自 WSL 实际运行脚本的真实原始输出。
3. **严禁范围蔓延与不规范环境执行**：
   - **禁止**改动 `zscope/agents/*/AGENT.md` 或对无关文件跑全仓格式化。
   - 所有 Python 测试、诊断脚本与 `compileall`/`mypy` **一律在 WSL Linux 虚拟环境执行**，严禁用原生 Windows Python 形成结论。
   - **禁止**替验收方签发“最终验收通过”。

---

## 1. 现状铁证与已定位根因基线（不要重复猜测，直接基于以下事实展开）

### 1.1 实测异常数据基线（6.09 KLOC 的 `test/range`）

对比 `v33_release_final2`（2026-08）与 `20261106-three-depth-review`（2026-11）的归档实测数据：

| 指标 | v33 (2026-08, GLM-5.1) | Fast (2026-11) | Balanced (2026-11) | Deep (2026-11) |
|---|---:|---:|---:|---:|
| 扫描墙钟耗时 | 2,106s（35 min） | **9,931s（2.76 h）** | **34,391s（9.55 h）** | **85,148s（23.65 h）** |
| LLM 累计 `duration_ms` | —（184 calls） | 14,709s（607 calls） | 42,895s（4,160 calls） | 84,233s（7,456 calls） |
| 实测有效并行度 | 1.48x | **1.48x**（配置写了 8 workers） | **1.25x** | **0.99x** |
| 总 Token | 1.39M | 6.85M | 108.22M | 210.88M |
| V0 确定性裁决数 | 95 | 32 | ~36 | ~32 |
| Confirmed TP / GT | 86 / 136（63.2%） | **65 / 141（46.1%）** | **79 / 141（56.0%）** | **82 / 141（58.2%）** |
| Actionable Precision | **97.73%** | **77.38%**（raw FP 19） | **69.91%**（raw FP 34） | **68.33%**（raw FP 38） |
| Root-cause Precision | 100.0% | 97.01%（eff FP 2） | 88.76%（eff FP 10） | 87.23%（eff FP 12） |
| 宿主机资源 | — | 正常 | 正常 | **32 核 CPU 峰值 3.29%，RSS 3.15 GiB，OOM=0** |

### 1.2 已确诊的 6 大耗时异常主因（源码精确落点）

1. **`execution.max_workers: 8` 未接线（`DECLARED_ONLY`），Validator 被静默锁死在 2 worker**：
   - `zscope/config/v3.py:712-716` 明文声明 `execution.max_workers` 为 `DECLARED_ONLY`（`"scheduler wiring is pending; effective concurrency uses concurrency settings"`）。
   - `test/range/zscope.benchmark.yaml:27-32` 只写了 `execution.max_workers: 8` 而未写 `concurrency.validator_workers`，运行期静默回落到 `zscope/config/config.py:364` 的 `validator_workers = 2`、`evidence_completion_workers = 2`、`llm_max_inflight = 4`，与实测并行度 `1.48x / 1.25x` 严丝合缝。
2. **Deep `HierarchicalDiscovery.run()` 完全单线程串行 + 164 次 120s 单元超时雪崩**：
   - `zscope/orchestration/hierarchical_discovery.py:705` 为纯串行 `for unit in units:`（并发度 = 1），连完全独立的叶子函数单元也逐个串行；每单元 `timeout` 为 `active_investigation_timeout_seconds = 120s`（`parallel_analyzer.py:2900`），`max_iterations = 50`。
   - 实测仅 `active_discovery` 一个阶段就耗掉 **42,811.56s（11.89 小时，占 Deep 总时长一半）**，触发 **164 次 `unit_deadline_exceeded`**，且其中成功 LLM 累计 `duration_ms` 仅 `20,207s`（5.61h），存在 **22,604s（6.28 小时）未记账墙钟黑洞**（需靠本任务埋点查清其构成：超时中止前等待 / backoff sleep / `require_current` 重复哈希 / 序列化开销）。
3. **推理模型 8192 输出截断率极高（27%）+ 单次延迟极端长尾**：
   - Fast 607 次调用均耗 24.2s，其中 **123 次**撞上 `max_tokens: 8192` 的 `finish_reason=length`（均耗 **52.3s**，总计 `6,430s`），又引发 **152 次**关 thinking 的二次 repair 调用（`799s`）；Deep 截断 216 次（`12,461s` ≈ 3.46h）。
4. **V3 无差别全量准入造成调用风暴**：
   - `zscope/core/validation/runner.py:911-928` 计算了 `readonly_closable_gap` 却未用于准入过滤，导致 Balanced 422/458 eligible（343 进 V3，发 3,539 calls / `26,838s`），Deep 606/638 eligible（529 进 V3，发 5,548 calls / `40,828s`）。
5. **验证前串行 `_prepare_issue_for_validation` + 外部 `clang`/`preprocessor_current` 重复执行**：
   - `zscope/core/validation/runner.py:393-396` 在启动 `ThreadPoolExecutor` 前用单线程循环逐条执行 `_prepare_issue_for_validation`（含 `_build_evidence_pack` 及 `_review_enabled()` 下的 `ReviewClaimChecker.prepare()`/`check()` + `validation_facts.py:59-85` 的 `preprocessor_current()` 外部 `clang` 子进程）。
6. **`retry_until_available: true` 无界退避等待 + HTTP 400 参数错盲目重试**：
   - `zscope/framework/llm_client.py:1900-1939` 的 cooldown/backoff sleep 不计入成功 `duration_ms`；Deep 发生 154 次失败请求（`3,637s`，其中 23 次是不可重试的 `HTTP 400: max_tokens rejected`）。

### 1.3 已确诊的准确率下降与召回率低下核心归因（供诊断脚本建模）

- **准确率下降（98.85% → 77.4% / 69.9% / 68.3%）五大原因**：
  1. **73.6% raw FP（67/91 条）为同根重复/通用 wrapper 冗余上报**（`truth_covered_additional`）；
  2. **V3 自主调查准确率不足 50%**（Deep V3 确认 35 条仅 17 TP、18 raw FP），放宽多轮调查产生确认偏差；
  3. **编译级基础事实缺失导致源码级硬 FP**（内嵌 `char[64]` 数组误认堆指针、`NULL` 失败分支误报泄漏、未跨 callee 回放 `MAX_TASK_SIZE` 上限、正常 `UNLOCK` 方向错位、`raw+8` 偏移返回误报泄漏）；
  4. **入口威胁模型漂移**（把公开头文件 + 本地 `proven_absent` 直接当外部攻击者配额漏洞，把未知回调当死锁）；
  5. **V0 裁决率萎缩（95 → 32）+ 模型切换**（更多候选暴露在无程序护栏的模型自由裁决下）。
- **召回率低下（Fast 46.1% / Balanced 56.0% / Deep 58.2%）四大断层**：
  1. **底层候选真缺口（12~16 GT）**：伪 CFG 多行/API 漏匹、实验规则关闭（`CWE-415/366` 等）、缺跨入口并发/跨函数容量关系；
  2. **假性候选覆盖**：命中相邻弱问题被合理拒绝后，真实根因彻底丢失（如 `ISSUE42-028`、`RANGE-045`）；
  3. **验证证据转交误杀与执行异常**：`claims.py` 因 `FACT_V3` 丢失/角色未回放误杀已 `verified` 候选；Deep 118 次协议解析错、18 次 0 轮 `investigation_exhausted`、主动发现 180 候选 0 确认；
  4. **模型误拒与滞留**：5~7 个真漏洞被 `rejected_with_evidence` 错误否决（如 `RANGE-017` 威胁模型反转），35~60 个已覆盖 truth 滞留 `needs_review`。

---

## 2. 详细工作包设计与实施要求（WP-T2-1 – WP-T2-4）

---

### WP-T2-1：全阶段耗时与并发/锁/外部子进程可观测性埋点

**目标**：让任何一次 C/C++ 扫描结束后，无需翻原始日志即可精确定量“每一秒消耗在哪（特别是补齐 6.28 小时黑洞）”，且在低开销下不干扰正常扫描语义。

#### 1.1 互不重叠的全阶段墙钟切片（`metadata.phase_timings_seconds`）
- **定位文件**：`zscope/orchestration/parallel_analyzer.py`、`zscope/orchestration/scan_session.py`、`zscope/core/validation/runner.py`、`zscope/orchestration/hierarchical_discovery.py`。
- **必须输出的精确字段**（单调时钟 `time.monotonic()` 计量，校验可加总对齐 `scan_wall_seconds`）：
  - `indexing_and_clang_s`（细分 `clangd_base_s`、`derived_rebuild_s`、`native_indexer_s`）
  - `svf_total_s`（细分 `bitcode_build_s`、`wpa_ander_s`、`saber_s`）
  - `static_candidate_pass_s`（细分 `local_engines_s`、`graph_units_s`、`backend_signals_s`）
  - `hierarchical_discovery_s`（细分 `leaf_functions_s`、`feature_compose_s`、`module_compose_s`、`unit_timeout_wasted_s`、`require_current_checks_s`、`cache_io_s`）
  - `validation_prepare_s`（细分 `evidence_pack_s`、`review_fact_store_prepare_s`、`v0_proof_s`）
  - `validation_v1_s`、`validation_v2_s`、`validation_v3_s`、`validation_explainer_s`
  - `report_dedup_and_persist_s`
  - `unaccounted_gap_s = max(0.0, scan_wall_seconds - sum(top_level_phases))`（强制暴露统计缺口，绝不允许静默隐藏）。

#### 1.2 并发配置真实快照与轻量化并发/锁争用画像
- **定位文件**：`zscope/orchestration/parallel_analyzer.py`、`zscope/core/validation/runner.py`、`zscope/framework/llm_client.py`。
- **具体要求**：
  1. 在扫描启动日志与 `metadata.effective_concurrency` 中如实写入全部实际生效并发值：`entry_workers`、`validator_workers`、`evidence_completion_workers`、`svf_workers`、`llm_max_inflight`、`base_url_max_concurrent_requests`、`hierarchical_workers`，以及用户配置的 `execution.max_workers`。
  2. 新增轻量后台采样器（1 秒周期，随扫描结束干净 stop，无文件句柄泄漏，零额外依赖），输出到 `metadata.concurrency_profile`（及可选写 `concurrency_timeline.jsonl`）：
     - `avg_active_validator_workers` / `max_active_validator_workers`
     - `avg_inflight_http_requests` / `max_inflight_http_requests`
     - `avg_waiting_on_cooldown_or_backoff` / `max_waiting_on_cooldown_or_backoff`
     - `effective_llm_parallelism = sum(llm_duration_ms) / 1000.0 / max(scan_wall_seconds, 1e-6)`。

#### 1.3 LLM 客户端非活跃等待、截断与失败细分类埋点
- **定位文件**：`zscope/framework/llm_client.py`、`zscope/framework/llm_usage.py`。
- **具体要求**：
  1. 在 `LLMClient` 统计并上报至扫描 usage 汇总：
     - `total_backoff_sleep_ms`（重试退避 sleep 累计时长）
     - `total_cooldown_wait_ms`（endpoint 限流 cooldown 等待累计时长）
     - `total_semaphore_wait_ms`（并发信号量排队等待时长）
     - `http_error_breakdown`（按 HTTP 状态码 + 脱敏错误类别计数，明确区分 `400_max_tokens_exceeded`、`400_schema_invalid`、`429_rate_limit`、`5xx_server_error`、`timeout`、`transport_error`，绝不把 400 混成通用 `provider_request_failed`）。
  2. 确保每个 `LLMUsageEvent` 带上 `candidate_uid` / `validation_cluster_uid` / `unit_id` / `attempt`（修补 2026-11-06 复盘中“顶层 `candidate_uid` 为空”和“主动发现局部摘要漏算超时单元 token”的统计缺口），严格保持 `conservation_passed=true` 且分开计量 `provider_reported_tokens` 与 `estimated_failed_tokens`。

#### 1.4 外部子进程调用计数与耗时审计
- **定位文件**：`zscope/retrieval/validation_facts.py`、`zscope/retrieval/indexing_runtime.py`、`zscope/retrieval/clang_tooling_evidence.py`。
- **具体要求**：
  - 记录各类外部命令（`clang_ast_dump`、`clang_cfg_dump`、`clang_preprocessor_probe`、`zscope_clang_indexer`、`wpa`、`saber`、`llvm_link`）的**调用次数、缓存命中次数、总耗时与最大单次耗时**，写入 `metadata.subprocess_profile`，直接暴露是否存在按候选重复拉起 `clang -E` / `CompleteFactStore` 的问题。

---

### WP-T2-2：已确诊 P0 耗时/并发/异常根因的精准修复

**目标**：在不削弱任何验证质量门禁、不跳过候选的前提下，消除代码里已坐实的并发锁死、单线程串行、盲目重试与重复准备瓶颈。

#### 2.1 接通 `execution.max_workers` 到有效并发调度（消除配置陷阱）
- **定位文件**：`zscope/config/v3.py`、`zscope/config/support.py`、`zscope/config/config.py`。
- **具体改造**：
  - 明确且单一的并发解析规则（不做两套矛盾逻辑）：
    - 当用户配置了 `execution.max_workers = W` 且**未显式配置**对应 `concurrency.*` 子项时：
      - `entry_workers = W`
      - `validator_workers = W`
      - `llm_max_inflight = max(W, configured_base_url_max_concurrent)`（不超过 endpoint 声明的 `base_url_max_concurrent_requests`）
      - `evidence_completion_workers = min(W, 4)`
    - 若用户**显式配置**了某个 `concurrency.*` 字段，以显式字段为准。
  - 将 `zscope/config/v3.py:712-716` 中 `execution.max_workers` 的 `WiringNote` 由 `DECLARED_ONLY` 更新为 `WIRED` 并同步对应配置测试。
  - **禁止**无视 `base_url_max_concurrent_requests` 硬开过高并发打爆模型网关。

#### 2.2 `HierarchicalDiscovery.run()` 叶子函数层并行化 + 统计修复
- **定位文件**：`zscope/orchestration/hierarchical_discovery.py`、`zscope/orchestration/parallel_analyzer.py`。
- **具体改造**：
  1. 将 `hierarchical_discovery.py:705` 的单线程 `for unit in units:` 拆为分层调度：
     - **Layer 1（叶子函数 `level == "function"`）**：彼此无数据依赖，使用有界 `ThreadPoolExecutor(max_workers=hierarchical_workers)`（默认取 `min(validator_workers, 8)`）并行执行；
     - **Layer 2（`feature` 聚合单元）**：依赖所含叶子函数摘要，同层各 feature 间可并行；
     - **Layer 3（`module` 聚合单元）**：依赖 feature/叶子摘要，按拓扑顺序执行。
  2. **线程安全与确定性硬要求**：
     - 共享 `summaries`、`result["candidates"]`、`result["gaps"]`、`result["reuse"]` 写入受局部细粒度锁保护，最终按稳定 `unit["id"]` 排序组装，确保多线程不引入结果顺序抖动；
     - 取消令牌 `parent_token` 取消时立即停止提交新单元并优雅退出；
     - `require_current()` 在大批量叶子单元并行时改为**有界间隔/代次复核**（或在批前+批后及每单元提交结果时核对已缓存的输入摘要），避免每单元反复全盘重算所有源文件 SHA-256 拖慢 IO；
     - 修复 `unit_deadline_exceeded` 时局部摘要统计丢失已完成轮次 token 的问题（`tokens` 统一对齐账本或明确区分 `completed_unit_tokens` 与 `ledger_total_tokens`）。

#### 2.3 修复 `LLMClient` 对不可重试 HTTP 400（`max_tokens` 超限）的盲目重试 & V1 思考截断控制
- **定位文件**：`zscope/framework/llm_client.py`、`zscope/agents/validator_agent/agent.py`。
- **具体改造**：
  1. 在 `llm_client.py` 中，对明确客户端参数错误（HTTP 400，如 `max_tokens` 超出服务端允许上限或 schema 被拒）**禁止**进入 `retry_until_available` 无限退避或原参数盲目重试；针对 `max_tokens` 超限错误，若响应体明确返回允许上限且仍在安全下限内，允许按上限钳位重试最多 1 次并记录 `max_tokens_clamped` 告警，否则立即快速失败并准确记账错误分类。
  2. 为 V1 初始无工具结构化裁决增加**可控的思考预算/截断防护**（复用 `validator_agent/agent.py` 已有的 `thinking` 请求级开关）：
     - 保持默认行为可配置/可消融（如通过 `RuntimeSpec` 字段 `validation_v1_thinking_mode: "default" | "low" | "disabled"`，默认保留 `"default"` 以便 Exp-B 客观 A/B 对比，不在无实验证据前偷偷改默认质量行为）。
     - 修复 `usage-breakdown` 中 `repair=true` 埋点与 `repair_thinking_disabled_count` 语义脱节的问题（见 `20261106/README.md:118`），让 repair 调用在 `LLMUsageEvent` 中准确标记 `repair=true`。

#### 2.4 并行化/去重 `_prepare_issue_for_validation` 与 `CompleteFactStore` 缓存复用
- **定位文件**：`zscope/core/validation/runner.py`（L392-L398, L1164-L1200）、`zscope/retrieval/validation_facts.py`。
- **具体改造**：
  1. 在 `CompleteFactStore` 中按 `(tu_path, build_context_id)` 实行 **single-flight 并发去重**与**扫描内预处理探针结果缓存**（在一次扫描内同一 TU 文件 mtime/size 未变时不逐候选重复执行 `clang -E` / `-ast-dump=json`，仅在依赖变化或跨扫描恢复时重跑 `preprocessor_current()`）。
  2. 对 `runner.py:393-396` 的候选准备循环：把无状态/只读的 `_build_evidence_pack` 与 `ReviewClaimChecker.prepare()`/`check()` 纳入有界并行准备池（复用 `evidence_completion_workers`），保留最终 `prepared` 列表按原索引顺序，消除验证启动前的串行长阻塞。

#### 2.5 V3 准入可观测分层与 0 轮异常拆分
- **定位文件**：`zscope/core/validation/runner.py`（L900-L960, L2858-L2868）。
- **具体改造**：
  1. 修复 `runner.py:2858-2868`（与任务 1 WP1 对齐）：将工具/模型失败返回从 `investigation_exhausted` 中拆出，记录为 `investigation_error`（含真实 `iterations_completed`），杜绝“0 轮耗尽”假象。
  2. 在 `_assign_v3_investigation_budget()` 中支持显式的 V3 准入策略开关（于 `RuntimeSpec`，如 `validation_v3_selection_policy: "all" | "closable_or_high_risk"`，默认保持既有 `"all"`，供 Exp-D 做严格单变量消融评估后由验收方拍板是否切换默认），其中 `"closable_or_high_risk"` 仅对 `readonly_closable_gap=true` 或 `impact_level in {"high", "critical"}` 或 V1 `uncertain` 且存在明确 `missing_fact_request` 的非 shadow 候选放行 V3。

---

### WP-T2-3：离线扫描性能与精度/召回归因诊断脚本

**目标**：交付一个可直接复用的轻量诊断 CLI 脚本 `scripts/diagnose_scan_profile.py`（只读解析扫描产物，不启动扫描、不修改任何产物）。

- **输入**：`--report <report.json>`、`--usage <usage.jsonl>`（可选）、`--metrics <scan_metrics.json>`（可选）、`--truth <ground_truth.json>`（可选，仅离线评估用）。
- **必须输出的结构化报告（JSON + 简洁 Markdown 摘要）**：
  1. **耗时瀑布与并发诊断**：各阶段耗时与占比、`unaccounted_gap_s`、`effective_llm_parallelism`、配置并发 vs 实测并发偏差诊断、`backoff/cooldown/semaphore` 等待耗时占比。
  2. **LLM 效率与异常诊断**：按 `agent × call_kind` 输出调用数、P50/P95/Max 延迟、`finish_reason=length` 比例及浪费耗时、HTTP 4xx/5xx 分布、Top-10 最慢/最费 Token 的候选 `validation_cluster_uid` 与函数名。
  3. **外部子进程热点**：按工具类型汇总调用次数、总耗时、缓存命中率。
  4. **精度与召回归因透视**：
     - 按 `decision_level`（`V0`/`V1`/`V2`/`V3`）与 `rule_id` 汇总确认数、拒绝数、`needs_review` 子状态分布；
     - 统计 `claims.py` 拒因 Top-N（如 `unknown_evidence_ref`、`required_roles_not_replayable`、`unresolved_semantic_hypothesis_assumptions`）；
     - 统计 `v3_stop_reason` 分布（`decision_complete`、`investigation_exhausted`、`investigation_error`、`malformed_output`）；
     - 若提供 `--truth`，自动拆列 `TP`、`raw_FP`（`truth_covered_additional` vs `effective_FP`）、按 CWE 分组的召回率矩阵。

---

### WP-T2-4：受控小集 A/B 对照自测（严禁运行完整 Range Benchmark）

开发方完成 WP-T2-1 ~ WP-T2-3 后，在 **WSL Linux 虚拟环境**执行两类自测：

#### A. 确定性与并发单元测试（零 LLM 成本，必须全部通过）
- 覆盖以下核心测试（复用已有 + 补充新单测）：
  1. `execution.max_workers` 接线与 `concurrency.*` 显式覆盖优先级单测（含 `v3.py` schema/wiring 回归）；
  2. `HierarchicalDiscovery` 多线程叶子并行 + 拓扑父层依赖 + 确定性输出排序 + 取消传播单测（用带模拟延迟的 stub client 验证 4 并发下墙钟加速接近 ~3.5x 且结果与单线程 byte-identical）；
  3. `LLMClient` 对 HTTP 400 `max_tokens` 不盲目走 `retry_until_available` 死循环、`backoff_sleep_ms`/`cooldown_wait_ms` 精确记账、`repair=true` 埋点一致单测；
  4. `CompleteFactStore` 并发 single-flight 去重（多候选指向同 TU 只触发 1 次 `clang` 子进程）与源文件修改后必失效反例单测；
  5. `runner.py` 0 轮异常记为 `investigation_error`（非 `investigation_exhausted`）及 V3 准入策略 `all` vs `closable_or_high_risk` 分流单测；
  6. `scripts/diagnose_scan_profile.py` 对 `docs/reports/benchmarks/20261106-three-depth-review/` 既有产物的离线解析自测（验证能正确还原 1.48x/1.25x/0.99x 并行度与 123/125/216 截断数，且不修改原目录任何文件）。
- 定向运行 `python -m compileall -f -q <改动范围>` 与 `python -m mypy zscope`。

#### B. 极小规模受控对照实验（仅在构造多文件 C 项目或 ≤10 个固定代表函数子集上运行）
- **注意**：如需实际接入大模型跑 A/B 对照（Exp-A 并发 2 vs 8、Exp-B V1 thinking default vs disabled、Exp-C 分层发现串行 vs 并行、Exp-D V3 `all` vs `closable_or_high_risk`），**严禁跑完整 Range（141 题 / 88 入口）**；开发方最多在**构造的 1 个小型多文件 C 工程（含 6~10 个函数、约 10~15 条候选）**上跑单轮脚本冒烟确认埋点全量落地且无运行时报错，完整四组受控大模型 A/B 验收实验交由主审核 Agent 执行。

---

## 3. 交付物与自测回执格式要求（交接给验收方）

开发完成后，向验收方提交简洁事实回执，必须包含：
1. **修改与新增文件清单**：按 WP-T2-1 ~ WP-T2-3 逐项列出路径与具体改动摘要。
2. **并发与埋点契约核对**：贴出 `metadata.phase_timings_seconds`、`metadata.effective_concurrency`、`metadata.concurrency_profile`、`metadata.subprocess_profile` 的实际样本 JSON。
3. **离线脚本实测输出**：贴出 `scripts/diagnose_scan_profile.py` 解析 2026-11-06 归档数据生成的摘要报告片段。
4. **自测执行记录**：WSL 下全部 `pytest`、`compileall`、`mypy` 的完整命令与原始结果计数。
5. **未完成项 / 已知风险**：如实披露线程锁点、缓存失效边界或未覆场景，严禁粉饰或隐藏。

> **最终验收声明**：本任务书交付后，由主审核 Agent 开展逐行 diff 审查、并发/失效边界核验及四组受控小集大模型 A/B 验收实验并出具最终结论。
