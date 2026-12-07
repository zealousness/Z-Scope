# Z-SCOPE `deep` 档有界 Active Discovery 二期优化实施方案（v1）

> **适用对象**：接手本任务落地的开发模型（`gpt-6.2-astra`）与后续独立验收评审者。
> **文档状态**：待实施开发规划（不代表当前源码已具备以下改动）。
> **分工边界**：开发方（Astra）负责按本计划编码落地、编写正反例单元测试、在 WSL Linux 虚拟环境跑齐定向回归与静态门禁、执行无 LLM 离线 `smoke` 验证，并提交结构化自测回执（**不执行完整 LLM Range Benchmark**）；隔离环境下的 Range `deep` 对照 `trial` 与最终签收由评审方独立开展。

---

## 0. 实测基线证据与强制红线

### 0.1 一期 `deep-01` 实测诊断事实

基线对照：`deep-trial-deepseek-v4.1-flash-20261207-01/run-01` vs `balanced-trial-deepseek-v4.1-flash-20261207-b3b1r3/run-01`（模型 `deepseek-v4.1-flash`，Range C/C++ v17，141 条真值 / 109 条高危+严重，均为单次 `trial`，`release_eligible=false`）：

1. **质量现状**：`deep-01` 默认视图 TP `129/141`（`91.49%`，较 `balanced` +8 TP / 0 丢失），高危+严重 `103/109`（`94.50%`，+4 HC），Active Discovery 独占贡献默认 **+2 TP**（`ISSUE44-005` [high, CWE-787]、`RANGE-009` [medium, CWE-362]，含复核再增 `ISSUE44-009` [medium, CWE-252]）；但 AD 带来 **13 条默认有效 FP**（含复核 **34 条**），拖累默认 Root Prec `76.58% → 70.88%`、含复核 Root Prec `69.44% → 59.38%`。
2. **组合层 100% 失败 + 在途硬取消导致两项红线告警（单一主因）**：
   - 96 个执行单元中，**64 个 `FN` 单元**仅消耗 **3.43M Token（22.5%）**、`577.2s`，完成了 54 份 summary 并产出 **100%（47/47）** 提交候选与全部独占 TP；
   - **24 个 `FEATURE` + 8 个 `MODULE` 单元完成率为 `0/32`（0%）**，却烧掉 **11.78M Token（77.5%：8.37M + 3.41M）**、`1,379.4s`（`feature_compose_s=390.8s` + `module_compose_s=988.6s`），产出 **0 个**提交候选。
   - 失败拆分：`16` 次 `unit_deadline_exceeded`（`1 FN + 13 FEATURE + 2 MODULE`）+ `26` 次 `model_incomplete`（`9 FN + 11 FEATURE + 6 MODULE`）。
   - **源码级根因**：
     - `hierarchical_discovery.py:1239-1246` 将 `CancellationToken(timeout_seconds=self.timeout)` 直接绑定到 HTTP 客户端，120s 定时触发时直接中断在途 HTTP 请求，产生全部 **16/16** 条 `failed_unknown_usage`（`error_category=cancelled`），导致 `provider_usage_coverage = 0.9965`（`4609/4625`、`telemetry_complete_rate=0.0`），并生成 `16 × 2 = 32` 条 `usage_accounting.errors`（`not provider-reported` + `no finish_reason`），将 `protocol_anomaly_count` 从 `5` 拉高至 **`37`**；
     - `hierarchical_discovery.py:1085-1095, 1215-1231` 将未压缩子摘要全量注入组合 prompt（`module` 还同时塞入成员 `function` 与子 `feature` 造成双重嵌入），叠加无限制 `read_semantic_unit` 调用，使组合上下文膨胀至 **100K–150K Token**；最终输出触发 8192 `finish_reason="length"`（`truncated_tool_call`），而 `ContractDiscoveryAgent.run()`（`608-620` 行）设置了 `max_json_retries=0`、`fail_on_truncated=True`、`single_pass_final_tool=True` 且未接入 `on_terminal_length_retry`，导致截断与引用格式小错全部无重试直接失败。
3. **AD 假阳模式与去重缺口**：
   - 默认 13 条 / 含复核 34 条 AD 有效 FP 集中在无明确安全后果的防御性告警：`unchecked_return`（3/7，含默认属性 `pthread_mutex_init(..., NULL)`、包装器丢弃常规状态码而无依赖安全 sink）、`state_inconsistency`（0/3）、`lost_wakeup`（2/2）、`semantic_mismatch`（0/2）、`busy_loop`（1/1）。
   - `filter_active_discovery_candidates()` Pass 1 严格按 `(build, usr, mech)` 分桶，导致同一函数同一行/同一对象上不同家族标签（如 `concurrency` + `availability` + `state_transition`）并发出 2–3 条重叠候选；Pass 2 要求 `mechanism_family` 精确相等，漏掉与确定性静态候选在同一锚点同对象的跨家族重复。
4. **高频新鲜度校验造成 ~15 分钟纯墙钟浪费**：
   - `hierarchical_discovery.py:1058` 以 `1.0s` 节流在全局 `check_lock` 下调用 `self.require_current()`（即 `parallel_analyzer.py:1324` `require_current_instance_inputs` → `instance_semantics_context.py:614` `require_all()`），且 `ContractDiscoveryAgent._tool_executor()` 单次工具调用内就调用 **3 次** `self.require_current()`（`522/559/565` 行）。
   - 每次 `require_all()` 都会重读解析 `defaults.yaml`、运行 `preflight_rules`、重哈希 60+ 源码与动态库、重读 `zscope.semantics.yaml`，并对 309 个函数逐个执行 `get_function_program_facts()`（309 次 SQLite 查询+大 JSON 反序列化），致使 `instance_input_checks_s` 从 `balanced` 的 `32.4s` 飙升至 **`525.7s`**、`require_current_checks_s` 达 **`973.0s`**。
5. **Validator V3 剩余 5 条 `validator_result_v3_schema_or_scope_mismatch` 根因已确诊**：
   - **2/5（`0041`、`0123`）**：`llm_client.py:2935` 在 `submission_only = True` 后仍将 `final_fact_tool`（`record_validator_investigation_fact`）留在 `request_tools` 中且未强制 `tool_choice`，模型在最后 1 轮再次调用或混调非终态工具，触发 `final_iteration_tool_calls_rejected`；
   - **3/5（`0104`、`0126`、`0005`）**：`investigation.py:620-642` 在校验 `recorded_facts` 失败时未给出具体无效 ref / 可用 `TOOLFACT_*` 清单或期望 `subject_uid` 与 `claim_scope` 枚举（导致 `0126` 连续两次猜错撞上 `invalid_terminal_call_limit`）；且 `llm_client.py:3424` 仅对 `syntax_error` 授予终态单次修复，未对最后一轮语义/引用校验失败授予 1 次 submission-only 修复（导致 `0104`、`0005` 在最后 1 轮无修复机会直接落 `malformed_output`）。

### 0.2 强制红线（违反任一条即验收不通过）

1. **档位严格隔离**：WP1/WP2 的全部 Active Discovery 预算、调度与去重变更必须严格限定在 `deep` 档，不得改变 `fast`/`balanced` 默认行为（`active_discovery` 保持关闭，不增加任何 LLM 调用）。WP3/WP4 为通用性能与协议缺陷修复，不得改变 `fast`/`balanced` 的预算档位与判定门槛。
2. **零召回损失与反过度收紧底线**：严禁通过提高 `claims.py` 正向确认门槛或一刀切禁用真实安全缺陷类别（如带具体依赖安全 sink 的 `unchecked_return`、`buffer_overflow`、`unsynchronized_shared_state`）来凑精确率；本计划**不修改 `zscope/core/validation/claims.py` 的正向确认标准**。
3. **通用性与反作弊铁律**：严禁在产品代码、prompt 或过滤规则中硬编码任何 Range 文件名、函数名、符号名或目录名（如 `td_`、`_lifecycle_`、`_runtime_`、`_service_`、`lifecycle.c`、`main.c`、`plugin.c`）；Active Discovery 必须保持候选盲态（不把静态候选内容或历史 finding 注入发现 prompt），所有产出仍作为普通未确认候选进入共享 Validator 队列。
4. **保持 fail-closed 新鲜度与父取消语义**：
   - WP1 绝不能削弱父 `CancellationToken` 的即时中止能力（`test_cancellation_returns_while_a_leaf_request_is_blocked` 必须继续通过）；
   - WP3 绝不能删除层边界/发布边界的 `check_current(force=True)`，也不得在 `InstanceSemanticsContext.require_all()` 中缓存过期布尔值绕过真实文件/语义/工具变更检测（`test_currentness_failure_does_not_publish_model_result`、`test_invalidated_layer_does_not_publish_completed_leaves`、`test_cross_build_reuse_preserves_currentness_before_rebinding`、`test_instance_currentness_revocation_r33.py` 必须全部通过）。
5. **物理 Token 守恒与 1.0 覆盖率目标**：协作式单元超时必须在发起下一次 HTTP 请求**之前**收束，不得硬取消在途 HTTP（除非父取消触发），确保正常 `deep` 运行 `failed_unknown_usage = 0`、`provider_usage_coverage = 1.0`、`token_conservation_passed = true`。
6. **不动无关文件**：不修改 `zscope/agents/*/AGENT.md`，不改动任何历史 `test/range/benchmark-artifacts/`，不改动 `native/clang-indexer/`。
7. **WSL 环境纪律**：全部 `pytest`、`mypy`、`compileall` 和离线 `smoke` 均在 **WSL Linux 虚拟环境**执行；不执行完整 LLM Range Benchmark。

---

## 1. 工作包总览与实施顺序

| 编号 | 优先级 | 目标 | 主要涉及文件 | 预期效果 |
|---|---|---|---|---|
| **WP1** | **P0** | Active Discovery 协作式单元时限 + 组合层减载/门控 + 终态修复重试 | `zscope/orchestration/hierarchical_discovery.py`, `zscope/agents/base.py`, `zscope/framework/llm_client.py`, `zscope/config/runtime_defaults.yaml`, `zscope/config/config.py`, `zscope/config/support.py` | 消除 16 次在途硬取消（恢复 `provider_usage_coverage=1.0`、砍掉 32 条 usage 错误）；组合层预算与上下文受控不再 0/32 截断；发现 Token 预计从 15.21M 降至 ~6–8M、发现墙钟缩短 ~15–20m |
| **WP2** | **P0** | Active Discovery 通用安全见证收紧 + 同锚点跨家族去重 + 兼容家族静态去重 | `zscope/orchestration/hierarchical_discovery.py`, `zscope/config/runtime_defaults.yaml`, `zscope/config/config.py` | 清除低安全价值防御类 FP 与同函数多标签重复，预期默认 AD 有效 FP 下降 40%–60%、AD 验证增量 Token 同步下降，同时完整保留 `ISSUE44-005`/`RANGE-009`/`ISSUE44-009` 类真实安全缺陷 |
| **WP3** | **P1** | 消除 `require_current_checks_s` 与 `instance_input_checks_s` 高频重复校验开销 | `zscope/orchestration/hierarchical_discovery.py`, `zscope/orchestration/instance_semantics_context.py`, `zscope/retrieval/code_index.py` | 保留全部发布/层边界 fail-closed，消除每 1s 全局锁争用与 309×N 全量 JSON 反序列化，`instance_input_checks_s` 从 525.7s 压回 <30s（纯墙钟收益 ~8–15m） |
| **WP4** | **P1** | 修复 Validator V3 剩余 5 条 `validator_result_v3_schema_or_scope_mismatch` | `zscope/framework/llm_client.py`, `zscope/agents/validator_agent/investigation.py` | 修复 `submission_only` 工具泄漏 + 补齐 `recorded_facts` 精确错误提示与终态单次修复，目标将 Validator 协议异常压至 0 |

推荐实施顺序：**WP1 → WP4 → WP2 → WP3**（WP1 与 WP4 共用 `llm_client.py` 终态修复/时限机制，相邻落地最干净；再做 WP2 质量收紧与 WP3 性能优化）。

---

## 2. 分项详细工程规格

### WP1（P0）：协作式单元时限 + 组合层减载/门控 + 终态修复重试

#### 源码锚点
- `zscope/orchestration/hierarchical_discovery.py:470-621`（`ContractDiscoveryAgent`）、`749-880`（`_select_bounded_units`）、`1080-1281`（`compute` 与 `CancellationToken` / `request` 构造）、`1333-1484`（分层执行与软预算）
- `zscope/agents/base.py:165-225, 340-430`（`JsonToolAgent._run_json_conversation`）
- `zscope/framework/llm_client.py:2725-2960, 3070-3120`（`run_conversation_with_tools` 的 `soft_deadline_at` 与 `terminal_length_retry`）
- `zscope/config/runtime_defaults.yaml`、`zscope/config/config.py`、`zscope/config/support.py`

#### 具体改法

1. **分离父取消令牌与单元软时限（彻底消灭在途 HTTP 硬取消）**：
   - 在 `LLMClient.run_conversation_with_tools(...)` 新增可选参数 `soft_deadline_at: Optional[float] = None` 与 `soft_deadline_reserve_seconds: float = 15.0`（默认 `None`，不影响任何既有调用方）：
     - 在每轮迭代调用 `chat_completion(...)` **之前**检查：
       - 若 `soft_deadline_at is not None` 且 `time.monotonic() >= soft_deadline_at`（且尚非 `terminal_repair`）：若已有足够上下文且尚未做终态收敛，不发起新的探索工具调用，直接收束返回（标注 `soft_deadline_reached=True`），**绝不取消已在途的 HTTP 请求**；
       - 若 `remaining = soft_deadline_at - time.monotonic() <= soft_deadline_reserve_seconds`（且存在 `terminal_tool_name`）：将本轮直接切换为 `force_no_tool_final = True`（仅开放 `terminal_tool_name`），让模型基于已有信息立即调用终态工具收敛，不再继续读文件/读单元。
     - 将 `soft_deadline_at` 透传过 `JsonToolAgent._run_json_conversation(...)`。
   - 在 `HierarchicalDiscovery.compute()`（`hierarchical_discovery.py:1239-1267`）：
     - **不再**创建带 `timeout_seconds=self.timeout` 的子 `CancellationToken` 绑定到 HTTP 客户端；改为仅在 `parent_token is not None` 时使用 `bind_cancellation_token(parent_token)`（确保外部全局取消/用户中止仍即时传播并中断阻塞 I/O）；
     - 将 `soft_deadline_at = time.monotonic() + self.timeout` 传给 `ContractDiscoveryAgent`（同时保留 `self.expires` 在 `_tool_executor` 中拒绝超时后的新工具读取，引导收敛）；
     - 若 `agent.run(request)` 因 `soft_deadline_reached` 未产出合法 summary，记录 gap `reason="unit_time_budget_reached"`（计入 `unit_timeout_wasted_s`），但因从未硬中断在途 HTTP，所有已完成调用均保留真实 provider usage，`tokens_complete` 保持 `True`、`failed_unknown_usage = 0`。

2. **重平衡 `deep` 单元配额 + 组合层准入门控**：
   - 在 `zscope/config/runtime_defaults.yaml` 与 `zscope/config/config.py` 调整 `deep` 默认参数（仅影响 `deep`，不改变 `fast`/`balanced`）：
     - `active_discovery_max_units: 96`
     - `active_discovery_max_function_units: 80`（原 64，把预算倾斜到唯一高产出层）
     - `active_discovery_max_feature_units: 12`（原 24）
     - `active_discovery_max_module_units: 4`（原 8）
     - `active_discovery_leaf_max_iterations: 5`（原 4，给叶函数留 1 轮引用修复余量）
     - `active_discovery_max_iterations: 5`（原 8，组合层精简输入后 5 轮足够，防止膨胀超时）
     - `active_discovery_soft_token_budget: 12000000`（原 15M，配额收敛后进一步控费）
     - 新增组合层软预算占比上限（例如 `active_discovery_composition_token_share: 0.35`，或内部常量 35%，确保组合层永远不会耗尽大部分发现预算）。
   - **组合层按需门控**（`hierarchical_discovery.py` `feature`/`module` 调度前）：
     - 仅当某个 `feature` / `module` 单元满足以下至少一项时才调用 LLM 组合，否则跳过并记录 gap `reason="composition_no_unresolved_boundary"`：
       1. 至少有 2 个已完成子 summary，且其中存在至少 1 条 `status in {"open", "transferred", "unknown"}` 的未决 `obligations`；或
       2. 存在跨已完成子单元的调用边（`edges` 连接 ≥2 个成员）且存在至少 1 条跨成员 `unknowns` / `coverage_gaps`。

3. **组合层输入减载 + 消除 `module` 双重嵌入 + 限制组合读单元次数**：
   - 修复 `hierarchical_discovery.py:1085-1095` 的双重嵌入：当 `unit["level"] == "module"` 时，优先纳入已完成子 `feature` summary；仅对**未被任何已完成子 `feature` 覆盖**的孤立成员函数纳入其 function summary（不再同时塞入所有函数 + 所有 feature）。
   - `request["children"]`（`1215-1223` 行）统一改用 `_compact_summary_payload(value, is_parent=(unit["level"] == "module"))`（已存在于 `1549` 行），并截断 `inherited_obligations`（仅保留 `status in {"open", "transferred", "unknown"}`，上限 24 条）与 `coverage_gaps`/`child_summary_gaps`（各上限 16 条），避免初始 prompt 膨胀。
   - 在 `ContractDiscoveryAgent` 对组合单元（`len(self.members) > 1`）增加 `read_semantic_unit` 预算上限（例如最多 4 次成员读取；达上限后工具返回 `{"success": False, "error": "member read budget reached; synthesize emit_contract_summary from existing summaries and read members"}`），且组合单元通过 `read_semantic_unit` 读取成员时仅返回紧凑源码与 manifest（大体积原始 AST/CFG facts 仍通过 `read_semantic_evidence` 按需分页），防止上下文突破 60K Token。

4. **为 `ContractDiscoveryAgent` 接入关闭 thinking 的终态修复重试（解决 26 次 `model_incomplete`）**：
   - 在 `ContractDiscoveryAgent.run()`（`hierarchical_discovery.py:600-620`）复用 `LLMClient` 既有的 `on_terminal_length_retry` 与 `terminal_repair` 机制：
     - 传入 `on_terminal_length_retry` 回调（使 `finish_reason == "length"` 时自动触发 1 次 `thinking={"type": "disabled"}`、`tool_choice="required"` 的紧凑 `emit_contract_summary` 提交重试，不再因 8192 截断直接判死）；
     - 放宽 `fail_on_truncated=False`（仅在重试后仍未产出合法 `emit_contract_summary` 时返回失败，绝不从截断文本里勉强抽取）；
     - 在 `emit_contract_summary` 校验失败（如 `FN_<id>:<line>` 引用格式错、未知成员 ID）时，借助 WP4 的终态 schema 单次修复通道把精确 `validation_errors[-1]` 反馈给模型，用 1 轮 `thinking={"type": "disabled"}` 修复提交。

#### 验收标准（正反例单元测试）
- **正例 1（协作式时限不中断在途 HTTP）**：mock `chat_completion` 单次耗时超过 `soft_deadline`，验证不抛出 `CancellationError`、不产生 `failed_unknown_usage`，在下一轮前优雅收束为 `unit_time_budget_reached` 且 `tokens_complete == True`。
- **反例 1（父取消仍即时中止）**：外部取消 `parent_token` 时，阻塞中的单元仍立即抛出/传播 `CancellationError`（保持 `test_cancellation_returns_while_a_leaf_request_is_blocked` 绿灯）。
- **正例 2（组合层减载与去重嵌入）**：`module` 下辖 `feature(f1, f2)` 与孤立 `f3` 时，`request["children"]` 仅含 `feature` 与 `f3`（不含已覆盖的 `f1/f2`），且使用紧凑字段；无未决义务/跨边缺口的组合单元被门控跳过。
- **正例 3（长度截断与引用错误单次修复）**：mock `ContractDiscoveryAgent` 首次返回 `finish_reason="length"` 或非法 `source_ref` 格式，验证触发 1 次 `thinking={"type": "disabled"}` 重试并成功产出合法 `contract_summary`；若修复仍失败则回退 `model_incomplete`（不伪造 summary）。
- **反例 2（档位隔离）**：`fast` 与 `balanced` 配置解析与运行均不开启 Active Discovery，新增 `deep` 默认参数不影响 `fast`/`balanced`。

---

### WP2（P0）：Active Discovery 通用安全见证收紧 + 同锚点跨家族去重

#### 源码锚点
- `zscope/orchestration/hierarchical_discovery.py:43-79`（`CONTRACT`）、`1313-1331`（单单元候选上限）、`1623-1778`（`filter_active_discovery_candidates`）
- `zscope/config/runtime_defaults.yaml`、`zscope/config/config.py`

#### 具体改法

1. **收紧 `CONTRACT` 通用安全见证准则（仅针对防御性噪声，零项目硬编码）**：
   - 在 `hierarchical_discovery.py:73-78` 明确补充通用发现门槛：
     - 每条 `hypothesis` 必须具备**具体安全后果的 sink**（内存破坏、UAF/Double-Free、存在并发访问者的竞争、权限/协议校验绕过、锁/资源泄漏、或明确操作在未初始化/失败状态上的依赖安全 sink）；
     - **禁止发射**以下低安全价值防御性观察：
       - 仅凭“可能 OOM/初始化失败”而缺乏具体依赖解引用/状态破坏 sink 的 `unchecked_return`（例如默认属性互斥锁初始化返回值未检、薄包装函数忽略常规状态/统计返回码而无后续依赖误用）；
       - 无明确安全或外部触发 DoS 证明的风格类缺陷（`semantic_mismatch`、`busy_loop`、缺乏内存/并发/协议破坏后果的宽泛 `state_inconsistency` / `logic_error`）；
     - 同一函数内对同一底层根因只发射 **1 条最核心的缺陷类型与见证**，不要用 2–3 个不同 `defect_class` 重复标注同一行/同一对象。
   - 调整 `deep` 默认候选收敛配额：
     - `active_discovery_max_candidates_per_unit: 2`（原 3，抑制单函数次级噪声伴生）；
     - `active_discovery_max_candidates: 40`（原 60，聚焦高信号候选，同步压缩 AD Validator 增量 Token）。

2. **升级 `filter_active_discovery_candidates()` 三项通用过滤/去重**：
   - **Pass 1 增强（同函数同锚点跨家族去重）**：在保留现有 `(build, usr, mech)` 去重基础上，增加按 `(build, usr)` 维度的强锚点跨家族去重：若两条 AD 候选处于同一 `(build, usr)`、`abs(sink_line - k_sink) <= 1` 且归一化主体均非空并匹配（`_subjects_match(subject, k_subj)`），保留 `family_priority` 更高（或 assumptions 更少）的 1 条，抑制同点多标签重复，计入 `suppressed_duplicate_discovery`。
   - **Pass 2 增强（静态覆盖兼容家族去重）**：定义通用兼容家族映射表 `_COMPATIBLE_STATIC_FAMILIES`：
     - `concurrency` ↔ `{"concurrency", "lock_path", "state_transition"}`
     - `temporal_memory` ↔ `{"temporal_memory", "invalid_release", "resource_lifecycle"}`
     - `bounds_range` ↔ `{"bounds_range", "protocol"}`
     - `availability` ↔ `{"availability", "state_transition", "concurrency"}`
     - 规则分层：
       - **精确同家族**：保持现有 `abs(sink_line - a_line) <= 5 or src_match or subj_match`；
       - **仅兼容跨家族**：要求**更严格的双重强对齐**——必须同时满足 `abs(sink_line - a_line) <= 2` **且** 归一化非空主体精确匹配 `_subjects_match(subject, a_subj)` 才抑制（绝不按宽泛行号吞掉不同缺陷/不同对象，严格保护如“静态仅报 `memory_leak@1979/1985`、AD 发现 `buffer_overflow@1977`”的独立盲区！）。
   - **Pass 2.5（低信号防御类结构门槛）**：对低信号防御类 `defect_class in {"unchecked_return", "busy_loop", "semantic_mismatch", "state_inconsistency", "logic_error"}` 的 AD 候选，在送入 Validator 队列前要求满足**客观结构证据门槛**（不依赖项目符号名）：
     - 若存在未验证外部假设（`len(hyp.get("assumptions") or ()) > 0`），直接抑制（计入新增遥测字段 `suppressed_low_signal`）；
     - 对 `unchecked_return` 额外要求 `source_ref != sink_ref`（即明确指出了“失败调用源点”与“后续依赖该结果的下游 sink 行”两个不同位置，防止把单纯丢弃返回值且无下游依赖 sink 的函数送去浪费验证，同时完整放行“前置路由/校验调用失败后无条件进入下游状态变更/释放调用”类真实缺陷）。
   - 同步在 `mode_outcomes()`（`hierarchical_discovery.py:1882-1895`）与 `parallel_analyzer.py` 日志中记录 `deep_suppressed_low_signal`，确保漏斗计数 `raw == submitted + dup_discovery + dup_static + low_signal + budget_cap` 严格守恒。

#### 验收标准（正反例单元测试）
- **正例 1（同点跨家族折叠）**：同一函数第 714 行同一对象 `pipe` 上同时发射 `concurrency_race`（`concurrency`）与 `infinite_loop`（`availability`），Pass 1 折叠为 1 条高优先级候选。
- **反例 1（同函数不同对象/不同缺陷不误杀）**：同一函数内静态候选为 `memory_leak`（line 1979, `obj_a`），AD 候选为 `buffer_overflow`（line 1977, `buf`），Pass 2 必须完整保留 AD 候选。
- **正例 2（静态兼容家族强对齐去重）**：同一函数第 514 行同一对象 `alloc_size` 已有静态 `bounds_range` 候选，AD 在 514 行发射兼容家族同对象候选时被 Pass 2 抑制并记录 `suppressed_static_records`。
- **正例 3 / 反例 2（`unchecked_return` 依赖 sink 门控）**：
  - `source_ref == sink_ref`（仅丢弃返回值无下游依赖 sink）或带 `assumptions` 的 `unchecked_return` 被 `suppressed_low_signal` 拦截；
  - `source_ref != sink_ref` 且 `assumptions == []`（清晰指明失败调用点 → 下游依赖 sink）的 `unchecked_return` 必须完整放行进入 Validator 队列。
- **漏斗守恒**：单元测试断言 `raw_count == len(submitted) + suppressed_duplicate_discovery + suppressed_duplicate_static + suppressed_low_signal + suppressed_budget_cap`。

---

### WP3（P1）：消除 `require_current_checks_s` 与 `instance_input_checks_s` 高频重复开销

#### 源码锚点
- `zscope/orchestration/hierarchical_discovery.py:521-571`（`ContractDiscoveryAgent._tool_executor`）、`1050-1066, 1365-1464`（`check_current` 节流与层边界检查）
- `zscope/orchestration/instance_semantics_context.py:614-715`（`InstanceSemanticsContext.require_all`）
- `zscope/retrieval/code_index.py`（`get_function_program_facts` 所在存储查询接口）

#### 具体改法

1. **消除 `ContractDiscoveryAgent._tool_executor` 内部冗余重复校验与 1.0s 高频锁争用**：
   - 在 `hierarchical_discovery.py:521-571`：移除单次 `_tool_executor` 执行末尾的两次冗余 `self.require_current()`（`559` 与 `565` 行），仅保留工具入口前的 `self.require_current()`（配合 `parent_token.raise_if_cancelled()`）；工具执行是纯内存/只读切片操作，且层结束后必做 `check_current(force=True)`，不会丢失任何变更检测。
   - 在 `hierarchical_discovery.py:1053-1063`：
     - 将非强制周期校验间隔从 `1.0s` 提升至 `30.0s`（可通过 `HierarchicalDiscovery.__init__` 可选参数 `freshness_check_interval_seconds: float = 30.0` 配置，便于单测验证）；
     - **严禁弱化强制边界**：层开始前（`1365` 行）、层发布与写缓存前（`1406` 行）、跨构建命中回写前（`1178` 行）和整阶段结束前（`1464` 行）继续保持 `check_current(force=True)`，确保一旦磁盘文件/语义/工具在运行中变更，任何新结果均 fail-closed 不发布。

2. **批量化 `InstanceSemanticsContext.require_all()` 的 309 次函数身份核验（不缓存过期结果）**：
   - 查看 `instance_semantics_context.py:692-706`：当前循环对 309 个 snapshot 逐一调用 `self.code_index.get_function_program_facts(...)`，每次读取并反序列化完整 AST/CFG JSON（数 MB），实际上**只校验 `complete == True`、`build_context_id` 与 `function_identity`**。
   - 在 `CodeIndex`（`zscope/retrieval/code_index.py`）新增只读批量查询方法 `get_function_program_fact_identities(scopes: Sequence[tuple[str, str, str]]) -> dict[tuple[str, str, str], dict[str, Any]]`（每次调用仍实时查询当前 SQLite，不做跨边界缓存）：
     - 使用单次（或按 `build_context_id` 分组）SQLite 查询，通过 `json_extract`（或轻量提取 `complete`、`build_context_id`、`function_identity` 字段，兼容无 JSON1 扩展回退）一次性返回所有目标 `(build_context_id, usr, source)` 的当前身份状态；
     - `InstanceSemanticsContext.require_all()` 若检测到 `hasattr(self.code_index, "get_function_program_fact_identities")` 则走批量接口，否则无缝回退原有逐项调用（兼容所有轻量 mock `CodeIndex` 单测）。

#### 验收标准（正反例单元测试）
- **正例 1（节流生效）**：多 worker 并发运行多个短耗时单元，验证 `check_current` 的周期性非强制调用按 `freshness_check_interval_seconds` 节流，不再每 1s 阻塞；单次 `_tool_executor` 仅调用 1 次 `require_current`。
- **反例 1（fail-closed 零退化）**：既有测试 `test_currentness_failure_does_not_publish_model_result`、`test_invalidated_layer_does_not_publish_completed_leaves`、`test_cross_build_reuse_preserves_currentness_before_rebinding` 与 `tests/test_instance_currentness_revocation_r33.py` 必须 100% 原样通过（不修改测试断言来迁就代码）。
- **正例 2 / 反例 2（批量身份查询一致性）**：真实 SQLite `CodeIndex` 上，批量 `get_function_program_fact_identities` 对正常记录返回与逐项查询完全一致的校验结果；当 SQLite 中任意一条记录被篡改（`complete=false` 或 `build_context_id`/`usr` 不匹配或记录被删）时，`require_all()` 立即抛出 `instance_semantics_function_identity_changed`。

---

### WP4（P1）：修复 Validator V3 剩余 5 条 `validator_result_v3_schema_or_scope_mismatch`

#### 源码锚点
- `zscope/framework/llm_client.py:2929-2956`（`final_iteration` 工具过滤与 `tool_choice`）、`3137-3165`（`submission_only` 状态转换）、`3420-3445`（终态单次修复触发条件）
- `zscope/agents/validator_agent/investigation.py:613-655`（`_prepare_fact` 错误提示）

#### 具体改法

1. **修复 `submission_only` / `terminal_repair` 下的 `final_fact_tool` 工具泄漏（消除 2/5 异常 `0041`/`0123`）**：
   - 在 `llm_client.py:2929-2937`：
     - 当 `submission_only` 为 `True` 或 `terminal_repair` 非空时，`terminal_schemas` **仅允许 `{terminal_tool_name}`**，严禁继续暴露 `final_fact_tool`（`record_validator_investigation_fact`）；
     - 当 `request_tools` 仅剩唯一终态工具 `[terminal_tool_name]` 且未显式指定 `tool_choice` 时，自动设置 `completion_kwargs["tool_choice"] = "required"`（或当兼容 provider 支持时按既有 `terminal_repair` 惯例设 `"required"`），迫使模型在最后一轮必须调用 `emit_validator_result_v3` 而非再调/混调非终态工具。
   - 在 `llm_client.py:3137-3149`：增加 `and not submission_only` 守卫，防止已处于 `submission_only` 状态时重复延长迭代。

2. **增强 `_prepare_fact` 的可执行修复提示（消除 1/5 异常 `0126` 及 2/5 异常 `0104`/`0005` 的复发根因）**：
   - 在 `investigation.py:620-624`（引用了未知 `evidence_refs`）：
     - 将错误信息从泛化文案升级为精确提示：列出无效 ref 列表（最多 4 个）以及当前会话 `catalog` 中可用的前 12 个有效 `TOOLFACT_*` / 输入 `FACT_*` ID，指导模型直接替换有效引用或移除未佐证的 `recorded_facts` 项。
   - 在 `investigation.py:634-642`（`counterexample` 缺少/写错 `subject_uid` 或 `claim_scope`）：
     - 在错误信息中明确回显当前候选精确的 `subject_uid`（`self.subject_uid`）与合法 `claim_scope` 枚举（`candidate_premise`, `all_paths`, `all_accessors`），避免模型盲猜两次撞上 `invalid_terminal_call_limit`。

3. **在 `llm_client.py:3424` 补齐终态校验失败的 1 次 submission-only 修复（消除 2/5 异常 `0104`/`0005` 与 WP1 `FN` 引用小错）**：
   - 当前 `llm_client.py:3424` 仅对 `syntax_error`（JSON 解析失败）在 `max_iteration_final and not terminal_repair` 时延长 1 轮做 `terminal_repair = "json"`；
   - 扩展为：当 `max_iteration_final and not terminal_repair and not validation.get("valid")` 且 `terminal_invalid_call_count <= 2`（例如前一轮刚触发 JSON/length 重试，最后一轮仅因 `recorded_facts` 某条引用错或 `emit_contract_summary` 某条 `FN_<id>:<line>` 引用格式错被拒）时，授予 **1 次且仅 1 次** `terminal_repair = "schema"`（`thinking={"type": "disabled"}`、`request_tools=[terminal_tool_name]`、`tool_choice="required"`），把上述精确 `validation["error"]` 反馈给模型修复提交。
   - 严格有界：整个会话最多只追加 1 次 `terminal_repair`（与 `length`/`json` 互斥或最多共 2 次封顶，绝不形成无限循环），不放宽任何 schema 或证据门槛。

#### 验收标准（正反例单元测试）
- **正例 1（`submission_only` 工具收窄）**：模拟 `forced_final_by_executor` 轮模型调用 `record_validator_investigation_fact`，断言下一轮发给 `chat_completion` 的 `tools` 中**仅含 `emit_validator_result_v3`**（不含 `record_validator_investigation_fact`）且 `tool_choice="required"`。
- **正例 2（`_prepare_fact` 精确修复提示）**：
  - 传入不存在的 `TOOLFACT_missing` 时，错误文本包含 `TOOLFACT_missing` 以及当前已知 `TOOLFACT_*` ref；
  - `counterexample` 传入错误 `subject_uid` 时，错误文本包含精确 `self.subject_uid` 与允许的 `claim_scope` 列表。
- **正例 3（最后一轮语义校验单次修复）**：模拟 `iterations == max_iterations` 时首次 `emit_validator_result_v3` 因 `recorded_facts` 引用错误被拒，验证触发 1 次 `terminal_repair="schema"`（关闭 thinking、仅暴露终态工具）并在修复后返回 `terminal_tool_valid=True`、`protocol_error=""`。
- **反例 1（有界防循环）**：若修复轮仍返回非法载荷，立即停止并标记 `terminal_tool_valid=False`，绝不再次重试。

---

## 3. WSL 验证门禁与 Astra 交付规范

### 3.1 必须执行的 WSL 验证清单

所有命令必须在 **WSL Linux 虚拟环境**执行（例如 `/home/zeal/.venvs/zscope-deep-active-discovery-20261207-01/bin/python` 或仓库对应 WSL venv），禁止以原生 Windows Python 形成结论：

1. **语法与静态类型门禁（全部改动文件零错误）**：
   ```bash
   python -m compileall -f -q <all_modified_py_files>
   python -m mypy --follow-imports=silent <all_modified_py_files>
   ```
2. **定向单元测试全量通过（0 failed / 0 error）**：
   ```bash
   python -m pytest -q \
     tests/test_hierarchical_discovery.py \
     tests/test_hierarchical_context.py \
     tests/test_instance_currentness_revocation_r33.py \
     tests/test_validator_v3_protocol.py \
     tests/test_validator_investigation_session.py \
     tests/test_validator_terminal_runtime_review.py \
     tests/test_validation_runner.py \
     tests/test_validation_pipeline.py \
     tests/test_balanced_optimization.py \
     tests/test_batch3a_validation.py \
     tests/test_batch3b_validation.py \
     tests/test_llm_usage_ledger.py \
     tests/test_escalation_observability.py \
     tests/test_agent_docs.py
   ```
3. **离线无 LLM `smoke` 回归**：
   ```bash
   zscope-benchmark run --language c_cpp --mode smoke \
     --work-directory /tmp/zscope-deep-opt-smoke-work \
     --output /tmp/zscope-deep-opt-smoke-out
   ```
   核对输出：`passed=true`、`llm_called=false`、`network_used=false`、`missing_entry_impls=[]`。
4. **文档同步**：若 `deep` Active Discovery 默认参数、协作式时限、组合门控或 Validator V3 终态修复行为发生变化，同步更新 `docs/modules/analysis-pipeline.md` 与 `docs/modules/execution-orchestration.md`，确保 `tests/test_agent_docs.py` 通过。

### 3.2 自测回执要求

Astra 完成后，将以下结构化自测回执写入 `docs/reports/deep_active_discovery_optimization_selftest.md`（UTF-8 无 BOM、LF、末尾换行），交由评审方开展隔离 Range `deep` 对照 `trial`：

1. **改动文件清单**（按 WP1–WP4 归类，附精确函数/符号变更摘要）；
2. **新增正反例单测清单**（逐条对应各 WP 验收标准）；
3. **WSL 实测命令与结果摘要**（`compileall`、`mypy`、`pytest` 通过数与耗时、离线 `smoke` 结果，以及 `fast`/`balanced` 档位未受影响的验证证据）；
4. **红线自检表**（确认未改 `zscope/agents/*/AGENT.md`、未硬编码 Range 符号、未改 `claims.py` 正向确认门槛、未污染历史 benchmark 产物）。
