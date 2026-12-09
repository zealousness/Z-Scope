# Z-SCOPE `deep` 档有界 Active Discovery 二期优化实施方案（v2）

> **适用对象**：接手本任务落地的开发模型（`gpt-6.2-astra`）与后续独立验收评审者。
> **文档状态**：待实施开发规划（不代表当前源码已具备以下改动）。
> **版本说明（v2 修订）**：本版已完整核实并吸收 `gpt-6.2-astra` 对 v1 的 8 条审阅意见与源码/归档 trace 复核结果：
> - **WP2**：撤回“带 `assumptions` 直接过滤”规则（避免误删 `ISSUE44-009`，改为仅作排序依据与待验证项，并要求对 `ISSUE44-009` 结构做离线回放回归）；收紧 Pass 1/2 跨家族合并条件，撤回宽泛的“同对象+相邻行”及 `_subjects_match` 后缀匹配，改为严格对象相等 + 代次不冲突 + 违反条件/源点一致，证据不足一律保留两条；
> - **WP1**：修复 `ContractDiscoveryAgent` 发布/缓存门禁——显式以当前轮 `terminal_tool_valid is True` 为唯一验收条件，禁止共享基类退回历史 assistant 文本提取 JSON（不靠调整 `fail_on_truncated`）；将 `soft_deadline_at` 下沉到 `chat_completion()` 物理请求发送边界（覆盖退避/切端点重试，并取消 `terminal_repair` 的超限豁免，保留已发在途请求结算）；组合门控与 `inherited_obligations` 显式保留 `retained` 责任及其 `generation`；修正 `deep-01` module 膨胀主因表述（首轮中位数 ~28.9K → 峰值 ~127.5K，主因为每会话中位数 14 次 `read_semantic_unit`；去重嵌入作为 feature 恢复完成后的前置防膨胀措施），并增加首轮输入与后续工具返回量分项统计；
> - **WP3**：要求批量身份接口复现 `program_facts_result()` 的精确判定（函数体唯一性、函数体完整性、构建依赖完整性及 `owner.usr` 派生 `function_identity`），覆盖同 scope 双函数体反例，并保持对外 `instance_semantics_not_current` 异常与 `__cause__` 原因链；
> - **WP4**：更正 `0041`/`0123` 根因诊断（`llm_client.py:2831-2833` 在 `submission_only` 时已清空 `final_fact_tool`，实为该轮缺少 submission-only 用户指令与 `tool_choice="required"` 且对模型仍返回未开放工具未给单次修复机会），明确将 `tests/test_validator_terminal_runtime_review.py:203` 既有基线失败与 WP4 验收拆分记录；
> - **评审签收口径**：新增 3.3 节，写明独立 `deep` 二期 `trial` 相对 `deep-01`（默认 129 / 含复核 133）逐 ID 新增/丢失与各层完成率的硬性签收口径。
> **分工边界**：开发方（Astra）负责按本计划编码落地、编写正反例单元测试、在 WSL Linux 虚拟环境跑齐定向回归与静态门禁、执行无 LLM 离线 `smoke` 验证，并提交结构化自测回执（**不执行完整 LLM Range Benchmark**）；隔离环境下的 Range `deep` 对照 `trial` 与最终签收由评审方独立开展。

---

## 0. 实测基线证据与强制红线

### 0.1 一期 `deep-01` 实测诊断事实

基线对照：`deep-trial-deepseek-v4.1-flash-20261207-01/run-01` vs `balanced-trial-deepseek-v4.1-flash-20261207-b3b1r3/run-01`（模型 `deepseek-v4.1-flash`，Range C/C++ v17，141 条真值 / 109 条高危+严重，均为单次 `trial`，`release_eligible=false`）：

1. **质量现状**：`deep-01` 默认视图 TP `129/141`（`91.49%`，较 `balanced` +8 TP / 0 丢失），高危+严重 `103/109`（`94.50%`，+4 HC），Active Discovery 独占贡献默认 **+2 TP**（`ISSUE44-005` [high, CWE-787]、`RANGE-009` [medium, CWE-362]）；含复核视图 TP `133/141`（`94.33%`，+8 TP / 0 丢失），AD 再增 1 条独占 TP（`ISSUE44-009` [medium, CWE-252]，`source_ref` 1635 行 → `sink_ref` 1637 行，且该候选携带 3 条 `assumptions`）。同时 AD 带来 **13 条默认有效 FP**（含复核 **34 条**），拖累默认 Root Prec `76.58% → 70.88%`、含复核 Root Prec `69.44% → 59.38%`。
2. **组合层 100% 失败 + 在途硬取消导致两项红线告警（单一主因）**：
   - 96 个执行单元中，**64 个 `FN` 单元**仅消耗 **3.43M Token（22.5%）**、`577.2s`，完成 54 份 summary（含 143 条 obligations：`fulfilled=62 / unknown=46 / open=20 / retained=14 / transferred=1`）并产出 **100%（47/47）** 提交候选与全部独占 TP；
   - **24 个 `FEATURE` + 8 个 `MODULE` 单元完成率为 `0/32`（0%）**，却消耗 **11.78M Token（77.5%：8.37M + 3.41M）**、`1,379.4s`（`feature_compose_s=390.8s` + `module_compose_s=988.6s`），产出 **0 个**提交候选。
   - 失败拆分：`16` 次 `unit_deadline_exceeded`（`1 FN + 13 FEATURE + 2 MODULE`）+ `26` 次 `model_incomplete`（`9 FN + 11 FEATURE + 6 MODULE`，其中 25 个以终态工具调用截断结束）。
   - **源码与 trace 复核根因**：
     - `hierarchical_discovery.py:1239-1246` 将 `CancellationToken(timeout_seconds=self.timeout)` 直接绑定到 HTTP 客户端，120s 定时触发时直接中断在途 HTTP 请求，产生全部 **16/16** 条 `failed_unknown_usage`（`error_category=cancelled`），导致 `provider_usage_coverage = 0.9965`（`4609/4625`、`telemetry_complete_rate=0.0`），并生成 `16 × 2 = 32` 条 `usage_accounting.errors`（`not provider-reported` + `no finish_reason`），将 `protocol_anomaly_count` 从 `5` 拉高至 **`37`**；
     - `deep-01` 中 24 个 `feature` 全部未产出摘要，因此本次 `module` 上下文膨胀的主因并非重复嵌入已完成 feature，而是**无节制的 `read_semantic_unit` 成员读取**（8 个 `module` 首轮输入中位数约 **28.9K Token**，每会话读取成员中位数 **14 次**，将单次请求峰值中位数推至 **127.5K Token**）；同时 `hierarchical_discovery.py:1085-1095` 在 `feature` 恢复产出后仍会在 `module` 中同时嵌入成员函数与子 `feature` 摘要（需一并做前置防膨胀）；
     - 最终输出在膨胀上下文下触发 8192 `finish_reason="length"`（`truncated_tool_call`），而 `ContractDiscoveryAgent.run()`（`608-620` 行）未接入 `on_terminal_length_retry`；此外共享基类 `zscope/agents/base.py:385-410, 600-616` 会先从历史 assistant 文本抽 JSON 再检查 `single_pass_final_tool` 失败，存在“修复失败却误从历史文本发布摘要”的隐患。
3. **AD 假阳模式与去重边界**：
   - 默认 13 条 / 含复核 34 条 AD 有效 FP 集中在缺乏安全后果的防御性告警：`unchecked_return`（3/7，如默认属性 `pthread_mutex_init(..., NULL)` 或无下游依赖 sink 的薄包装器）、`state_inconsistency`（0/3）、`lost_wakeup`（2/2）、`semantic_mismatch`（0/2）、`busy_loop`（1/1）。
   - 同函数重复告警需要严格区分“同一根因多标签”与“同对象同行的两个独立缺陷”（如无锁遍历竞争与自环无限循环需要分别修复），且跨家族去重绝不能依赖后缀通配（如 `state` 与 `ctx.state`）。
4. **高频新鲜度校验造成 ~15 分钟纯墙钟浪费**：
   - `hierarchical_discovery.py:1058` 以 `1.0s` 节流在全局 `check_lock` 下调用 `self.require_current()`（即 `parallel_analyzer.py:1324` → `instance_semantics_context.py:614` `require_all()`），且 `ContractDiscoveryAgent._tool_executor()` 单次工具调用内调用 **3 次** `self.require_current()`（`522/559/565` 行）。
   - 每次 `require_all()` 重读配置/规则/语义文件并对 309 个函数逐个调用 `get_function_program_facts()`（读取 `compilation_facts` 中的 `program_function` + `program_access` 大 JSON），致使 `instance_input_checks_s` 从 `balanced` 的 `32.4s` 升至 **`525.7s`**、`require_current_checks_s` 达 **`973.0s`**。
5. **Validator V3 剩余 5 条 `validator_result_v3_schema_or_scope_mismatch` 实证根因**：
   - **2/5（`0041`、`0123`）**：`llm_client.py:2831-2833` 在 `submission_only = True` 时已正确清空 `final_fact_tool`（只开放 `emit_validator_result_v3`），但因 `max_iteration_final = False` 未追加 submission-only 用户提示且未设 `tool_choice="required"`，模型在历史惯性下仍返回了未开放的 `record_validator_investigation_fact` 调用，而 `llm_client.py:3150` 未给单次修复机会即直接中止（`final_iteration_tool_calls_rejected`）；
   - **3/5（`0104`、`0126`、`0005`）**：`investigation.py:620-642` 在校验 `recorded_facts` 失败时未回显具体无效 ref / 可用 `TOOLFACT_*` 清单或期望 `subject_uid` 与 `claim_scope` 枚举（导致 `0126` 连续两次猜错撞上 `invalid_terminal_call_limit`）；且 `llm_client.py:3424` 仅对 `syntax_error` 授予终态单次修复，未对最后一轮语义/引用校验失败授予 1 次 submission-only 修复（导致 `0104`、`0005` 直接落 `malformed_output`）。

### 0.2 强制红线（违反任一条即验收不通过）

1. **档位严格隔离**：WP1/WP2 的全部 Active Discovery 预算、调度与去重变更必须严格限定在 `deep` 档，不得改变 `fast`/`balanced` 默认行为（`active_discovery` 保持关闭，不增加任何 LLM 调用）。WP3/WP4 为通用性能与协议缺陷修复，不得改变 `fast`/`balanced` 的预算档位与判定门槛。
2. **零召回损失与反过度收紧底线**：严禁通过提高 `claims.py` 正向确认门槛、按“是否存在 `assumptions`”一刀切过滤候选，或用宽泛跨家族规则合并独立缺陷来凑精确率；本计划**不修改 `zscope/core/validation/claims.py` 的正向确认标准**。
3. **通用性与反作弊铁律**：严禁在产品代码、prompt 或过滤规则中硬编码任何 Range 文件名、函数名、符号名或目录名（如 `td_`、`_lifecycle_`、`_runtime_`、`_service_`、`lifecycle.c`、`main.c`、`plugin.c`）；Active Discovery 必须保持候选盲态，所有产出仍作为普通未确认候选进入共享 Validator 队列。
4. **保持 fail-closed 新鲜度、完整身份核验与父取消语义**：
   - WP1 绝不能削弱父 `CancellationToken` 的即时中止能力（`test_cancellation_returns_while_a_leaf_request_is_blocked` 必须继续通过）；
   - WP3 绝不能删除层边界/发布边界的 `check_current(force=True)`，批量身份查询必须完整复现 `program_facts_result()` 的唯一性与完整性校验，对外异常保持 `ValueError("instance_semantics_not_current")` 且保留原因链（`test_currentness_failure_does_not_publish_model_result`、`test_invalidated_layer_does_not_publish_completed_leaves`、`test_cross_build_reuse_preserves_currentness_before_rebinding`、`test_instance_currentness_revocation_r33.py` 必须全部通过）。
5. **物理 Token 守恒与 1.0 覆盖率目标**：协作式单元时限必须在**物理 HTTP 请求发送边界**前收束（覆盖退避/切端点重试，不放过超限后的 `terminal_repair`），保留已发在途请求完整结算，确保正常 `deep` 运行 `failed_unknown_usage = 0`、`provider_usage_coverage = 1.0`、`token_conservation_passed = true`。
6. **不动无关文件**：不修改 `zscope/agents/*/AGENT.md`，不改动任何历史 `test/range/benchmark-artifacts/`，不改动 `native/clang-indexer/`。
7. **WSL 环境纪律**：全部 `pytest`、`mypy`、`compileall` 和离线 `smoke` 均在 **WSL Linux 虚拟环境**执行；不执行完整 LLM Range Benchmark。

---

## 1. 工作包总览与实施顺序

| 编号 | 优先级 | 目标 | 主要涉及文件 | 预期效果 |
|---|---|---|---|---|
| **WP1** | **P0** | 物理发送边界协作式时限 + 组合层限读/减载/含 `retained` 门控 + 严格终态工具验收与修复重试 + 分项上下文遥测 | `zscope/orchestration/hierarchical_discovery.py`, `zscope/agents/base.py`, `zscope/framework/llm_client.py`, `zscope/config/runtime_defaults.yaml`, `zscope/config/config.py`, `zscope/config/support.py` | 消除 16 次在途硬取消与超限重试（恢复 `provider_usage_coverage=1.0`、砍掉 32 条 usage 错误）；组合层成员读取与体积受控且保留 `retained` 追踪；彻底封堵历史文本伪发布摘要 |
| **WP2** | **P0** | Active Discovery 通用安全见证收紧 + 严格同根因去重 + 保留有下游依赖的 `unchecked_return` | `zscope/orchestration/hierarchical_discovery.py`, `zscope/config/runtime_defaults.yaml`, `zscope/config/config.py` | 降低防御类低价值有效 FP 与 AD 验证开销，同时完整保留 `ISSUE44-005`/`RANGE-009`/`ISSUE44-009` 及同对象同行的独立双缺陷 |
| **WP3** | **P1** | 消除 `require_current_checks_s` 与 `instance_input_checks_s` 高频重复校验（完整复现 `program_facts_result` 判定） | `zscope/orchestration/hierarchical_discovery.py`, `zscope/orchestration/instance_semantics_context.py`, `zscope/retrieval/code_index.py`, `zscope/retrieval/clang_backend.py` | 保留全部发布/层边界 fail-closed 与同 scope 双函数体拒收，消除每 1s 全局锁争用与 309×N 全量 JSON 反序列化，`instance_input_checks_s` 从 525.7s 压回 <30s |
| **WP4** | **P1** | 修复 Validator V3 剩余 5 条 `validator_result_v3_schema_or_scope_mismatch` | `zscope/framework/llm_client.py`, `zscope/agents/validator_agent/investigation.py` | 为 `submission_only` 补齐显式提示 + `tool_choice="required"` + 未开放工具单次修复；补齐 `_prepare_fact` 精确错误提示与最后一轮 `schema` 单次修复，目标 Validator 协议异常归零 |

推荐实施顺序：**WP1 → WP4 → WP2 → WP3**（WP1 与 WP4 共用 `llm_client.py` 终态修复/时限机制，相邻落地最干净；再做 WP2 质量收紧与 WP3 性能优化）。

---

## 2. 分项详细工程规格

### WP1（P0）：物理发送边界协作式时限 + 组合层减载/门控 + 严格终态工具验收与遥测

#### 源码锚点
- `zscope/orchestration/hierarchical_discovery.py:470-621`（`ContractDiscoveryAgent`）、`623-645`（`inherited_obligations`）、`749-880`（`_select_bounded_units`）、`1080-1281`（`compute`）、`1333-1484`（分层执行与软预算）
- `zscope/agents/base.py:165-225, 340-430, 577-640`（`JsonToolAgent._run_json_conversation` 与 `_extract_json_output`）
- `zscope/framework/llm_client.py:1519-1670`（`chat_completion` 物理重试/退避循环）、`2725-2960, 3070-3120`（`run_conversation_with_tools`）
- `zscope/config/runtime_defaults.yaml`、`zscope/config/config.py`、`zscope/config/support.py`

#### 具体改法

1. **分离父取消令牌与协作式 `soft_deadline_at`，并将检查下沉到物理请求发送边界**：
   - 新增内部轻量异常（如 `SoftDeadlineReachedError`，**不继承 `CancellationError`**，区别于父取消）或在 `LLMClient.chat_completion(...)` 与 `run_conversation_with_tools(...)` 新增可选参数 `soft_deadline_at: Optional[float] = None` 与 `soft_deadline_reserve_seconds: float = 15.0`（默认 `None`，不影响既有调用方）：
     - **物理发送边界检查（`chat_completion()` 内部重试循环 `llm_client.py:1611-1665`）**：在每次物理尝试准备发送 HTTP 请求**之前**（包括首次尝试、端点配额等待后、退避睡眠前/后、切换备用端点/模型前），均检查 `soft_deadline_at is not None and time.monotonic() >= soft_deadline_at`；若已到期，**不再发起下一次物理 HTTP 请求**（也不进入超限退避睡眠），立即以 `SoftDeadlineReachedError` 退出；若物理 HTTP 请求**已经发出**，绝不因 `soft_deadline_at` 中断在途连接，让该请求完整结算并记录真实 provider usage；
     - **会话轮次入口检查（`run_conversation_with_tools()`）**：每轮调用 `chat_completion` 前检查 `soft_deadline_at`（**包括 `terminal_repair` 轮，取消超限豁免**）：
       - 若已到期（`time.monotonic() >= soft_deadline_at`），直接结束会话并标注 `soft_deadline_reached=True`；
       - 若剩余时间 `<= soft_deadline_reserve_seconds` 且尚未进入终态收敛，将本轮直接切换为 `force_no_tool_final = True`（仅开放 `terminal_tool_name` 并设 `tool_choice="required"`），促使模型立即提交终态工具；
       - 将 `soft_deadline_at` 透传进每一次 `self.chat_completion(...)` 调用，捕获 `SoftDeadlineReachedError` 后保留已有累计 usage 与会话历史，返回 `soft_deadline_reached=True`（绝不记为 `failed_unknown_usage`）。
   - 在 `HierarchicalDiscovery.compute()`（`hierarchical_discovery.py:1239-1267`）：
     - 不再创建 `CancellationToken(timeout_seconds=self.timeout)` 绑定到 HTTP 客户端；仅在 `parent_token is not None` 时绑定 `bind_cancellation_token(parent_token)`（父取消仍即时中断阻塞 I/O）；
     - 传入 `soft_deadline_at = time.monotonic() + self.timeout`；若单元因 `soft_deadline_reached` 未产出合法 summary，记 gap `reason="unit_time_budget_reached"`（计入 `unit_timeout_wasted_s`），但 `tokens_complete` 保持 `True`、`failed_unknown_usage = 0`。

2. **重平衡 `deep` 单元配额 + 含 `retained` 责任的组合层门控**：
   - 在 `zscope/config/runtime_defaults.yaml` 与 `zscope/config/config.py` 调整 `deep` 默认参数（仅影响 `deep`，不改变 `fast`/`balanced`）：
     - `active_discovery_max_units: 96`
     - `active_discovery_max_function_units: 80`（原 64）
     - `active_discovery_max_feature_units: 12`（原 24）
     - `active_discovery_max_module_units: 4`（原 8）
     - `active_discovery_leaf_max_iterations: 5`（原 4）
     - `active_discovery_max_iterations: 5`（原 8）
     - `active_discovery_soft_token_budget: 12000000`（原 15M）
     - 组合层软预算占比上限（内部/配置默认 `0.35`，保证组合层不会挤占函数层预算）。
   - **组合层按需门控（显式包含 `retained` 责任）**：
     - 定义活跃跨边界责任状态集合 `_ACTIVE_OBLIGATION_STATUSES = {"open", "transferred", "unknown", "retained"}`；
     - 仅当某个 `feature` / `module` 单元满足以下至少一项时才调度 LLM 组合，否则跳过并记录 gap `reason="composition_no_unresolved_boundary"`：
       1. 存在至少 1 条子 summary 含有 `status in _ACTIVE_OBLIGATION_STATUSES`（含 `retained`，以支持父层发现共享槽位覆盖写或缺失销毁路径），且该组合包含 ≥2 个成员单元（使父层有跨成员路径可核查）；或
       2. 存在跨已完成子单元的调用边（`edges` 连接 ≥2 个成员）且存在至少 1 条跨成员 `unknowns` / `coverage_gaps`。
     - 注意：在 `inherited_obligations()` 与 `request["inherited_obligations"]` 中**完整保留 `retained` 责任及其 `object` 与 `generation` 字段**（仅过滤已完全 `fulfilled` 的责任；上限 24 条时优先保留 `open`/`transferred`/`retained`，再保留 `unknown`）。

3. **精准治理组合层上下文膨胀 + 分项 Token 遥测**：
   - **主膨胀源控制（`read_semantic_unit` 限读与紧凑视图）**：`deep-01` 实测 8 个 `module` 首轮输入中位数 ~28.9K、后续因中位数 14 次 `read_semantic_unit` 膨胀至 127.5K。在 `ContractDiscoveryAgent` 对组合单元（`len(self.members) > 1`）设定 `read_semantic_unit` 读取次数上限（如 `max_member_reads = 4`；达上限返回结构化错误提示立即调用 `emit_contract_summary`），且组合单元通过 `read_semantic_unit` 读取成员时仅返回紧凑源码、签名与 manifest（不含大体积原始 AST/CFG facts，需细节时仍可通过 `read_semantic_evidence` 分页按需读取）。
   - **前置防重复嵌入与输入紧凑化**：当 `unit["level"] == "module"` 时，优先纳入已完成子 `feature` summary，仅对未被任何已完成子 `feature` 覆盖的孤立成员函数纳入其 function summary；`request["children"]` 统一经 `_compact_summary_payload(..., is_parent=(unit["level"] == "module"))` 投影（确保 `_compact_summary_payload` 保留 `obligations` 中的 `retained` 及 `generation`），`coverage_gaps`/`child_summary_gaps` 各截断至 16 条。
   - **分项上下文遥测**：在 `HierarchicalDiscovery` 结果元数据（`budget` 或 `context_telemetry`）中按层（`function`/`feature`/`module`）分别记录：`attempted_units`、`completed_units`、`skipped_gate_units`、`initial_prompt_tokens`（首轮输入累计/中位数）、`tool_return_tokens`（后续工具返回估算/增量 prompt Token）与 `member_read_count`，便于二期 `trial` 客观检验压缩措施实际省在首轮还是工具返回阶段。

4. **严格终态工具验收门禁 + 关闭 thinking 的终态修复重试**：
   - **封堵历史文本伪发布漏洞（关键修复）**：在 `zscope/agents/base.py:385-428` 中，当 `single_pass_final_tool=True` 且存在 `json_output_spec` 时：
     - **先检查 `bool(result.get("terminal_tool_valid"))`**，**仅**从当前轮验收通过的 `result.get("terminal_tool_payload")` 取结果并校验；
     - 严禁调用 `_text_sources(...)` / `extract_json_blocks(...)` 从历史 assistant 文本回退抽取 JSON 充当终态摘要；
     - 若 `terminal_tool_valid` 不为 `True`，`ContractDiscoveryAgent.run()` 必须返回 `AgentResponse(success=False, ...)`，`HierarchicalDiscovery.compute()` 绝不发布或写入磁盘缓存。
   - **接入终态单次修复重试**：在 `ContractDiscoveryAgent.run()`（`hierarchical_discovery.py:600-620`）透传 `on_terminal_length_retry`（使 `finish_reason == "length"` 时触发 1 次 `thinking={"type": "disabled"}`、`tool_choice="required"` 的紧凑 `emit_contract_summary` 重试，受上述同一 `soft_deadline_at` 约束），并复用 WP4 的最后一轮 `terminal_repair="schema"` 机制，将 `summary_validation_error` 的精确错误（如非法 `FN_<id>:<line>` 引用）反馈模型做 1 次修复；若修复仍未通过 `terminal_tool_valid == True`，则诚实返回 `model_incomplete`（不伪造摘要）。

#### 验收标准（正反例单元测试）
- **正例 1（协作式时限不中断在途 HTTP）**：mock 首次 `chat_completion` 耗时超过 `soft_deadline_at` 但正常返回 usage，断言不抛出 `CancellationError`、不产生 `failed_unknown_usage`，在下一轮前收束为 `unit_time_budget_reached` 且 `tokens_complete == True`。
- **反例 1（物理请求重试边界拦截）**：mock 首个物理 HTTP 请求在截止前失败并触发退避/切端点，退避跨过 `soft_deadline_at`，断言底层物理 HTTP 发送函数**实际仅调用 1 次**，截止后绝不发出第 2 次请求（包括 `terminal_repair` 场景）。
- **反例 2（父取消仍即时中止）**：外部取消 `parent_token` 时阻塞单元仍即时中止（`test_cancellation_returns_while_a_leaf_request_is_blocked` 绿灯）。
- **反例 3（封堵历史文本伪发布）**：mock 客户端返回 `truncated=True`、`terminal_tool_valid=False`，但在历史 assistant 文本里放置一份完全合法的 `contract_summary` JSON；断言 `ContractDiscoveryAgent.run()` 返回 `success=False`，`HierarchicalDiscovery.run()` 不发布摘要也不写缓存文件。
- **正例 2（`retained` 责任触发父层组合与覆盖写检测）**：子函数 `f1` 仅输出 1 条 `status="retained"`（带 `object` 与 `generation`）的义务，兄弟函数 `f2` 在共享槽位发生覆盖写；断言父 `feature` 单元**不被门控跳过**，且 `request["inherited_obligations"]` 完整包含该 `retained` 义务及其 `generation`。
- **正例 3（限读、去重嵌入与分项遥测）**：组合单元超过 `max_member_reads` 时返回结构化限读提示；`module` 下含已完成 `feature(f1, f2)` 与孤立 `f3` 时仅嵌入 `feature` 与 `f3`；结果包含按层统计的 `initial_prompt_tokens`、`tool_return_tokens`、`member_read_count` 与 `attempted_units`/`completed_units`。
- **正例 4（长度截断与引用小错单次修复）**：mock 首次返回 `finish_reason="length"` 或非法 `FN_...` 引用，验证触发 1 次关闭 thinking 修复并通过 `terminal_tool_valid == True` 验收；若修复仍失败则返回 `model_incomplete`。
- **反例 4（档位隔离）**：`fast` 与 `balanced` 配置解析与运行均不开启 Active Discovery，新增 `deep` 参数不影响 `fast`/`balanced`。

---

### WP2（P0）：Active Discovery 通用安全见证收紧 + 严格同根因去重

#### 源码锚点
- `zscope/orchestration/hierarchical_discovery.py:43-79`（`CONTRACT`）、`1313-1331`（单单元候选上限）、`1617-1778`（`_subjects_match` 与 `filter_active_discovery_candidates`）
- `zscope/config/runtime_defaults.yaml`、`zscope/config/config.py`

#### 具体改法

1. **收紧 `CONTRACT` 通用安全见证准则（零项目硬编码）**：
   - 在 `hierarchical_discovery.py:73-78` 明确补充通用发现准则：
     - 每条 `hypothesis` 必须给出**具体安全后果的 sink**（内存破坏、UAF/Double-Free、存在并发访问者的竞争、权限/协议校验绕过、锁/资源泄漏、或明确操作在未初始化/失败状态上的下游依赖安全 sink）；
     - 避免发射无具体安全破坏后果的防御性/风格观察：缺乏下游依赖误用 sink 的纯 `unchecked_return`（如默认属性互斥锁初始化返回值未检、薄包装器丢弃常规状态/统计返回码）、`semantic_mismatch`、`busy_loop`、无内存/并发/协议破坏后果的宽泛 `state_inconsistency`/`logic_error`；
     - 同一函数内对同一底层根因只发射 1 条最贴切的缺陷类型与见证，但对同一对象上**违反不同安全条件、需分别修复的两个独立缺陷**应各自保持清晰独立的 `violated_condition` 与 `source_ref`/`sink_ref`。
   - 调整 `deep` 默认候选收敛配额：
     - `active_discovery_max_candidates_per_unit: 2`（原 3）；
     - `active_discovery_max_candidates: 40`（原 60）。

2. **升级 `filter_active_discovery_candidates()`（严格同根因，宁留两条不误吞独立缺陷）**：
   - **不改 `assumptions` 为硬过滤**：**彻底移除** v1 的“有 `assumptions` 就抑制”规则！`assumptions` 仅保留为 Pass 3 全局排序优先级（零假设优先于有假设）与 Validator 验证义务，绝不在入队前删除带假设但具备具体下游依赖的真实候选（如 `ISSUE44-009`）。
   - **Pass 1（AD 内部去重——严格同根因判定）**：
     - 同家族 `(build, usr, mech)` 保持既有行距 `<= 3` 去重；
     - **跨家族合并改为强同根因门禁**（同一 `(build, usr)` 内，以下条件**必须全部同时满足**，任一项证据不足均**保留两条**）：
       1. 归一化主体**精确相等且非空**（`subject != "" and subject == k_subj`，**禁止**使用 `_subjects_match` 的 `.` 后缀匹配，防止 `state` 误并 `ctx.state`）；
       2. 对象代次不冲突（提取 `resource_signature.generation`：若二者均非空，必须 `gen_a == gen_b`）；
       3. 精确同锚点：`sink_line > 0 and k_sink > 0 and abs(sink_line - k_sink) <= 1` **且** `source_line > 0 and k_src > 0 and abs(source_line - k_src) <= 1`；
       4. 被违反条件指向同一底层机制：对 `violated_condition` 做归一化分词 Jaccard 相似度（或核心关键词集合重合度）满足强一致阈值（如 `>= 0.6`），若 `violated_condition` 明显不同（例如“无锁遍历共享链表竞争” vs “自环赋值导致遍历无限循环”），**强制保留两条**！
   - **Pass 2（静态覆盖去重——收紧跨家族主体匹配）**：
     - 精确同家族 `anchor["mechanism_family"] == mech` 保持既有逻辑；
     - 兼容跨家族（`_COMPATIBLE_STATIC_FAMILIES`：`concurrency↔lock_path`、`temporal_memory↔invalid_release↔resource_lifecycle`、`bounds_range↔protocol`）仅在同时满足以下条件时才抑制：**精确主体相等且非空**（禁止后缀匹配）、`abs(sink_line - a_line) <= 2`、代次不冲突（若均有 `generation`）、且 `source_line` 兼容（若均有正整数 `source_line`，须 `abs(source_line - a_src) <= 2`）；**证据不足时一律保留两条**。
   - **Pass 2.5（纯结构化低信号门槛，绝不按 `assumptions` 过滤）**：
     - 仅对 `defect_class == "unchecked_return"` 执行客观结构检查：要求 `source_ref` 与 `sink_ref` 指向不同行（即 `source_line != sink_line` 且均有效，确认候选同时指明了“可失败调用点”与“后续依赖该结果的下游 sink 行”），若 `source_ref == sink_ref`（仅抱怨某行丢弃了返回值却未给出任何下游依赖 sink），则抑制并计入 `suppressed_low_signal`；
     - 同步在 `mode_outcomes()` 与 `parallel_analyzer.py` 日志中记录 `deep_suppressed_low_signal`，保证漏斗计数 `raw == submitted + dup_discovery + dup_static + low_signal + budget_cap` 严格守恒。

#### 验收标准（正反例单元测试）
- **必保离线回放用例（`ISSUE44-009` 结构回放）**：构造与 `deep-01` 归档 `ISSUE44-009` 同结构的匿名候选（`defect_class="unchecked_return"`、`source_ref="FN_x:1635"`、`sink_ref="FN_x:1637"`、携带 3 条 `assumptions`），断言经 `filter_active_discovery_candidates()` 后**完整保留并进入 `submitted`**（绝不被拦截）。
- **正例 1（无下游依赖 sink 的 `unchecked_return` 过滤）**：`defect_class="unchecked_return"` 且 `source_ref == sink_ref`（无下游依赖行），被 `suppressed_low_signal` 拦截且漏斗计数守恒。
- **反例 1（同对象、同一行、两个独立缺陷必须保留两条）**：同一函数第 714 行、同一对象 `pipe` 上，一条为 `concurrency_race`（`source=712, sink=714`，条件“无锁遍历共享链表”），另一条为 `infinite_loop`（`source=726, sink=714`，条件“自环赋值导致遍历无限循环”），断言 Pass 1 **保留两条**，绝不合并。
- **反例 2（后缀相似但不同主体绝不跨家族合并）**：同函数同相邻行主体分别为 `state` 与 `ctx.state`（或代次 `gen_1` vs `gen_2`），Pass 1 与 Pass 2 跨家族逻辑均**保留两条**。
- **反例 3（静态不同缺陷不误杀 AD 盲区）**：静态候选为 `memory_leak@1979`（`obj_a`），AD 为 `buffer_overflow@1977`（`buf`），Pass 2 完整保留 AD 候选。
- **正例 2（真正同根因同条件跨家族重复折叠）**：同一函数同源同行、主体精确相等、代次一致且 `violated_condition` 高度一致的两条跨家族重复 AD 候选，Pass 1 保留高优先级 1 条。

---

### WP3（P1）：消除 `require_current_checks_s` 与 `instance_input_checks_s` 高频重复开销

#### 源码锚点
- `zscope/orchestration/hierarchical_discovery.py:521-571`（`ContractDiscoveryAgent._tool_executor`）、`1050-1066, 1365-1464`（`check_current` 节流与层边界检查）
- `zscope/orchestration/instance_semantics_context.py:614-717`（`InstanceSemanticsContext.require_all`）
- `zscope/retrieval/code_index.py:1840-1915`、`zscope/retrieval/clang_backend.py:1153-1181`、`zscope/retrieval/build_context.py:83-126`（`program_facts_result`）

#### 具体改法

1. **消除 `ContractDiscoveryAgent._tool_executor` 内部冗余校验与 1.0s 高频锁争用**：
   - 在 `hierarchical_discovery.py:521-571`：移除工具执行末尾的两次冗余 `self.require_current()`（`559`、`565` 行），保留工具入口前 `self.require_current()`（配合 `parent_token.raise_if_cancelled()`）；
   - 在 `hierarchical_discovery.py:1053-1063`：将非强制周期校验间隔从 `1.0s` 提升至 `30.0s`（支持构造参数 `freshness_check_interval_seconds: float = 30.0`）；层开始前（`1365`）、层发布与写缓存前（`1406`）、跨构建命中回写前（`1178`）及结束前（`1464`）继续保留 `check_current(force=True)`，零弱化 fail-closed 边界。

2. **批量化 `InstanceSemanticsContext.require_all()` 的函数身份核验（严格复现 `program_facts_result()` 语义）**：
   - 现状分析：`clang_backend.py:1161-1180` 对精确构建查询 `compilation_facts`（同时拉取 `program_function` 与大体积 `program_access`），再由 `build_context.py:83-126` `program_facts_result()` 判定：
     1. `len(bodies) == 1`（`bodies` 为 `kind == "program_function"` 行；`len(bodies) > 1` 必须判 `complete=False, reason="ambiguous_function_identity"`，绝不能放过同 scope 重复函数体！）；
     2. `bool(bodies[0].get("complete")) is True`；
     3. `bool(selected_context["dependencies_complete"]) is True`；
     4. 从 `bodies[0]["owner"]["usr"]` 构造 `function_identity = {"build_context_id": build_context_id, "usr": usr, "key": ...}`，并核对 `usr == scope.usr` 与 `build_context_id == scope.build_context_id`。
   - **批量接口设计**（实时查当前 SQLite，不做跨边界缓存）：
     - 在 `CodeIndex` / `ClangBackend` / `CompilationFacts` DB 层新增 `get_function_program_fact_identities(scopes: Sequence[tuple[str, str, str]]) -> dict[tuple[str, str, str], dict[str, Any]]`（入参为 `(build_context_id, usr, source)` 列表）：
       - 按 `build_context_id` 分组，每个构建仅读取 1 次 `selected_context` 并只查 `kind = 'program_function'`（彻底跳过海量 `program_access` 行）；
       - 复现与 `program_facts_result()` **完全等价**的判定：统计每个目标 `(build_context_id, usr, source)` 命中的 `program_function` 行数，当且仅当 `row_count == 1`、`bool(row.complete) is True`、`bool(context["dependencies_complete"]) is True` 且 `owner.usr == usr` 时返回 `{"complete": True, "build_context_id": build_context_id, "function_identity": {"build_context_id": build_context_id, "usr": usr, "key": ...}}`；若 `row_count > 1` 返回 `{"complete": False, "reason": "ambiguous_function_identity"}`；若 `row_count == 0` 返回 `{"complete": False, "reason": "function_identity_not_found"}`。
       - 若需优化 JSON 解析耗时，可在 SQLite 层按 `kind = 'program_function'` 一次性批量拉取必要列/轻量字段（或 `json_extract` `$.complete` 与 `$.owner.usr`，并带 `COUNT(*)` 精确校验 `row_count == 1`，同时兼容无 JSON1 时回退 Python 解析单行），确保**零误拒正常记录、零放过重复函数体**。
     - `InstanceSemanticsContext.require_all()`（`692-716` 行）：若 `callable(getattr(self.code_index, "get_function_program_fact_identities", None))` 则走批量校验，否则回退逐项 `get_function_program_facts()`（兼容所有轻量 mock）；校验失败仍抛内部 `ValueError("instance_semantics_function_identity_changed")`，由外层 `713-716` 行统一包装为对外 `ValueError("instance_semantics_not_current") from exc`（保留原因链）。

#### 验收标准（正反例单元测试）
- **正例 1（节流与冗余消除）**：多 worker 并发运行时，非强制 `check_current` 按 `freshness_check_interval_seconds` 节流；单次 `_tool_executor` 仅调用 1 次 `require_current`。
- **反例 1（fail-closed 零退化）**：既有 `test_currentness_failure_does_not_publish_model_result`、`test_invalidated_layer_does_not_publish_completed_leaves`、`test_cross_build_reuse_preserves_currentness_before_rebinding` 与 `tests/test_instance_currentness_revocation_r33.py` 100% 原样通过。
- **正例 2 / 反例 2（批量身份查询精确等价）**：真实 SQLite `CodeIndex` 上：
  - 正常记录与逐项 `get_function_program_facts()` 判定完全一致；
  - **同一 `(build_context_id, usr, source)` 存在 2 条 `program_function` 行（重复函数体反例）**时，批量接口返回 `complete=False` / `reason="ambiguous_function_identity"`，`require_all()` 抛出 `ValueError("instance_semantics_not_current")` 且 `str(exc.__cause__) == "instance_semantics_function_identity_changed"`；
  - `complete=False`、`dependencies_complete=False`、`owner.usr` 不匹配或记录缺失时，均抛出 `ValueError("instance_semantics_not_current")` 且原因链正确。

---

### WP4（P1）：修复 Validator V3 剩余 5 条 `validator_result_v3_schema_or_scope_mismatch`

#### 源码锚点
- `zscope/framework/llm_client.py:2830-2865`（`submission_only` 提示）、`2929-2956`（`request_tools` 与 `tool_choice`）、`3137-3165`（`final_iteration_tool_calls_rejected`）、`3420-3445`（终态单次修复触发）
- `zscope/agents/validator_agent/investigation.py:613-655`（`_prepare_fact` 错误提示）

#### 具体改法

1. **修复 `0041`/`0123` 实际失败路径（不误改既有 `final_fact_tool` 清理逻辑，完整保留上一轮事实登记能力）**：
   - 确认现状：`llm_client.py:2831-2833` 在 `submission_only=True` 时已清空 `final_fact_tool`，请求工具集已是 `[{terminal_tool_name}]`；`0041`/`0123` 失败是因为 `submission_only=True` 且 `max_iteration_final=False` 时既未注入 submission-only 指令、也未设 `tool_choice="required"`，且当模型仍返回未开放工具 `record_validator_investigation_fact` 时 `3150` 行直接中止会话。
   - **改法**：
     - 在 `llm_client.py:2863-2865`：当 `submission_only` 为 `True` 且未因 `max_iteration_final` 注入过提示（且 `not terminal_repair`）时，追加一条简洁 user 指令明确告知“事实登记与其他工具现已关闭，本轮只允许调用 `{terminal_tool_name}` 提交最终结论”；
     - 在 `llm_client.py:2938-2954`：当 `final_iteration and terminal_tool_name` 且 `request_tools` 仅含唯一终态工具 `[terminal_tool_name]`（即 `submission_only` 或无 `final_fact_tool` 的最后一轮）时，自动设置 `completion_kwargs["tool_choice"] = "required"`；
     - 在 `llm_client.py:3150`：当 `final_iteration and tool_calls and not final_iteration_has_only_terminal`（模型在工具关闭后仍返回未开放工具）且 `not terminal_repair` 时，若存在 `terminal_tool_name`（且未超 `soft_deadline_at`），给 **1 次且仅 1 次** `terminal_repair = "tool"`（`thinking={"type": "disabled"}`、`request_tools=[terminal_tool_name]`、`tool_choice="required"`，向模型注入明确错误消息“上述工具已禁用，请仅调用 `{terminal_tool_name}`”并 `max_iterations += 1` 若已达上限）；若修复轮仍返回非终态工具，则按既有路径记录 `final_iteration_tool_calls_rejected` 并中止。

2. **增强 `_prepare_fact` 的可执行修复提示（消除 `0126` 重复猜错及 `0104`/`0005` 根因）**：
   - 在 `investigation.py:620-624`（引用未知 `evidence_refs`）：
     - 在错误文案中明确列出未知 ref（最多 4 个）以及当前会话 `catalog` 中可用的前 12 个有效 `TOOLFACT_*` / 输入 `FACT_*` ID，指导模型直接替换为有效引用或移除未佐证的 `recorded_facts` 项；
   - 在 `investigation.py:634-642`（`counterexample` 的 `subject_uid` 或 `claim_scope` 不匹配）：
     - 在错误文案中明确回显当前候选精确的 `subject_uid`（`self.subject_uid`）与合法 `claim_scope` 枚举（`candidate_premise`, `all_paths`, `all_accessors`）。

3. **在 `llm_client.py:3424` 补齐终态校验失败的 1 次 submission-only 修复（消除 `0104`/`0005` 与 WP1 `FN` 引用小错）**：
   - 扩展 `llm_client.py:3424`：当 `max_iteration_final and not terminal_repair and not validation.get("valid")` 且 `terminal_invalid_call_count <= 2` 时，授予 **1 次且仅 1 次** `terminal_repair = "schema"`（`thinking={"type": "disabled"}`、`request_tools=[terminal_tool_name]`、`tool_choice="required"`，受同一 `soft_deadline_at` 约束），把精确 `validation["error"]` 反馈给模型修复提交。
   - 严格有界：单会话 `terminal_repair` 总计最多触发 1 次（若此前已做过 `length`/`json` 修复后最后一轮仍 schema 错，视是否允许 `schema` 最多再给 1 次且硬封顶总修复次数 `<= 2`，绝不无限循环），不放宽任何 schema 或证据门槛。

#### 验收标准（正反例单元测试）
- **正例 1（检查发出的工具集合与 `tool_choice` + 保留上一轮事实登记）**：模拟 `forced_final_by_executor` 轮先合法登记事实（`record_validator_investigation_fact`），断言两轮发给 `chat_completion` 的 `tools` 依次为 `[{fact_tool, final_tool}]` → `[{final_tool}]`，且第二轮包含 `tool_choice="required"` 与 submission-only 指令。
- **正例 2（模拟模型仍返回未开放工具的恢复与封顶）**：在 `submission_only` 轮 mock 模型仍返回 `record_validator_investigation_fact`（复现 `0041`/`0123`），断言触发 1 次 `terminal_repair="tool"`（关闭 thinking、仅暴露 `emit_validator_result_v3`、`tool_choice="required"`）并成功提交；反例中若修复轮仍返回未开放工具，则立即停止并记录 `final_iteration_tool_calls_rejected`。
- **正例 3（`_prepare_fact` 精确修复提示）**：传入未知 `TOOLFACT_missing` 时错误包含该 ref 与当前可用 `TOOLFACT_*`；`counterexample` 错填 `subject_uid` 时错误包含精确 `self.subject_uid` 与合法 `claim_scope` 列表。
- **正例 4（最后一轮 `schema` 单次修复与封顶）**：模拟 `iterations == max_iterations` 时首次 `emit_validator_result_v3` 因 `recorded_facts` 校验失败被拒，触发 1 次 `terminal_repair="schema"` 后返回 `terminal_tool_valid=True`、`protocol_error=""`；若修复轮仍失败则立即停止并标 `terminal_tool_valid=False`。
- **基线失败隔离说明**：审阅已确认 `tests/test_validator_terminal_runtime_review.py:203` 存在一项既有基线失败（该用例第 202 行工具集合断言已通过，第 203 行因测试 fixture 提供的反例事实缺少当前构建绑定的 `read_code` 行证据导致 `verdict=="uncertain"` 而非 `"rejected"`）。Astra 须在自测回执中将该既有基线失败与 WP4 新增/通过测试**分别记录验收**，不得为绕过该用例而削弱 `read_code` 行证据校验。

---

## 3. WSL 验证门禁、Astra 交付规范与评审方签收口径

### 3.1 Astra 必须执行的 WSL 验证清单

所有命令必须在 **WSL Linux 虚拟环境**执行（例如 `/home/zeal/.venvs/zscope-deep-active-discovery-20261207-01/bin/python` 或仓库对应 WSL venv），禁止以原生 Windows Python 形成结论：

1. **语法与静态类型门禁（全部改动文件零错误）**：
   ```bash
   python -m compileall -f -q <all_modified_py_files>
   python -m mypy --follow-imports=silent <all_modified_py_files>
   ```
2. **定向单元测试回归**：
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
   （注：除上述 `test_validator_terminal_runtime_review.py:203` 既有基线失败需单独列明外，其余全部用例及本次新增用例须 **0 failed / 0 error**。）
3. **离线无 LLM `smoke` 回归**：
   ```bash
   zscope-benchmark run --language c_cpp --mode smoke \
     --work-directory /tmp/zscope-deep-opt-smoke-work \
     --output /tmp/zscope-deep-opt-smoke-out
   ```
   核对输出：`passed=true`、`llm_called=false`、`network_used=false`、`missing_entry_impls=[]`。
4. **文档同步**：若 `deep` Active Discovery 默认参数、协作式时限、组合门控或 Validator V3 终态修复行为发生变化，同步更新 `docs/modules/analysis-pipeline.md` 与 `docs/modules/execution-orchestration.md`，确保 `tests/test_agent_docs.py` 通过。

### 3.2 Astra 自测回执要求

Astra 完成后，将以下结构化自测回执写入 `docs/reports/deep_active_discovery_optimization_selftest.md`（UTF-8 无 BOM、LF、末尾换行），交由评审方开展隔离 Range `deep` 对照 `trial`：

1. **改动文件清单**（按 WP1–WP4 归类，附精确函数/符号变更摘要）；
2. **新增正反例单测清单**（逐条对应各 WP 验收标准，含 `ISSUE44-009` 匿名结构离线回放、历史文本伪发布反例、重试跨时限反例、`retained` 组合正例、同对象同行双缺陷反例、同 scope 双函数体反例及 `0041`/`0123` 模拟恢复用例）；
3. **WSL 实测命令与结果摘要**（`compileall`、`mypy`、`pytest` 通过数与耗时、单独列明的 `test_validator_terminal_runtime_review.py:203` 既有基线状态、离线 `smoke` 结果，以及 `fast`/`balanced` 档位未受影响的验证证据）；
4. **红线自检表**（确认未改 `zscope/agents/*/AGENT.md`、未硬编码 Range 符号、未改 `claims.py` 正向确认门槛、未污染历史 benchmark 产物）。

### 3.3 评审方独立 `deep` 二期 `trial` 逐条签收口径

Astra 交付并通过离线核验后，评审方在全新隔离快照与独立 venv 上执行 `zscope-benchmark run --language c_cpp --mode trial --scan-depth deep`（`deepseek-v4.1-flash`，明确标注 `trial`、`release_eligible=false`），并按以下**逐条口径**对比 `deep-01` 与 `balanced-b3b1r3` 签收（**严禁仅看总 TP 持平而掩盖真值丢失，也严禁把全部跳过组合层当成有效改进**）：

1. **逐 ID 零召回退化核验**：
   - 分别逐条比对 `deep-01` 默认视图 **129 个真值 ID** 与含复核视图 **133 个真值 ID**，以及 `balanced-b3b1r3` 默认 **121 个** / 含复核 **125 个真值 ID**，完整列出**新增 ID 与丢失 ID**；
   - 专项核验 Active Discovery 独占命中（默认：`ISSUE44-005`、`RANGE-009`；含复核：`ISSUE44-009`）是否完整保住或进一步扩大。
2. **Active Discovery 有效 FP 与分层真实执行核验**：
   - 分别核算 `default` 与 `with_needs_review` 的 AD 有效 FP（相对 `deep-01` 的 13 / 34 目标明显下降）与整轮 Root Prec 回升情况；
   - 必须单列 `FN` / `FEATURE` / `MODULE` 三层的 **`planned / selected / skipped_gate / attempted / completed`** 数量、`initial_prompt_tokens` vs `tool_return_tokens` 与 `member_read_count`，识别“组合层是否真实完成产出”而非“全部跳过造成的表面省费”。
3. **红线硬门禁核验**：
   - `failed_unknown_usage == 0`、`provider_usage_coverage == 1.0`、`telemetry_complete_rate == 1.0`；
   - `token_conservation_passed == true`、`queue_empty == true`、`decision_critical_omission_count == 0`、`explicit_attribution_coverage == 1.0`；
   - `protocol_anomaly_count == 0`（相对 `deep-01` 的 37 彻底归零；若非 0 须逐条归因）。
4. **成本与耗时核验**：
   - 分别报告发现阶段物理 Token（相对 `deep-01` 15.21M）、AD 验证增量 Token（相对 19.98M）、整轮总 Token（相对 130.52M）、发现阶段墙钟（相对 32.7m）、`instance_input_checks_s`（相对 525.7s）与 `require_current_checks_s`（相对 973.0s）、`scan_wall`（相对 3.09h）。
