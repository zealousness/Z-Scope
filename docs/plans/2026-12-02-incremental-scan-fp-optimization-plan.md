# Z-Scope 增量扫描误报治理：立刻落地优化方案与对比实验计划

日期：2026-12-02\
状态：待实施与实验（交付 `gpt-6.2-astra` 执行，完成后由规划方逐项验收）\
性质：工程优化与开发消融实验计划（所有实验产物均为 `development_only`、`formal_eligible=false`，不替代 formal/release 门禁）

---

## 0. 背景、目标与边界

### 0.1 问题陈述
Z-Scope 的增量扫描模式（`--diff-base` / `DiffImpactPlanner`）旨在仅针对版本变更代码进行安全扫描，但当前实际效果不佳，**误报显著高于同版本全量扫描**。代码核查表明，问题并非单一 `custom_prompt` 文案所致，而是四个叠加因素共同放大了误报：

1. **伪外部入口提升（最核心根因）**：`DiffImpactPlanner` 对整个改动函数体跑宽泛词法正则，将大量内部函数（`resource_owner`、`ownership_transfer`、`dispatcher`、`synthetic_internal_diff_entry` 等）提升为扫描根（`FunctionEntry`）；下游流水线（`Analyzer`、`CandidateLedger`、`ParallelAnalyzer._run_scan_validation_queue`、`evidence.py`）未透传结构化 `entry_exposure`，并将任何扫描根视为“公开/配置触发入口”（`public_trigger` + 禁止以无调用方驳回），导致内部函数的上游校验、持锁、成对释放前提全部丢失。
2. **`custom_prompt` / `diff_focus` 耦合与偏置**：`evidence.py` 靠子串匹配 `entry_custom_prompt` 反推暴露度，使增量内部根兜底成 `"configured"`；同时 `_custom_prompt` 与 `_build_diff_focus_agent_context` 要求 `"Keep all findings"` / `"Keep findings even when they appear pre-existing"`，且 `_parse_git_diff` 丢弃了真实 `-`/`+` diff 内容，模型在缺乏变更前后对比的情况下被推向过度告警。
3. **局部入口切片切断全量上下文**：增量模式仅把 diff 规划出的局部根送入静态事实与分层建模闭包，切断了上游调用者与另一入口路径上的配对释放/解锁操作。
4. **Canonical Projection 路径丢失 `diff_relevance` 标注，且无 Base-vs-Head 基线差分**：`ParallelAnalyzer.generate_combined_report()` 在 canonical projection 分支用 `canonical_outcomes` 覆盖了已完成 `_annotate_diff_relevance` 的列表，导致主线报告中 `diff_relevance` 退化为 `unscoped`；且归因未区分“直接命中改动行”与“同函数/同路径未改动行”。

### 0.2 本轮目标
1. **Part 1（立刻落地 P0 优化包）**：直接修复上述 4 个高确定性、无架构风险的源码缺陷，消除增量模式相对全量扫描的结构性误报放大，补齐针对性单元测试并通过 WSL Linux 验证。
2. **Part 2（完整对照与消融实验计划）**：建立可复现、答案隔离的受控 git diff 实验矩阵（`Arm F` 全量对照 + `Arm B0` 现状基线 + `Arm E1` 仅 Prompt 去偏置 + `Arm E2` P0 修复包 + `Arm E3` Baseline 告警差分 + `Arm E4` CodeQL 式全量静态底座 + Diff-Informed Validator 过滤），定量回答：
   - 现状增量误报到底比全量高多少？各根因占比多少？
   - 仅改 `custom_prompt` 能解决多大比例？（直接验证原始假设）
   - P0 落地后增量误报是否收敛至接近全量水平且不损失新增漏洞召回？
   - 下一阶段是否应采用 `E3`（Baseline Diff）或 `E4`（全量静态底座 + Diff-Informed Validator）作为增量默认架构？

### 0.3 明确非目标与约束
- **不得修改仓库内 `test/range/` 源码或 `ground_truth.json`**；实验使用在 WSL 原生文件系统临时目录中复制 allowlist 并新建独立 git 仓库的方式构造受控 commit。
- **严格答案隔离**：任何扫描、索引、diff 规划与模型调用进程严禁接触 `test/range/benchmark/ground_truth.json` 或 `GROUND_TRUTH.md`；评分与误报归因只在扫描产物冻结落盘后离线执行。
- **不扩展为 formal 发布门禁**：不做整仓哈希冻结、不做 5 轮 OCI formal 矩阵；按本计划完成受控开发实验与针对性测试即可，报告须显式标注 `development_only`、`formal_eligible=false`。
- **所有测试、类型检查与 C/C++ 实验必须在 Linux/WSL 用户态虚拟环境中执行**，禁止用原生 Windows Python 形成测试或实验结论，禁止在 `/mnt/<drive>` 上执行 C/C++ 构建与扫描实验。

---

## Part 1：立刻落地的显而易见优化方案（P0 Implementation Spec）

> **执行要求**：以下 4 个修复包（`P0-1` 至 `P0-4`）均为客观缺陷或已证实的误报放大器，请直接作为可运行代码落地，并同步更新受影响的单元测试与模块文档。不得为通过测试而弱化既有正向断言。

### P0-1：结构化入口暴露度与来源透传（消除 `entry_custom_prompt` 子串猜测）

#### 问题定位
- `zscope/core/validation/evidence.py:301-309` 与 `1280-1292`：当前通过 `_entry_exposure_from_prompt(agent_context.get("entry_custom_prompt"))` 猜测 `entry_exposure`，未命中时一律 fallback 为 `"configured"`。
- `zscope/orchestration/parallel_analyzer.py:2744-2750`：全局验证队列 `_run_scan_validation_queue()` 构造的 `state` 为 `{"entry_func": "__batch__", "agent_context": {"func_name": "__batch__", "code": ""}}`，不仅丢弃了原始 `FunctionEntry.exposure` 和 `diff_focus`，还让 `analysis_entry == "__batch__"` 误触发 `entry_is_scan_root = True` 与 `zero_callers_is_expected_for_entry = True`。
- `zscope/orchestration/diff_impact.py:1312-1328`：`_semantic_kind_for_function` 用宽松词法正则把内部函数标为 `communication` / `thread`，随后被 `zscope/semantics/security_map.py:2498-2533` 误签为 `input_origin: "external"`（`confidence=1.0, status="known"`）。

#### 必须实现的改动
1. **统一入口暴露度分类表**（建议在共享位置定义常量，例如 `zscope/config/function_entry.py` 或 `zscope/core/validation/evidence.py`）：
   - **真实外部根集合** `EXTERNAL_ENTRY_EXPOSURES = frozenset({"api", "communication", "thread", "callback", "other_user_input", "web", "message", "scheduled", "servlet", "main", "library"})`（兼容 C/C++ 与 Java `EntryDiscovery`）。
   - **用户显式配置根** `"configured"`：仅表示用户通过配置/CLI 显式指定的入口函数（非 diff_impact 合成内部根）。
   - **增量内部根集合** `INTERNAL_DIFF_EXPOSURES = frozenset({"internal_diff_root", "synthetic_internal_diff_entry", "resource_owner", "ownership_transfer", "input_or_sink_root", "concurrency_root", "dispatcher", "llm_triage_root"})`。
   - 提供判定函数 `classify_entry_root(exposure: str, *, entry_origin: str = "", custom_prompt: str = "") -> Tuple[str, bool, bool]`，返回 `(normalized_exposure, entry_is_external_root, is_internal_diff_root)`：
     - 优先使用结构化 `exposure`（支持 `"+"` 组合，如 `"api+communication"`：只要任一分量属于 `EXTERNAL_ENTRY_EXPOSURES` 且来源不是未核验的内部词法猜测，则 `entry_is_external_root = True`）。
     - 若 `exposure` 任一分量属于 `INTERNAL_DIFF_EXPOSURES` 且不含真实外部暴露分量，则 `is_internal_diff_root = True`、`entry_is_external_root = False`，**绝不 fallback 为 `"configured"`**。
     - 仅当结构化 `exposure` 为空时，保留 `_entry_exposure_from_prompt(custom_prompt)` 作为向后兼容回退（兼容 `tests/test_analyzer_semantics.py`、`tests/test_signal_callback_entries.py`、`tests/test_validation_runner.py`）；回退分支需新增识别 `"synthetic internal diff entry"` / `"diff semantic root"` → 返回 `"internal_diff_root"`。
2. **修复 `diff_impact.py` 的内部语义根误标外部暴露**：
   - `zscope/orchestration/diff_impact.py:1256-1275`（`_candidate_for_root`）与 `1312-1328`（`_semantic_kind_for_function`）：
     - 若 `_classify_external_entry(func_name, file_path)` 命中（真正通过头文件声明 / `EntryDiscovery` 通信或输入调用表 / 线程创建目标验证），才可标记外部 `exposure`（如 `api` / `communication` / `thread` / `other_user_input`）与 `entry_origin = "diff_external_entry"`。
     - 未命中 `_classify_external_entry` 的内部函数，严禁在 `_semantic_kind_for_function` 中返回 `"communication"` 或 `"thread"`，应返回内部语义标签（如 `resource_owner` / `concurrency_root` / `dispatcher` / `input_or_sink_root` / `synthetic_internal_diff_entry`），并显式设置 `entry_origin = "diff_internal_root"`。
3. **打通全链路结构化透传**：
   - `FunctionEntry`（`zscope/config/function_entry.py`）已有 `exposure` 与 `diff_focus`，在 `Analyzer`（`zscope/core/analysis/analyzer.py`）构造 `state` / `agent_context` 时，注入 `entry_exposure`、`entry_origin`、`entry_is_external_root`、`is_internal_diff_root`；在 `_lift_internal_sink_candidate` 及候选登记（`zscope/orchestration/candidates.py`）时将入口暴露元信息挂入 `evidence_pack`（不改变 `candidate_uid` / `validation_cluster_uid` 的既有身份哈希，仅作为 provenance/context）。
   - 在 `ParallelAnalyzer._run_scan_validation_queue()`（`zscope/orchestration/parallel_analyzer.py:2605-2750`）构造每条 `pending` issue 时，按 `entry_identity` 反查本次扫描的 `FunctionEntry`（建立 `entry_by_identity` 映射表），将对应的 `entry_exposure`、`entry_origin`、`entry_is_external_root`、`is_internal_diff_root` 以及紧凑 `diff_focus`（含 `context_callers` 与 `changed_functions` 的 `diff_hunks`）注入 `issue["evidence_pack"]` / `issue`。
   - 修复 `zscope/core/validation/evidence.py:296-325`：当 `state["entry_func"] == "__batch__"` 时，不得将 `"__batch__"` 作为 `current_analysis_entry`，应优先解析 `issue_entry`（`issue.get("entry_function") or issue.get("entry_identity") or candidate_evidence.get("entry_function")`），并从 `issue` / `candidate_evidence` / `agent_context` 按优先级读取结构化暴露元信息。
4. **同步修正 `zscope/semantics/security_map.py:2495-2533`**：
   - 当 `entry_exposure` 属于 `INTERNAL_DIFF_EXPOSURES`（或 `diff_focus` 标明为 `diff_internal_root`）时，`has_external` 必须为 `False`，`input_origin` 保持 `{"origin": "internal_diff_unknown"}`、`status="unknown"`、`confidence <= 0.5`，禁止签发 `externally_exposed=True`。

---

### P0-2：内部增量根的 Validator 约束与证据切片修正（消除“伪公网触发”误判）

#### 问题定位
- `zscope/core/validation/evidence.py:390-415` 与 `1295-1311`：无论当前扫描根是公开 API 还是内部 diff 合成根，`_base_validation_requirements()` 均无条件注入 6 条“把 `current_analysis_entry` 当成 `public trigger`、无调用方正常、不得因缺少上游调用方驳回”的规则，并原样投影进 `build_validator_evidence_slice_v2`/`v3`（`evidence.py:627`）。
- `zscope/core/validation/evidence.py:564-580`：`canonical_occurrence` 缺少 `entry_exposure`、`entry_is_external_root`、`entry_root_kind` 与 `upstream_context_callers`，Validator v3 根本无从得知该入口是内部函数还是公开接口。
- `zscope/core/validation/runner.py:1036-1045`：`_externally_reachable()` 只要 `issue.get("reachable_from_entry")` 为 `True` 就判为外部可达，对内部增量根造成误判。

#### 必须实现的改动
1. **条件化装配 `validation_requirements`（`zscope/core/validation/evidence.py`）**：
   - 将 `_base_validation_requirements()` 拆分为：
     - **通用规则**（始终保留）：候选仅为证据、独立审阅语义假设、三态裁决标准、source/sink/guard 要求、拒绝 style/hardening、整数溢出前置边界要求。
     - **外部根 / 用户显式配置根规则**（仅当 `not is_internal_diff_root` 时保留，保持全量扫描与显式配置扫描行为 100% 不变）：原有的 6 条关于 `current_analysis_entry` 作为 public/configured root 及 zero callers 的说明。
     - **内部增量根规则**（仅当 `is_internal_diff_root is True` 时注入）：
       - 明确告知 Validator：`current_analysis_entry` 是因 git diff 变更被选中的**仓库内部函数**（`internal_diff_root`），**不是已证实的外部公开入口**；
       - **禁止**默认假设该内部函数的入参可由外部攻击者任意控制，也**禁止**假设调用前不持锁或无前置校验；
       - 必须利用代码/调用图上下文（优先核查 `canonical_occurrence.upstream_context_callers` 与实际 callers）核实上游调用者是否存在前置守卫（bounds/null/state checks）、持锁保护（caller locks）、资源配对释放或受信任常量入参；
       - 若真实上游调用者已经提供支配性守卫、持锁保护或证明不可触发，返回 `rejected`；若上游调用契约或外部可达性未闭合，返回 `uncertain`（不得仅凭内部函数局部代码直接判 `verified`）。
2. **增强 `entry_context` 与 `build_validator_evidence_slice_v2`/`v3` 投影（`zscope/core/validation/evidence.py`）**：
   - 在 `evidence_pack["entry_context"]` 中补充：`is_internal_diff_root`、`entry_origin`、`upstream_context_callers`（来自 `diff_focus.context_callers` 截断前 12 条）。当 `is_internal_diff_root` 为 `True` 时，`zero_callers_is_expected_for_entry = False`，`public_trigger` 改为明确说明其为内部增量根、需核查上游调用契约。
   - 在 `build_validator_evidence_slice_v2` 的 `canonical_occurrence` 中增加结构化只读字段：
     - `entry_exposure`: `str`
     - `entry_is_external_root`: `bool`
     - `is_internal_diff_root`: `bool`
     - `upstream_context_callers`: 精简列表（仅当存在时，最多 8 条函数名/路径，控制 token 开销）
     - `diff_context`: 若为 diff 模式，提供该候选所在函数/路径对应的紧凑 `changed_lines` 与受控长度的 `diff_hunks`（见 P0-3），且须遵守 `context_budget` 截断上限（如单条不超过 1200 字符），严禁引入任何结论性/引导性词句。
3. **修正 `ValidationRunner._externally_reachable()`（`zscope/core/validation/runner.py:1036-1045`）**：
   - 当 `entry.get("is_internal_diff_root")` 为 `True` 且无显式外部入口证明（`entry.get("entry_is_external_root")` 为 `False` 且 `issue.get("externally_reachable")` 非 `True`）时，`_externally_reachable` 必须返回 `False`（避免将未证实外部可达的内部增量根误标为 `externally_reachable: true`）。
4. **确保 `is_entry_root_dead_code_rejection()` 不保护内部增量根**：
   - 确认 `_entry_root_reachable()`（`evidence.py:1271-1277`）要求 `entry_is_external_root` 为 `True` 且 `not is_internal_diff_root`，因此内部增量根被基于真实调用图证伪为不可达时，允许正常 `rejected`。

---

### P0-3：`DiffImpactPlanner` Hunk 级意图分类 + 真实 Diff Hunk 留存 + Prompt 去偏置

#### 问题定位
- `zscope/orchestration/diff_impact.py:442-496`：`_parse_git_diff` 解析 `--unified=0` 后丢弃了全部 `-`/`+` 差异行，下游无法分辨“改前 vs 改后”。
- `zscope/orchestration/diff_impact.py:713-752`：`_classify_change_intent` 对**整个函数源码**执行宽泛正则，导致修改注释/日志/无关变量也会命中 `ACQUIRE_RE` / `TRANSFER_RE` / `DISPATCH_RE` 而强行把内部函数立为前向根。
- `zscope/orchestration/diff_impact.py:1194-1254`：`_semantic_root_score` 给公开头文件 API 仅打 `55` 分（薄 facade 仅 `20` 分），而内部函数动辄 `70~100` 分，导致即便只有 1–2 个干净的外部 API 调用方也被截断在内部 helper 上。
- `zscope/orchestration/diff_impact.py:1935-1950` 与 `zscope/core/analysis/analyzer.py:1252-1256`：`_custom_prompt` 与 `analysis_requirements` 强行要求 `"Keep all findings"` / `"Keep findings even when they appear pre-existing"`，诱导模型在增量模式下堆砌存量与低置信告警。

#### 必须实现的改动
1. **解析并保留真实 Unified Diff Hunks（`zscope/orchestration/diff_impact.py`）**：
   - 收集 diff 时保留足够局部语义的变更文本（`--unified=2` 或保留 hunk 内的 `-`/`+` 原文及所在行号映射；注意保持 `ChangedLineRange` 的精确 `start_line`/`end_line` 仅覆盖实际新增/修改/删除边界，不把未改动上下文行误计入 `changed_lines`！）。
   - 在 `ChangedLineRange` 与 `ChangedFunction` 上新增可选字段 `diff_hunks: List[str]`（有界截断，例如单函数最多 6 个 hunk、总计不超过 1600 字符；兼容旧构造与 `StaticDiffPlanner` 单元测试中未传 hunk 文本的情况）。
   - 序列化到 `to_dict()` / `entry_functions.json` 的 `diff_focus.changed_functions` 中。
2. **Hunk 级意图分类与真正 Trivial 变更过滤（`zscope/orchestration/diff_impact.py:713-752`）**：
   - 新增辅助方法 `_changed_semantic_snippet(changed: ChangedFunction) -> str`：
     - 若 `changed.diff_hunks` 存在，提取本次变更的 `+`/`-` 实际代码行（剥离注释与纯空白后）；
     - 若仅存在 `changed.changed_lines`（如 `StaticDiffPlanner` 离线单测场景），从函数源码中截取 `changed_lines` 及其前后各 1 行构成的局部窗口，**不再用整个函数体直接跑意图正则**。
   - **真正的 Trivial 过滤**：如果本次变更的所有改动行在剥离注释、空行和纯日志/断言打印（可配置的保守模式，如仅注释变更、空行/格式变更、纯常量/局部无副作用语句）后为空或仅命中 trivial 规则，直接归为 `comment_or_trivial_change`（记入 `function_coverage` 为 `triage_only`，不生成扫描根）。
   - 收紧过宽的正则词汇（避免把普通 `get`/`add`/`out`/`state`/`list`/`map`/`table` 标识符当成资源分配或所有权转移），仅对变更切片内容做意图分类（保留现有单测中函数体本身就是 2–5 行变更的正常命中）。
3. **平衡“优先外部入口”与“防高扇出爆炸”的选根策略（`zscope/orchestration/diff_impact.py`）**：
   - 保留高扇出合并能力（例如 100 个薄 wrapper 调同一 `OwnerCreate` 时仍可合并以防入口爆炸，确保 `tests/test_diff_impact.py::test_many_public_wrappers_merge_into_changed_owner_root`、 `test_release_change_selects_owner_root_not_plain_dispatcher`、`test_parent_child_entries_merge_to_nearest_context_root` 等核心契约清晰一致）。
   - 改进点：
     - 当变更函数是**内部非外部函数**且存在少量清晰外部入口路径（例如唯一或 ≤ 3 个直接/近距外部入口且外部入口本身非纯 1 行透传，含校验/锁/输入读取逻辑）时，优先选择真实外部入口作为根；
     - 凡最终选定的根不是 `_classify_external_entry` / `_thread_entry_candidate` 认证的外部入口（包括合并高扇出后选择的内部 `OwnerCreate` 或 `synthetic_internal_diff_entry`），必须通过 P0-1/P0-2 显式标为 `is_internal_diff_root=True` 并携带 `context_callers`，彻底消除“为了防扇出选了内部根 → 下游误当公网入口狂报误报”的矛盾。
4. **`custom_prompt` 与 `diff_focus.analysis_requirements` 去偏置**：
   - 重写 `DiffImpactPlanner._custom_prompt()`（`diff_impact.py:1935-1950`）：
     - 删除 `"Keep all findings"`；
     - 改为中性、证据驱动的描述：说明入口由 `git diff` 影响规划产生，列出变更函数与受影响路径，明确要求区分“本次 diff 引入/暴露的缺陷”与“未改动存量代码”，且对内部增量根**不得**在未验证上游调用契约与外部可达性前确认漏洞。
   - 重写 `Analyzer._build_diff_focus_agent_context()`（`analyzer.py:1252-1256`）：
     - 删除 `"Keep findings even when they appear pre-existing"`；
     - 在 `changed_function_snippets` 中附上 `diff_hunks`；
     - 改为要求优先对比 `diff_hunks` 改前/改后语义，避免因缺失调用方守卫或配对生命周期上下文而产生推测性告警。
   - 检查 `zscope/orchestration/active_discovery.py:100-109` 与 `818-828`：确保普通 diff 扫描不会把所有带 `diff_focus` 的函数都无条件判为 `high_risk_diff`，仅在真正显式标记高风险时加权。

---

### P0-4：修复 Canonical Projection 丢失 `diff_relevance` 的 Bug 并细化归因粒度

#### 问题定位
- `zscope/orchestration/parallel_analyzer.py:7061-7166`：循环 `results.items()` 时在第 7072 / 7101 行调用了 `_annotate_diff_relevance`，但第 7145–7158 行在 `canonical_projection` 为 `True`（当前生产默认路径）时，直接用 `canonical_outcomes` 覆盖了 `all_issues` 和 `all_observations`，导致全部告警的 `diff_relevance`、`diff_relevance_label`、`diff_focus` 丢失，汇总统计全部落入 `unscoped`。
- `zscope/orchestration/parallel_analyzer.py:8367-8439`：`_classify_diff_relevance` 将“改动函数内的未改动行”和“整条 `affected_paths` 上所有函数”都一刀切标为 `incremental`，无法区分“直接改动行告警”与“同函数/同路径顺带波及的存量告警”。

#### 必须实现的改动
1. **在 Canonical Projection 之后执行 Diff 归因标注**：
   - 在 `generate_combined_report()` 中，当存在任一 `result.diff_focus`（`mode == "diff_impact"`）时，建立按 `entry_identity` / `entry_key` 的 `diff_focus` 查找表（以及合并的 scan 级 `changed_functions` / `affected_paths` 视图）。
   - 在 `canonical_projection` 产出 `all_issues` 和 `all_observations` 后，对每条 canonical item 按其关联的 `entry_identity` / `entry_paths` 查找对应 `diff_focus` 并执行 `_annotate_diff_relevance`，确保 `diff_relevance_summary` 不再退化为全 `unscoped`。
2. **细化增量归因粒度（保持向后兼容）**：
   - 保留 `diff_relevance` 的兼容三态值（`"incremental" | "existing" | "unknown"`）与前缀标签，同时新增精确字段 `diff_relevance_granularity`：
     - `"changed_line"`：告警文件与行号直接落在 `changed_lines`（或其 ±1 行删除边界）内；
     - `"changed_function_untouched_line"`：告警位于 `changed_functions` 对应函数内，但行号未命中 `changed_lines`；
     - `"affected_path_collateral"`：告警不在改动函数内，仅位于 `affected_paths` 的调用链上下游函数中；
     - `"existing"`：不在改动函数也不在受影响路径内；
     - `"unknown"`：存在 fallback 且无法归属。
   - 在 `diff_relevance_summary` 中同时汇总按 `diff_relevance` 与按 `diff_relevance_granularity` 的计数，便于后续实验定量拆分“真正改动行告警”与“顺带波及存量告警”。

---

### P0 实施后的必跑针对性验证（WSL Linux 虚拟环境）
```bash
# 1. 针对性单测（含新增正反例）
python -m pytest -q \
  tests/test_diff_impact.py \
  tests/test_parallel_custom_prompt.py \
  tests/test_analyzer_semantics.py \
  tests/test_validation_runner.py \
  tests/test_signal_callback_entries.py \
  tests/test_security_semantic_map.py \
  tests/test_agent_docs.py

# 2. 受影响模块静态检查
python -m compileall -f -q zscope/orchestration/diff_impact.py zscope/orchestration/parallel_analyzer.py zscope/core/validation/evidence.py zscope/core/validation/runner.py zscope/core/analysis/analyzer.py zscope/semantics/security_map.py zscope/config/function_entry.py
python -m mypy zscope/orchestration/diff_impact.py zscope/core/validation/evidence.py zscope/semantics/security_map.py zscope/config/function_entry.py
```
> 若修改了跨模块共享类型，扩大 `mypy` 到受影响的 `zscope/` 子包；不必默认跑无关模块全量测试。

#### P0 新增单元测试最低清单（验收硬性检查）
1. **伪入口回归测试**：内部函数（未在头文件声明、非通信/输入/线程入口）被 diff 选中时，`entry_exposure` 属于 `INTERNAL_DIFF_EXPOSURES`（绝不是 `"configured"` / `"communication"`），`entry_is_external_root is False`，`is_internal_diff_root is True`。
2. **Batch 全局验证队列透传测试**：模拟 `ParallelAnalyzer._run_scan_validation_queue()`，验证 `state["entry_func"] == "__batch__"` 不再把 `"__batch__"` 当扫描根，且正确将真实 `FunctionEntry` 的 `entry_exposure` / `is_internal_diff_root` / `upstream_context_callers` 透传进 `evidence_pack` 与 `evidence_slice_v3`。
3. **Validator 约束条件化测试**：
   - 外部 API 根：`validation_requirements` 保留原有 `public_trigger` 与 zero-callers 规则（既有断言全过）；
   - 内部增量根：`validation_requirements` **不含** `"treat that configured/header-discovered entry as the public trigger"`，**包含**核查上游调用者守卫/持锁/可达性要求，且 `_externally_reachable()` 返回 `False`。
4. **Hunk 级意图分类与 Trivial 过滤测试**：在一个含 `malloc`/`switch`/`get` 的 50 行函数里仅修改注释或日志行，`_classify_change_intent` 返回 `comment_or_trivial_change`（不生成扫描根）；仅当改动行本身涉及资源/锁/边界时才命中对应意图。
5. **Diff Hunk 留存与 Prompt 去偏置测试**：验证 `_parse_git_diff` 保留 `-`/`+` hunk 原文且 `changed_lines` 不被上下文行污染；验证 `_custom_prompt` 与 `_build_diff_focus_agent_context` 不包含 `"Keep all findings"` / `"Keep findings even when they appear pre-existing"`。
6. **Canonical Projection 增量归因测试**：在 `canonical_projection=True` 下运行 `generate_combined_report()`，验证 confirmed issues 与 needs_review observations 均携带正确的 `diff_relevance` 与 `diff_relevance_granularity`（`changed_line` / `changed_function_untouched_line` / `affected_path_collateral` / `existing`），不再退化为全 `unscoped`。
7. **`security_map` 内部根保护测试**：内部 diff 根在 `ZeroLLMSecurityMapBuilder` 中不产生 `input_origin="external"` / `externally_exposed=True`。

---

## Part 2：完整对比与消融实验计划（Controlled Experiment Plan）

### 2.1 实验设计原则与核心研究问题
本实验面向研发决策，采用 **控制变量 + 逐层消融 + 双基准（含 Safe Control）** 设计，重点回答 4 个问题：
- **RQ1（现状定量归因）**：在相同模型与配置下，现状增量扫描（`Arm B0`）相对全量扫描（`Arm F`）多出多少误报？每条多余误报归属于哪一类根因（伪外部入口、上下文截断、`custom_prompt` 偏置、存量混入）？
- **RQ2（验证原始假设）**：仅改写 `custom_prompt` / `diff_focus` 文案（`Arm E1`）能消除多少比例的增量误报？
- **RQ3（验证 P0 实效）**：P0 优化包（`Arm E2`）落地后，误报降幅多少？新增缺陷的增量召回（Incremental TP Recall）是否保持无损？
- **RQ4（下一阶段架构选型）**：在 `E2` 基础上对比 `Arm E3`（Base-vs-Head Baseline 告警差分）与 `Arm E4`（CodeQL 式全量入口静态底座 + Diff-Informed Validator 过滤）的精度、召回、Token 与耗时，确定中期架构路线。

### 2.2 实验分组矩阵（6 个 Arm）

所有 Arm 必须严格固定以下受控变量：
- **同一代码快照与变更 commit**（同一 `base_ref..head_ref`）；
- **同一 LLM endpoint / model / temperature**（真实模型调用，记录真实 provider usage JSONL）；
- **同一扫描档位**（默认 `balanced`，必要时抽检 `fast` 确认静态路径一致）；
- **同一语义配置与工具链**（WSL Linux 原生文件系统、`clang` / `cmake` / `zscope-clang-indexer` / `SVF` 完整且无降级，禁止 `/mnt/<drive>`）。

| Arm | 名称 | 相对基线的唯一变量 | 检验目标 |
|---|---|---|---|
| **Arm F** | Full Scan Control（全量参照） | Head 版本标准全量扫描（`EntryDiscovery`，无 `--diff-base`） | 精度/召回/成本黄金上限参照 |
| **Arm B0** | Current Incremental Baseline（现状增量） | 未改造前的当前 `--diff-base` 增量扫描（可从 P0 实施前 commit 或显式对照组运行） | 复现高误报基线并建立误报根因拆解表 |
| **Arm E1** | Prompt-Only De-biasing（仅 Prompt 消融） | 基于 B0，**仅**应用去偏置后的 `_custom_prompt` 与 `diff_focus`（不改选根、暴露度透传或 Validator 约束） | 隔离检验 `custom_prompt` 文案误导的真实贡献占比（回答 RQ2） |
| **Arm E2** | P0 Obvious Fixes Bundle（立刻落地优化） | 完整落地 `P0-1 + P0-2 + P0-3 + P0-4` | 验证立刻落地优化包的端到端降误报与保召回收益（回答 RQ3） |
| **Arm E3** | E2 + Baseline Finding Diff（基线差分原型） | 在 E2 结果上叠加与 Base 版本全量/基线报告的稳定指纹差分（按 `validation_cluster_uid` / `history_key` / 位置签名扣除 Base 存量告警） | 量化 Semgrep/Coverity 式 Baseline 差分对残余存量误报的压制效果 |
| **Arm E4** | Full Static Base + Diff-Informed Validation（CodeQL 式原型） | 保持全量 `EntryDiscovery` 与全量静态图/语义底座（利用增量索引缓存），**仅在 Validator 队列准入阶段**筛选与本次 diff 有改动行/调用路径/共享对象交集的候选 cluster 送入 LLM 验证 | 对比“入口切片增量（E2/E3）”与“全量静态底座 + 增量验证（E4）”在误报、召回、Token 和耗时上的终极优劣（回答 RQ4） |

> **实施轻量原则**：`Arm E3` 与 `Arm E4` 在本轮实验中可先以独立实验开关/脚本原型评估（不必急于修改公开 CLI/YAML schema），待实验数据证明胜出后再立项产品化。

### 2.3 受控变更场景集（6 类真实 Diff 场景 S1–S6）

> **重要隔离要求**：`S1–S5` 均在 WSL 原生临时目录（如 `$HOME/zscope-exp/incremental-fp-20261202/repos/<scenario>`）中，从 `test/range/` 严格复制 allowlist（`src/**`、`include/**`、`internal/**`、`CMakeLists.txt`、中性 README、`zscope.semantics.yaml`，**严禁复制 `benchmark/`**），执行 `git init && git commit -m base` 建立 Base 版本，再应用最小定向补丁提交为 `HEAD`。`S6` 为独立的纯安全 C 工程（Safe Control），弥补 Range 无 true negatives 的短板。

| 场景 ID | 变更类型 | 构造方式（Base → Head） | 核心检验点 | 预期正确行为 |
|---|---|---|---|---|
| **S1** | 内部安全函数微改（Trivial/Log Edit） | 在 `test/range` 中挑选 2–3 个受上游校验/持锁保护、且内部含 `malloc`/`switch`/`get` 词法的内部函数，仅修改注释或新增一行无副作用日志 | 检验 Hunk 级分类与 Trivial 过滤是否阻止把整函数误判为资源/分发变更并提升为伪入口 | **0 条新增误报**；改动函数标为 `triage_only` 或不触发误报 |
| **S2** | 内部生命周期单侧修改（Context Starvation） | 修改仅负责 `init/alloc` 或 `cleanup/free` 的安全内部辅助路径（成对释放或上游锁位于未改动函数中），做等价小重构 | 检验伪入口与局部切片是否造成假内存泄漏 / 假锁不配对误报；对比 `E2` vs `E4` 上下文完备性 | 增量不应报出全量扫描未报的假泄漏/假锁误报 |
| **S3** | 真实新漏洞引入（Positive Control / Recall） | 在 2–3 个场景中通过 diff 真实引入可控缺陷（例如：删除长度/边界检查导致越界写、在错误分支删掉 `free`/解锁导致泄漏或死锁、引入 UAF） | **防过拟合门禁**：防止靠“一刀切少报/全降 uncertain”虚假降误报 | `E2`/`E3`/`E4` 必须检出全部或绝大多数新引入真实漏洞（增量 TP 不退化） |
| **S4** | 含存量缺陷函数的无关行修改 | 在 `test/range` 中已含存量缺陷（或已有已知 safe 模式）的函数中修改完全无关的另一分支/行 | 检验 `diff_relevance_granularity` 与 `E3` Baseline Diff 是否能精准区分“直接改动行”与“同函数存量” | 存量缺陷不得被误标为 `changed_line` 新引入问题；`E3` 应将其归为存量 |
| **S5** | 高扇出受保护内部 Helper 修改 | 在独立或派生 C 用例中构造 1 个内部 helper 被 10+ 外部 API 调用，且所有外部 API 均先完成参数范围校验与加锁，改动该 helper 内部逻辑 | 检验合并为内部根时，是否既避免入口爆炸，又借助 `is_internal_diff_root=True` + `upstream_context_callers` 避免误报 | 入口数不爆炸，且不把受上游守卫保护的内部操作误判为 `verified` |
| **S6** | 纯安全代码重构（Safe-Control 基准） | 构造一个独立的微型多文件 C 项目（含公开 API、完整参数校验、成对 `malloc/free`、成对 `pthread_mutex_lock/unlock`、回调注册与注销、真实 `CMakeLists.txt`），提交一组真实功能增量（均安全） | 测量纯安全代码上的**真实误报数（Raw FP Count）**，规避 Range 无 TN 的评估盲区 | `Arm F` 与 `E2`/`E3`/`E4` 应为 **0（或极低）confirmed FP**，清晰对比 `B0` 的误报爆炸 |

### 2.4 实验执行顺序与早停门禁（省 Token、快收敛）

1. **Step 0 — 环境与无 LLM 确定性规划核对**：
   - 在 WSL Linux 虚拟环境核对工具链（`cmake`, `gcc`, `clang`, `clangd`, `zscope-clang-indexer`, `gclang`, `get-bc`, `llvm-link`, `llvm-nm`, `wpa`, `saber` 且 `ldd` 无 `not found`）与环境变量（`Z_SCOPE_LLM_BASE_URL`, `Z_SCOPE_LLM_MODEL`, `Z_SCOPE_API_KEY`）。
   - 对 S1–S6 先跑无 LLM 的 `DiffImpactPlanner` 规划对比（B0 vs E2），输出入口清单、暴露度分布、改动意图分类对比表。若规划层已发现明显异常（如 S1 仍被误判为非 trivial、内部根仍被标为 `configured`），**立即修复，不浪费模型 Token**。
2. **Step 1 — Pilot 验证（S1 + S3 + S6，执行 F / B0 / E1 / E2）**：
   - 先在这 3 个最具代表性的场景上跑通真实模型实验：
     - 验证 `B0` 确实复现“增量误报高于全量 `F`”的现象；
     - 量化 `E1`（仅改 Prompt）vs `E2`（P0 完整修复）的差异；
     - 用 `S3` 确认 `E2` 未损失真实新增漏洞召回。
   - **早停检查**：若 `E2` 在 S1/S6 上仍出现大量新增 confirmed FP，先逐条审阅 `evidence_slice_v3` 与 Validator 推理日志定位残余根因，再决定是否补修后继续。
3. **Step 2 — 全场景对比（S1–S6，补齐 F / B0 / E2 / E3 / E4）**：
   - 在全部 6 个场景上完成 `F`, `B0`, `E2`, `E3`, `E4` 的配对运行（默认每场景单轮受控对照；若某关键对比差异接近噪声边界，对对应场景补跑至 3 轮并报告中位数与波动区间）。
4. **Step 3 — 离线评分与逐条误报归因**：
   - 全部扫描报告与 usage JSONL 冻结落盘后，独立离线脚本读取报告与 S1–S6 的标注真源（对 `test/range` 场景仅在此时对照 `ground_truth.json` 核验存量/新增归属），生成汇总指标与逐条误报归因表。

### 2.5 指标口径与误报根因分类规范

每个 `(Scenario, Arm)` 组合必须输出以下指标（严禁混淆 `confirmed` 与 `with_review` 视图，严禁在无 TN 的 Range 场景将 `Actionable FDR` 误称为经典 `FPR`）：

1. **质量指标（双视图：`confirmed` 与 `with_review`）**：
   - `confirmed_count`、`needs_review_count`、`rejected_count`
   - `incremental_tp` / `incremental_tp_recall`（针对 S3 新引入缺陷）
   - `extra_fp_vs_full`：**相对 `Arm F` 全量扫描多出来的确认误报条数**（本实验最核心指标！）
   - `raw_fp_count`（在 S1/S6 等安全场景中直接统计）与 `actionable_fdr = FP / (TP + FP)`（分母为 0 记 `N/A`）
   - `pre_existing_leaked_as_incremental`：存量问题被误标为 `changed_line` / 增量告警的条数
2. **成本与性能指标**：
   - `scan_wall_seconds`（及规划/静态分析/验证分阶段耗时）
   - `total_tokens`、`validator_tokens`、`llm_api_calls`、`provider_usage_coverage`（必须核对 100% 或如实披露缺失）
   - `entry_count`、`internal_diff_root_count`、`validation_cluster_count`
3. **逐条额外误报归因表（针对所有 `extra_fp_vs_full` 与 `B0/E1/E2/E3/E4` 的每条 FP）**：
   每条误报必须按真实证据归类到以下 6 类之一，不允许笼统写“模型误判”：
   - `R1_PSEUDO_EXTERNAL_ENTRY`：内部函数被当成外部公开入口，Validator 假设参数任意可控
   - `R2_MISSING_CALLER_GUARD_OR_LOCK`：缺少上游调用方的边界校验、空指针校验或持锁状态
   - `R3_MISSING_SIBLING_LIFECYCLE`：局部入口闭包缺失另一路径的配对释放/注销/解锁
   - `R4_PROMPT_OR_FOCUS_BIAS`：由 `custom_prompt` / `diff_focus` 措辞诱导的过度告警
   - `R5_PREEXISTING_COLLATERAL`：未改动行上的存量告警或存量误报被当作增量暴露
   - `R6_OTHER_MODEL_OR_RULE_ERROR`：与增量机制无关的规则/模型自身误判（须附具体原因）

---

## Part 3：`gpt-6.2-astra` 执行指南与交付物规范

### 3.1 执行阶段划分
- **阶段 A（P0 代码落地与单元测试）**：
  1. 阅读涉及源码与既有测试，落实 `P0-1`、`P0-2`、`P0-3`、`P0-4`；
  2. 补充 Part 1 列出的 7 类新增正反例单测；
  3. 同步更新受影响的模块文档（`docs/modules/execution-orchestration.md`、`docs/modules/analysis-pipeline.md`，如不变量或职责描述变化）；
  4. 在 WSL Linux 虚拟环境运行全部针对性 `pytest`、`compileall`、`mypy` 与 `test_agent_docs.py`，全部通过。
- **阶段 B（受控对比与消融实验）**：
  1. 编写可复现的实验驱动与离线归因脚本（放于 `artifacts/incremental-fp-exp-20261202/scripts/` 或 scratch 位置，不污染核心产品配置）；
  2. 执行 Step 0 → Step 1（Pilot）→ Step 2（全场景 S1–S6 × F/B0/E1/E2/E3/E4）→ Step 3（离线评分与逐条误报归因）；
  3. 输出完整结构化实验产物与总结报告。

### 3.2 必须产出的交付物清单
所有实验产出统一存放在 gitignored 目录 `artifacts/incremental-fp-exp-20261202/` 下（绝不提交密钥、私有 endpoint 或大体积运行缓存到 Git）：

```text
artifacts/incremental-fp-exp-20261202/
├── README.md                          # 简明交付总结：核心结论、指标总表、P0 收益、E3/E4 选型建议
├── environment-preflight.json         # WSL/Linux 环境、工具链版本、ldd 检查、模型 ID（严禁含 API Key）
├── scenario-manifest.json             # S1-S6 的 git commit、改动行/diff hunk、预期真源定义（扫描后使用）
├── planner-comparison.json            # Step 0 无 LLM 规划对比（B0 vs E2 入口数/暴露度/意图分类）
├── runs/
│   └── <scenario>/<arm>/
│       ├── command.json               # 实际执行命令、配置摘要、scan_depth、git base..head
│       ├── report.json                # 扫描原始完整报告
│       ├── usage.jsonl                # 原始 LLM provider usage 账本
│       └── validator-slices-sample/   # 至少抽样保存 3 条关键候选的 evidence_slice_v3（核验内部根约束生效）
├── metrics-summary.json               # 全矩阵 (S1-S6 × F/B0/E1/E2/E3/E4) 双视图质量 + 成本 + 耗时指标
├── fp-attribution.csv                 # 逐条误报归因明细（含 scenario, arm, cluster_uid, location, root_cause_tag, 证据说明）
└── verification-commands.log          # P0 阶段在 WSL Linux 实际执行的 pytest / compileall / mypy 完整输出摘要
```

### 3.3 硬性红线（任一触犯即验收不通过）
1. **禁止**在原生 Windows Python 上运行测试或 C/C++ 实验并充当结果。
2. **禁止**修改仓库中的 `test/range/` 源目录或 `test/range/benchmark/ground_truth.json`。
3. **禁止**将 `ground_truth.json` / `GROUND_TRUTH.md` 暴露给任何扫描或规划进程。
4. **禁止**使用 mock/fake LLM 冒充 Part 2 的真实模型消融实验（Part 1 的单元测试可使用 fake/stub，Part 2 实验必须是真实模型调用且附带原始 `usage.jsonl`）。
5. **禁止**在任何交付文件、日志或报告中泄漏 `Z_SCOPE_API_KEY` 或私有密钥。
6. **禁止**将本次开发实验结果标记为 `formal_eligible=true` 或宣称替代 Range 5 轮正式发布门禁。
7. **禁止**为降低误报而硬编码场景函数名、削弱通用检测规则或把真实新增缺陷（S3）静默丢弃。
8. **禁止**覆盖、回滚或清理工作区中用户既有的未提交改动（仅修改本计划直接涉及的文件，保留其他无关脏文件）。

---

## Part 4：验收协议与审查清单（规划方验收标准）

`gpt-6.2-astra` 交付后，规划方将按以下 **4 道门禁** 逐项独立核验，全部通过方可签收：

### 门禁 1：P0 代码实现质量与契约核查（Code Audit）
- [ ] **结构化暴露度闭环**：`FunctionEntry.exposure` 与 `is_internal_diff_root` 真实贯穿 `DiffImpactPlanner` → `Analyzer` / `CandidateRegistrar` → `ParallelAnalyzer._run_scan_validation_queue()` → `build_validation_evidence_pack()` → `build_validator_evidence_slice_v3()`，无遗漏路径。
- [ ] **`__batch__` 缺陷消除**：批量验证队列不再把 `"__batch__"` 当 `current_analysis_entry` 或触发 `zero_callers_is_expected_for_entry=True`。
- [ ] **Validator 约束准确分流**：抽检 `validator-slices-sample/` 中真实的 `evidence_slice_v3` JSON：
  - 外部 API 根仍保留原有 `public_trigger` 规则；
  - 内部增量根不再出现 `public_trigger` 强制规则，且明确出现 `is_internal_diff_root: true`、`upstream_context_callers` 与上游守卫核查约束。
- [ ] **Hunk 级意图分类真实生效**：确认 `_classify_change_intent` 不再对整函数体跑宽泛正则，S1 类注释/日志修改能正确识别为 `comment_or_trivial_change`。
- [ ] **Canonical Projection 归因恢复**：确认 `generate_combined_report()` 产出的 confirmed/needs_review 列表真实带有 `diff_relevance` 与 `diff_relevance_granularity`，`diff_relevance_summary` 不再全为 `unscoped`。
- [ ] **无硬编码作弊**：无针对 S1–S6 函数名或路径的特判逻辑；不破坏既有全量扫描语义。

### 门禁 2：自动化测试与静态检查复核（WSL Linux）
- [ ] 规划方独立复核或复跑 WSL Linux 下的针对性 `pytest`、`compileall`、`mypy` 与 `tests/test_agent_docs.py`，确认 0 failed、无新增跳过的核心用例。
- [ ] 核对新增的 7 类正反例单测确实覆盖正向场景与反例场景，而非空壳断言。
- [ ] 核对所有改动的 Markdown 文件均为 UTF-8 无 BOM、LF 换行、末尾换行。

### 门禁 3：实验真实性、隔离性与统计严谨性核查
- [ ] `environment-preflight.json` 证实运行于 WSL/Linux 原生文件系统且全工具链完备无降级。
- [ ] `git status` / `git diff` 证实仓库内 `test/range/` 零改动，无任何密钥或私有配置泄漏。
- [ ] 抽查 `runs/<scenario>/<arm>/report.json` 与 `usage.jsonl`：
  - 真实模型调用非零且与 `metrics-summary.json` 的 token/finding 计数严格守恒；
  - 双视图（`confirmed` 与 `with_review`）分别报告，未混淆 `Actionable FDR` 与经典 `FPR`。
- [ ] 抽查 `fp-attribution.csv` 中至少 5 条误报，对照实际源码与 `report.json` 推理过程，确认归因标签（`R1–R6`）准确、无敷衍。

### 门禁 4：效果达标与架构决策验收（Outcome Criteria）
- [ ] **假设验证清晰**：`Arm B0` vs `Arm E1` vs `Arm E2` 数据能够明确量化 `custom_prompt` 偏置与伪入口/上下文截断各自的误报贡献占比。
- [ ] **P0 显著降误报且不掉召回**：
  - `Arm E2` 相对 `Arm B0`，在安全场景（S1/S2/S5/S6）上的 `extra_fp_vs_full` / `raw_fp_count` **大幅下降**（目标消除 ≥ 70% 由伪入口与归因缺陷造成的增量额外误报，且 S1/S6 接近全量 `Arm F` 水平）；
  - 在 `S3`（真实新缺陷引入）上，`Arm E2` 的增量 TP 召回率**不低于 `Arm B0` 与 `Arm F`**。
- [ ] **中期路线有据可依**：基于 `Arm E2`、`Arm E3`、`Arm E4` 的实测精度、召回、Token 与耗时数据，给出明确的下一步架构建议（是否上马 Baseline Diff，以及是否将增量模式切换为全量静态底座 + Diff-Informed Validation）。
