# Z-SCOPE `fast` 模式低成本提精确率（零召回损失）实施方案（v2）

> **适用对象**：接手本任务落地的开发模型（`gpt-6.2-astra`）与后续验收评审者。
> **版本说明（v2 修订）**：本版已完整吸收 `gpt-6.2-astra` 对初版方案的 5 项逐条评审与源码核对结果：
> - 收紧 **WP1** 合并条件（撤掉空串通配与父对象吞子成员，改为三维可证明强对齐，保护 `node->left`/`node->right`、`RANGE-013`、`REAL-015`）；
> - **WP3** 补齐跨行平衡括号解析、允许“动态表达式 × 数值常量/`sizeof`”，并将 `plugin.c:166` 与 `REAL-032` 列为必保回归用例；
> - **WP4** 降为 P1，彻底撤掉动词黑名单与调用次数启发式，仅保留精确构建内 callee 恒返回 `0` 跳过，并显式修复 `parallel_analyzer.py:4645` 忽略查询参数的事实提供器缺陷；
> - **WP2** 降为 P1 并排在 WP1 之后，取消宽泛 `(family, ±2行)` 跨引擎覆盖（避免 `RANGE-019` / `ISSUE42-010` 召回退化），仅允许 V0 证明独立生效后对显式 1:1 等价规则对共享 LLM 验证；
> - **WP5** 重定位为 P1 证据质量改进，不预先计入误报消除指标。
> - （注：Range 评分器口径修正由另一会话独立推进，本计划聚焦纯产品侧零召回损失优化。）
> **分工边界**：开发方只负责代码落地、正反例单测、WSL 针对性回归与自测回执（**不执行完整 Range Benchmark**）；最终验收与 Range 对照评测由评审方开展。

---

## 0. 背景数据与硬性约束（防跑偏红线）

### 0.1 基线事实（`fast-trial-deepseek-v4.1-flash-20261204-remediated/run-01`）

- **默认视图 (`confirmed`)**：`150` 条报告，`TP = 83 / 141`（Recall `58.87%`，高危 `70 / 109 = 64.22%`），`raw FP = 67`（其中 `56` 条 `truth_covered_additional`，`9` 条 `weak_legacy_overlap`，`2` 条 `false_positive`），`root_cause_precision = 88.30%`，`actionable_precision = 55.33%`。
- **含复核视图 (`with_needs_review`)**：`296` 条（含 `146` 条 `needs_review`），`effective FP = 93`。
- **复核确认后的关键取证结论**：
  1. `default` 的 `56` 条 `truth_covered_additional` 按评分器对应主项重算：**`45 / 56` 同粗桶且 `sink_line` 间距 ≤ 8 行（补齐 `_CATEGORY_FAMILIES["race"]` 的 `unsynchronized_shared_state` 映射后为 `46 / 56`）**。拆裂主因是 `issue_aggregation.py` 将含行号/拼接文案的原始 `json.dumps(subject)` 与自然语言/代码混杂的 `sink_op` 放进了硬分桶键；但其中混有真正的独立分配（如 `REAL-017` 的 `node->left@1416` vs `node->right@1417`、`RANGE-013` 的 `_net_init_server@168` fd vs `thread_ids@188`、`REAL-015` 的 `table@1388` vs `table->children@1392`），**严禁靠“空串通配”或“共同父对象”一锅端合并**。
  2. `calloc_product_overflow` 在 `with_needs_review` 的 `11` 条未匹配项中，有 `9` 条是单参三目或把字符串字面量标签当成第二个乘积因子；同时真实代码存在跨行调用（如 `test/range/src/plugin.c:166-167`）和“动态表达式 × 数值常量/`sizeof`”的合法乘积溢出（如 `REAL-032`）。
  3. 验证前跨引擎覆盖存在明确召回风险：本轮 `RANGE-019`（`_lifecycle_add_entry@123`）中 `graph_rule` 靠 V0 确定性证明 `confirmed`，而 `clang_ast_cfg` 与 `regex` 均被 LLM 拒绝；`ISSUE42-010`（`_runtime_rebuild_available_list@2417`）中 `graph_rule` `confirmed` 而 `clang_ast_cfg` 为 `needs_review`。因此**绝不能在验证前用单一引擎优先级覆盖掉其他引擎的独立证明或不同规则语义**。
  4. `error_probe_can_return_success` 在 `td_update_os_policy@425` 调用的 `_lifecycle_delete_os_node` 在输入为空或未找到节点时确实返回 `-1`，是否可忽略属于接口约定，不能用动词黑名单或调用次数启发式硬滤；且 `parallel_analyzer.py:4644-4649` 传给 `RegexCandidateGenerator` 的 `program_facts_provider` 忽略参数直接返回 caller 事实，必须先补精确 callee 事实查询。

### 0.2 强制红线（违反任一条即验收不通过）

1. **零召回损失底线**：严禁通过提高 Validator 正向确认门槛、新增隐藏 `fact_kind`/角色门禁、恢复任何过度防御限制或一刀切关闭有效规则来凑精确率；本计划**不修改 `claims.py` 的正向确认标准**。
2. **严禁破坏 OD-24 的独立变量隔离与非传递聚类**：[test_multi_cwe_classification.py](../../tests/test_multi_cwe_classification.py#L456-L475) 中同函数 `p1@10` vs `p2@16` 必须继续保持独立，`p@10/17/24/31` 必须继续按首锚点非传递聚类；`node->left` vs `node->right`、缺少具体主体或仅共享父对象的两条独立分配必须保持两条，**严禁空串通配符**。
3. **严禁破坏 V0 确定性证明与不同引擎独立判定**：WP2 绝不能吞掉任何带 `decision_proof` / V0 确定性证明资格的候选，也不得合并 `graph_rule` 与本地引擎候选；严禁删掉兜底引擎执行。
4. **严禁无语义依据的启发式过滤与 Benchmark 硬编码**：严禁按函数动词黑名单或基本块调用次数跳过 `error_probe_can_return_success`；严禁出现 `td_`、`_lifecycle_`、`_service_`、`_runtime_`、`lifecycle.c` 等 Range 专有名字。
5. **严禁删除审计痕迹**：WP1 折叠的成员必须保留 `deduplicated_alias` 终态与 `cwes`/`categories`/`duplicate_sources`/`occurrence_uids` 并集；WP2 共享验证的候选必须保留完整 `duplicate_sources`/`cwes`/`merged_rules`/`positive_evidence`。
6. **不跑完整 Range Benchmark**：开发自测只使用 WSL 下的针对性 pytest、`mypy`、`compileall` 和小型构造/fixture 用例。

---

## 1. 工作包总览与实施批次

### 第一批（P0，优先落地，零召回风险、投入产出比最高）

| 编号 | 优先级 | 目标 | 主要涉及文件 | 预期收益 |
|---|---|---|---|---|
| **WP1** | **P0** | 收紧版 `issue_aggregation.py` 跨引擎/同位点去重（三维强对齐，禁止空串通配） | `zscope/reporting/issue_aggregation.py`, `zscope/common/issue_identity.py` | 在 `46/56` 同桶 ≤8 行 TCA 中安全折叠 ~34–40 条同根跨引擎重复，严格保护 `node->left`/`node->right` 与独立资源，**0 召回损失** |
| **WP3** | **P0** | 修复 `calloc_product_overflow` 跨行平衡括号解析与非数值实参误报 | `zscope/core/candidates/cpp_domains/memory_bounds_integer.py` | 消除 9/11 条 `calloc_product_overflow` `needs_review` 误报，保留 `REAL-032`、跨行双参与 `var × const/sizeof`，**0 召回损失** |

### 第二批（P1，紧随其后或同轮稳健落地）

| 编号 | 优先级 | 目标 | 主要涉及文件 | 预期收益 |
|---|---|---|---|---|
| **WP5** | **P1** | 补齐 `clang_ast_copy_size_relation` 目标缓冲区与拷贝长度证据表达 | `zscope/core/candidates/adapters.py` | 提升报告与 WebUI 证据质量（定位为证据质量改进，不预先计入误报消除） |
| **WP4** | **P1** | `error_probe_can_return_success` 仅在精确定位当前构建 callee 且全出口恒返回 `0` 时跳过 | `zscope/core/candidates/cpp_domains/protocol_ownership_logic.py`, `zscope/orchestration/parallel_analyzer.py` | 先修 `fast` 侧 callee 事实查询（不复用忽略参数的 caller lambda），仅做 100% 语义可证明的不可失败 helper 清理，不做启发式过滤 |
| **WP2** | **P1** | **V0 后置**的显式 1:1 等价规则对共享 LLM 验证（排在 WP1 之后） | `zscope/core/candidates/adapters.py`, `zscope/orchestration/parallel_analyzer.py` / 验证编排入口 | 仅对 V0 未结案且严格等价的本地 1:1 镜像对省去重复 LLM 调用，**完整保住 `RANGE-019` / `ISSUE42-010` 等 V0/图规则 TP** |

---

## 2. 分项详细规格

### WP1（P0）：收紧版 `issue_aggregation.py` 跨引擎/同位点去重

- **源码位置**：
  - `zscope/reporting/issue_aggregation.py:215-290`（`_sink_anchor`、`_site_bucket_key`、`_identity_key`、`_cluster_by_sink_line`）
  - `zscope/common/issue_identity.py:2806-2826`（`_CATEGORY_FAMILIES["race"]`）
- **实测根因与边界**：
  1. `_site_bucket_key` 将原始 `sink_anchor["operation"]`（自然语言 vs C 代码）和含源行号的原始 `json.dumps(subject)` 放进硬分桶键，导致 `45 / 56`（补 `race` 后 `46 / 56`）同桶 ≤8 行的跨引擎重复被拆成多条；
  2. 同时存在必须**严格保持两条**的近邻独立缺陷，例如：
     - `REAL-017`（[lifecycle.c:1416-1417](../../test/range/src/lifecycle.c#L1416-L1417)）：`node->left`（line 1416）与 `node->right`（line 1417）是同一父对象 `node` 下相邻两行的两条独立分配；
     - `RANGE-013`（`src/main.c`）：`_net_init_server(...) at line 168`（fd 泄漏）与 `thread_ids`（line 188 堆内存泄漏）；
     - `REAL-015`（`src/lifecycle.c`）：`_service_alloc_node(...) at line 1388`（父对象 `table`）与 `table->children = _service_alloc_child(...)`（line 1392 子链表）；
     - `OD-24` 单测中的 `p1@10` vs `p2@16`。
  3. `_CATEGORY_FAMILIES["race"]` 遗漏了 `"unsynchronized_shared_state"`。
- **具体改法**：
  1. **补齐家族映射**：在 `zscope/common/issue_identity.py` 的 `_CATEGORY_FAMILIES["race"]` 中加入 `"unsynchronized_shared_state"`。
  2. **粗分桶负责“找待比较候选”**：将 `_site_bucket_key(item)` 改为 5 元组：
     `(family, file_path, function, sink_anchor["file"], issue_build_context_id(item))`
     （若 `sink_anchor` 缺失但 `item` 有合法 `file` 和正整数 `line`，回退构造 `{"file": file_path, "line": int(line), "operation": ""}`）。
  3. **结构化提取主体标识、source 行号与操作原语**（不靠空串通配）：
     - `_canonical_subject_token(item: Mapping[str, Any]) -> str`：
       - 从 `subject_identity` / `security_obligation.subject_uid`（若为 dict 取 `"expression"`）、`resource_identity` 与 `issue_resource_signature(dict(item))` 提取具体对象标识；
       - 剥离尾部 `at line \d+` / `第\d+行`、剥离前导 `&`/`*`、剥离 C 类型声明前缀（`StatusReply reply` → `reply`，`ServiceAsyncJob job` → `job`，`const uint32_t* id = ...` → `id`，`size_t copy_len = ...` → `copy_len`）；
       - 若为赋值 `lhs = rhs`（如 `node->right = _service_alloc_node(...)`、`g_active_config = ...`），提取精确左值 `node->right` / `g_active_config`（保留完整成员路径 `node->right`，**不截断为父对象 `node`**）；
       - 若为条件/锁/释放调用包裹（如 `if (!g_active_config)`、`LOCK(&g_service_aux_lock)`、`free(node->payload)`），提取其中的精确对象标识（`g_active_config`、`g_service_aux_lock`、`node->payload`）；
       - 若只有泛化占位词或纯调用摘要且无左值变量名（如 `""`、`lock`、`free`、`printf`、`continue;`、`nested child/list field`、`_service_alloc_node(...)`、`open(...)`），返回 `""` 表示**主体缺失/未具名**。
     - `_source_anchor_line(item: Mapping[str, Any]) -> int`：
       - 从 `security_obligation.source_uid`、`evidence_pack.source`、`subject_uid["line"]` 或 `subject_uid["expression"]` 尾部的 `at line (\d+)` 中提取正整数源行号（无则返回 `0`）。注意：仅当 `source_line` 明确指向分配/获取/声明/加锁源点时采用（例如 `subject_uid` 含 `at line 1417` 或 `source_uid.line == 1417`），不要盲目拿 `sink_line` 充当 `source_line`。
     - `_normalized_op_primitive(item: Mapping[str, Any]) -> str`：
       - 将 `sink_anchor["operation"]` 规范化为可比对的操作原语类别或归一化 C 调用名，例如：
         - `free(...)` / `safe_free(...)` / `"free"` → `"call:free"`（或保留具体被调函数名，但 `free` 与 `free(temp_buffer)` 归入同一原语 `"call:free"`）；
         - `printf(...)` / `"printf"` → `"call:printf"`；
         - `memcpy(...)` / `"copy using ..."` → `"op:copy"`；
         - `return -1;` / `return 0;` / `"error return before restore"` → `"op:return"`；
         - `while(...)` / `"continue on rc <= 0"` → `"op:retry_loop"`；
         - `pthread_create(...)` → `"call:pthread_create"`；
         - `return *id;` / `return *value;` → `"op:unaligned_deref"`；
         - 其余返回归一化去空白文本。
  4. **严格折叠判定 `_can_merge_cluster_items(left: Mapping[str, Any], right: Mapping[str, Any]) -> bool`**（必须在粗桶相同且 `sink_line - anchor_line <= SINK_LINE_TOLERANCE` 的前提下再调用）：
     - 先做**硬冲突拒绝**：计算 `a = _canonical_subject_token(left)`、`b = _canonical_subject_token(right)`。若 `a` 和 `b` **均非空且 `a != b`**（包括 `p1` vs `p2`、`node->left` vs `node->right`、以及**父对象 `node` vs 子成员 `node->children`**——不再允许父子前缀自动合并！），**直接返回 `False`**。
     - 再要求满足以下**三条可证明对齐条件之一**（**绝不因一方为空串就自动合并**）：
       1. **精确同一对象**：`a != ""` 且 `a == b`（例如 `reply == reply`、`rc == rc`、`job == job`、`g_active_config == g_active_config`、`node->right == node->right`）；
       2. **精确同一 source 位点（同源对齐）**：`src_a > 0 and src_a == src_b`（例如 `1417 == 1417` 合并 `node->right = _service_alloc_node(...) at line 1417` 与 `_service_alloc_node(...) at line 1417`，同时严格隔离 `1416` vs `1417`、`168` vs `188`、`1388` vs `1392`；同样适用于 `lock(&g_lock) at line 1483` vs `lock at line 1483` 和 `open(...) at line 3321` vs `fd = open(...)`）；
       3. **完全同一 sink 行（`sink_line_a == sink_line_b`）且同一操作原语**：`op_a != "" and op_a == op_b`（例如同在第 162 行的 `free(temp_buffer);` vs `free`、同在第 192 行的 `printf(g_log_buffer);` vs `printf`、同在第 1724 行的 `while(received < want)` vs `continue on rc <= 0`）。
     - **主体缺失且既不同 `source_line` 也不满足同 `sink_line` 同操作原语时，一律返回 `False`（保留两条）！**
  5. **在 `_cluster_by_sink_line` 中应用非传递首锚点聚类**：
     - 对同一粗桶内按 `(sink_line, _aggregation_sort_key)` 排序的 `items`，只有当 `sink_line - anchor_line <= SINK_LINE_TOLERANCE`（固定以 `cluster[0]` 为首锚点，绝不传递扩张）**且** `all(_can_merge_cluster_items(member, item) for member in cluster)` 时才并入已有 cluster；否则开启新 cluster。
     - 保持 `confirmed` 优先、`complete` proof 优先、更强结构化引擎优先的 `_aggregation_sort_key` 排序与完整 alias 审计字段。
- **验收标准**：
  - 既有单测 `tests/test_multi_cwe_classification.py`（含 `p1@10` vs `p2@16` 独立、`p@10/17/24/31` 非传递聚为 2 组）、`tests/test_candidate_build_identity.py`、`tests/test_cpp_memory_review.py` 全部通过；
  - 新增正例单测：
    - 同对象不同行号文案：`rc` vs `rc at line 1541`、`StatusReply reply at line 339` vs `reply`、`ServiceAsyncJob job at line 1518` vs `&job`；
    - 同 `source_line` 无冲突：`node->right = alloc(...) at line 1417` vs `alloc(...) at line 1417`、`LOCK(&g_lock) at line 1483` vs `lock at line 1483`、`open(...) at line 3321` vs `fd = open(...)`；
    - 同 `sink_line`（`d=0`）同操作原语：`free(temp_buffer);` vs `free`、`printf(buf);` vs `printf`、`while(...)` vs `continue on rc <= 0`；
    - `unsynchronized_shared_state` 与 `race` 同家族折叠（主体相同，如 `g_active_config`）；
  - 新增反例单测（必须保持 2 条独立 primary）：
    - `node->left`（line 1416）与 `node->right`（line 1417）；
    - 父对象 `table`（line 1388）与子成员 `table->children`（line 1392）；
    - 同函数两个不同分配源 `alloc_a(...) at line 168`（fd）与 `thread_ids`（line 188 堆内存）；
    - 主体均缺失且 `source_line` 不同、且 `sink_line` 不同（例如相距 3 行）的两条告警。

---

### WP3（P0）：修复 `calloc_product_overflow` 跨行平衡括号解析与非数值实参误报

- **源码位置**：
  - `zscope/core/candidates/cpp_domains/memory_bounds_integer.py:171-206`
- **实测根因**：
  1. 当前仅在单行内做 `self._IDENT_RE.findall(call.group("args"))`，未做跨行平衡括号调用解析，遇到跨行双参调用（如 [plugin.c:166-167](../../test/range/src/plugin.c#L166-L167) 的 `_safe_calloc(registry->capacity,\n sizeof(task_handler_t))`）会截断第二个参数；
  2. 未按顶层逗号拆分实参且未剥离字符串/字符字面量，导致单参三目（`shm_name ? shm_name : "runtime"`）和字符串标签（`alloc_node(key, "member")`）产生 9/11 条 `needs_review` 误报。
- **具体改法**：
  1. 增加支持跨行的平衡括号调用实参提取器 `_extract_balanced_call_args(lines, start_line_idx, open_paren_col)` 与顶层逗号拆分器 `_split_top_level_args(args_text)`：
     - 正确处理多行调用（跨越换行直到匹配对应 `)`，可设合理最大跨行数如 8 行防止畸形源码无限扫描）；
     - 正确跳过引号内字符串/字符字面量（含转义 `\"`）与嵌套 `()` / `[]` / `{}` 中的逗号。
  2. 在 `calloc_product_overflow` 中对拆分出的 `arg_list` 校验参与乘积的两个实参（默认前两个实参，或当语义契约给出了 `calloc` 计数/尺寸参数槽位时取对应槽位）：
     - 要求 `len(arg_list) >= 2`（排除单参调用及单参三目表达式）；
     - 若任一乘积实参是或包含**字符串/字符字面量**（如 `"member"`、`name ? name : "default"`），跳过；
     - 若 `self.program_facts` 可定位到该调用的原生 `memory_bounds.calls` 实参类型，当任一乘积实参为**指针类型**（含 `*`、`char *`、`const char *` 等非整型标量）时，跳过；
     - **保留“动态表达式 × 数值常量 / `sizeof(...)`”的真实溢出检测**：
       - 允许其中一个乘积实参为数值常量（如 `16`、`1024u`）或 `sizeof(...)`（如 `my_calloc(n + extra, 16)`、`_safe_calloc(cap, sizeof(Item))`）；
       - 仅排除**两个实参都是编译期纯数值常量/`sizeof` 且乘积无动态输入**的情况（例如 `calloc(1, sizeof(Struct))`），以及任一参数既非数值表达式又含字符串字面量/指针的情况；
       - 至少一个乘积实参包含动态非字面量标识符/表达式，且另一个乘积实参是合法数值/大小表达式（动态标识符、数值常量或 `sizeof(...)`）。
- **验收标准**：
  - 正例（必须命中）：
    - `my_calloc(n, sz)`；
    - `my_calloc(n + extra, 16)`（动态表达式 × 数值常量）；
    - 跨行调用 `_safe_calloc(registry->capacity,\n sizeof(task_handler_t))`（参照 `plugin.c:166-167` 结构）；
    - `REAL-032` 同构用例（验证本轮已确认的 `REAL-032` 不退化）。
  - 反例（必须不误报）：
    - `my_node_alloc(key, "member")`（字符串字面量第二参）；
    - `my_args_alloc(name ? name : "default")`（单参三目表达式）；
    - `my_node_alloc(const char *key, const char *tag)`（原生事实给出指针类型实参）；
    - `my_calloc(1, sizeof(Item))`（纯常量分配）。

---

### WP5（P1）：补齐 `clang_ast_copy_size_relation` 目标缓冲区与拷贝长度证据表达

- **源码位置**：
  - `zscope/core/candidates/adapters.py:184-202` 与 `clang_native_matcher_candidates_from_program_facts`
- **定位说明**：本项定位为**证据质量与可审计性改进**（不预先计入误报消除指标，也不强行与上游 `signed_unsigned` 合并，因为修掉负长度转换后正长度仍可能超出目标缓冲区容量）。
- **具体改法**：
  - 在 `adapters.py:184-201` 构造 `clang_ast_copy_size_relation` 的 `matcher_facts` 与候选时，从 `operands[0]`（目标缓冲区）和 `operands[slot]`（长度实参）提取可用表达式/变量名（例如 `name`/`expr`/`text`）；
  - 当可用时，在候选的 `source`（长度来源）、`sink`（如 `memcpy(dst, ..., copy_len)`）及 `evidence_pack` 中展示具体目标缓冲区与长度表达式；原生事实缺失实参文本时保持优雅回退 `memcpy`。
- **验收标准**：
  - `tests/test_cpp_memory_native.py`、`tests/test_clang_ast_cfg_candidates.py` 全部通过；
  - 新增单测验证 `clang_ast_copy_size_relation` 在有实参表达式时输出明确的目标缓冲区与长度信息，无实参文本时稳定回退不报错。

---

### WP4（P1）：`error_probe_can_return_success` 仅按当前构建精确 callee 全出口恒返回 `0` 跳过

- **源码位置**：
  - `zscope/core/candidates/cpp_domains/protocol_ownership_logic.py:1025-1165`
  - `zscope/orchestration/parallel_analyzer.py:4644-4653`（及 `fast` 侧构造 `RegexCandidateGenerator` 的事实查询接口）
- **实测根因与重要防踩坑约束**：
  1. **绝不使用动词黑名单或基本块调用次数跳过**：`delete` 动词或同块多步调用都无法证明 callee 的失败可忽略（例如 `_lifecycle_delete_os_node` 在空输入或未找到节点时确实返回 `-1`）；
  2. **必须先修 `fast` 侧的 callee 事实查询**：当前 [parallel_analyzer.py:4644-4649](../../zscope/orchestration/parallel_analyzer.py#L4644-L4649) 传给 `RegexCandidateGenerator` 的 `program_facts_provider` 是：
     ```python
     lambda *_args, _summary=fact_summary, **_kwargs: _summary.facts_copy()
     ```
     **它直接忽略查询参数，永远返回 caller 自己的事实！** 如果直接复用它查被调函数，会把调用方自身的 `return 0;` 误当成被调函数恒返回 `0`，导致灾难性误过滤！
- **具体改法**：
  1. 为 `RegexCandidateGenerator` 提供明确的**按当前 `build_context_id` + 精确被调符号（USR / 已解析定义）查询 callee 完整 `program_facts`** 的接口（或在 `fast` 侧将 `program_facts_provider` 升级为区分 caller vs callee 查询，仅在能按当前 `build_context_id` 和精确 `callee_usr` / 已链接函数实例唯一命中被调函数自身事实时才返回 callee facts，查不到或存在多义性时返回 `None`）。
  2. 在 `_emit_unchecked_native_status_masking` 中，**仅当**满足以下全部条件时跳过发射：
     - 已通过精确构建身份 + 被调符号 USR/定义查到**被调函数本身**（而非 caller）的完整 `memory_bounds.returns`；
     - 返回列表非空且 `returns_complete`（无未解析出口/宏/外部未知实现）；
     - 所有 return 出口均证明返回常量 `"0"`（无任何非零常量、负数、变量或 `CallExpr` 返回）。
  3. 其余所有情况（callee 无实现、跨外部库、存在任意可失败出口、或查询未命中）一律保持放行。
- **验收标准**：
  - 既有单测 `tests/test_regex_candidates.py`、`tests/test_cpp_memory_native.py`、`tests/test_instance_builtin_consumers.py`、`tests/test_validation_runner.py` 全部通过；
  - 新增正例单测：
    - caller 自身只 `return 0;` 但 callee 可返回 `-1`（验证绝不会因误读 caller 事实而错误过滤！）；
    - callee 名为 `delete_item` 且同块连续调用 4 个 helper 后 `return 0;`，只要 callee 可返回 `-1`，仍正常保留（验证未偷加动词/计数启发式）；
    - `ISSUE44-010` 形态（2 步调用 + `return close_conn(fd);`）稳定命中；
  - 新增反例单测：当前构建内精确绑定到单一定义、且其完整 `memory_bounds.returns` 所有出口均恒返回 `0` 的 callee，跳过发射。

---

### WP2（P1，排在 WP1 之后）：V0 后置的显式 1:1 等价镜像对共享 LLM 验证

- **源码位置**：
  - `zscope/core/candidates/adapters.py:509-599`（或验证队列入队前 / V0 预验证后的分组逻辑，见 `zscope/orchestration/parallel_analyzer.py` 与 `zscope/core/validation/pipeline.py`）
- **实测风险证据（为什么绝不能做宽泛验证前合并）**：
  - 本轮 `RANGE-019`（`_lifecycle_add_entry@123`）：`graph_rule`（`published_before_member_initialization`）在 V0 凭确定性证明直接 `confirmed`，但同一行的 `clang_ast_cfg` 与 `regex` 候选均被 LLM 误拒；
  - 本轮 `ISSUE42-010`（`_runtime_rebuild_available_list@2417`）：`graph_rule`（`caller_limit_indexes_fixed_local_array`）获 `confirmed`，但同一行的 `clang_ast_cfg` 落为 `needs_review`。
  - 若在 V0 前按引擎优先级用 Clang 吞掉其他候选，将直接损失默认 TP。
- **具体改法**：
  1. **执行顺序铁律**：所有候选必须**先独立执行 V0 确定性预验证**，让每一条自带确定性证明或 V0 规则证明的候选独立生效；只要任一候选在 V0 结案（`confirmed` / `rejected_with_proof`），绝不被另一候选覆盖。
  2. **严格缩小共享验证范围**：仅对**均未在 V0 结案、准备送入 LLM Validator 的候选**，且**同时满足以下全部条件**时，才允许共享一次 LLM 验证：
     - 同一 `(file_path, function, build_context_id)`；
     - 两条候选都不来自 `graph_rule`，且均不携带 `decision_proof`；
     - 二者的 `(rule_a, rule_b)` 属于**显式维护的 1:1 严格语义等价镜像白名单**（例如 `clang_cfg_return_with_lock_held` ↔ `return_while_lock_held`、`clang_cfg_callback_while_lock_held` ↔ `callback_while_lock_held`、`clang_cfg_stack_address_passed_to_thread` ↔ `stack_address_to_thread`、`clang_cfg_negative_length_cast_to_size_t` ↔ `negative_length_cast_to_size_t`、`clang_cfg_partial_aggregate_sent_with_sizeof` ↔ `partial_struct_sent`、`clang_cfg_unchecked_strchr_result` ↔ `unchecked_strchr_result`、`clang_cfg_global_state_not_restored_on_error` ↔ `global_state_not_restored_on_error`、`clang_cfg_recv_retry_loop_without_timeout_or_budget` ↔ `recv_retry_without_backoff`、`clang_cfg_unaligned_integer_pointer_cast` ↔ `unaligned_integer_pointer_cast`、`clang_cfg_same_object_released_twice` ↔ `clang_ast_same_argument_released_twice`、`clang_cfg_nonliteral_format_string` ↔ `clang_ast_format_string_control`、`clang_cfg_protocol_units_length_reaches_copy_without_packet_bound` ↔ `derived_protocol_length_reaches_copy_without_input_bound`、`clang_cfg_header_length_reaches_copy_without_wire_bound` ↔ `header_length_subtraction_reaches_copy`）；
     - 同一位点（主行号 `d <= 1` 或 `source_line` 精确相等），且满足 WP1 的 `_can_merge_cluster_items`（无具体对象冲突）；
     - 合并保留双方完整的 `positive_evidence`、`evidence_refs`、`cwes`、`duplicate_sources` 与 `merged_rules`，并确保**单引擎独自产出时 100% 完整保留**。
- **验收标准**：
  - 模拟 `RANGE-019` 场景：同函数同行一条带 V0 确定性证明的 `graph_rule` 候选 + 一条无证明的 `clang_ast_cfg` 候选，V0 证明必须独立生效不被吞掉；
  - 模拟 `ISSUE42-010` 场景：`graph_rule` 与非白名单 `clang_ast_cfg` 规则互不合并；
  - 模拟白名单镜像对（如 `clang_cfg_return_with_lock_held` + `return_while_lock_held` 同行同锁且均未 V0 结案）：共享一次验证，保留双方证据与 `duplicate_sources`/`merged_rules`；
  - 若 `ClangAstCfg` 未产出，单独的 `Regex` 候选 100% 完整保留；不同变量或不同构建绝不合并。

---

## 3. 验证与交付要求

1. **所有命令必须在 WSL Linux 虚拟环境下执行**（`/home/zeal/.venvs/zscope-audit-fixes-20261104/bin/python` 或仓库对应 WSL venv），禁止使用 Windows 原生 Python 形成结论。
2. **针对性测试清单**（按改动顺序执行，全部完成后汇总跑齐）：
   ```bash
   python -m pytest -q \
     tests/test_multi_cwe_classification.py \
     tests/test_candidate_build_identity.py \
     tests/test_cpp_memory_review.py \
     tests/test_regex_candidates.py \
     tests/test_cpp_candidate_domains.py \
     tests/test_cpp_memory_native.py \
     tests/test_clang_ast_cfg_candidates.py \
     tests/test_instance_builtin_consumers.py \
     tests/test_validation_runner.py \
     tests/test_autonomous_validation.py \
     tests/test_agent_docs.py
   ```
3. **静态检查**：对所有修改过的 `.py` 文件运行 `python -m mypy ...` 和 `python -m compileall -f -q ...`，必须零错误。
4. **文档同步**：若 `issue_aggregation.py`、callee facts 查询或验证前共享验证的公共行为有变化，同步更新 `docs/modules/interfaces-reporting.md` 或 `docs/modules/analysis-pipeline.md` 对应段落，并确认 `tests/test_agent_docs.py` 通过。
5. **自测回执**：完成后将改动文件清单、按 WP 拆分的新增正反例说明、WSL 测试与 `mypy` 实测结果写入 `docs/reports/fast_precision_optimization_selftest.md`，交由评审方开展最终验收与 Range Benchmark 对照重跑。
