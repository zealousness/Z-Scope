# 任务书 1：C/C++ 内存与资源类扫描能力提升

- **执行开发方**：`gpt-6.2-astra`（仅负责按本任务书编码实现、重建必要 native 工具、编写/运行定向自测与提交结构化自测回执）
- **独立审查与最终验收方**：主审核 Agent（负责逐文件 diff 审查、边界反例穿透、受控大模型端到端验证与签发最终验收结论）
- **适用范围**：Z-SCOPE C/C++ 内存与资源生命周期扫描链路（`native/clang-indexer/`、`zscope/core/candidates/`、`zscope/core/validation/`、`zscope/rules/`、`zscope/retrieval/`、`zscope/common/`、`zscope/config/`、`zscope/orchestration/`）
- **范围硬边界**：**本任务不涵盖完整 Range Benchmark 执行**。验证只允许使用**已有单元测试/fixture**或**针对性构造的 C/C++ 正反例**；开发方只做本地确定性/native/单元与构造用例自测，受控大模型端到端验收由验收方统一执行（如开发方有受控单用例联调需求，仅限 ≤5 个构造用例，严禁运行全量 Range）。

---

## 0. 给 `gpt-6.2-astra` 的强约束与反模式红线（必须逐条遵守）

在动手写任何代码前，请严格遵守以下红线；违反任意一条将在代码审查阶段直接打回：

1. **严禁有害的防御性实现**：
   - **禁止**使用宽泛 `try/except Exception: pass`、返回空字典/空列表或静默降级（fail-open）来吞掉真实异常、解析失败或契约不匹配。
   - **禁止**在改造旧逻辑时把旧代码原封不动留成“安全回退双路径”，或私自增加未在任务书中要求的环境变量/隐藏 feature flag/兼容别名，导致新逻辑不生效或行为分裂。
   - **禁止**引入多余的中间抽象壳（无实际职责的 Manager/Wrapper/Factory/Adapter）、擅自新增审批步骤、代码哈希冻结、整仓快照或 dry-run 前置流程。
   - **禁止**用层层叠叠的 `getattr(..., None)` / `isinstance` 防御链掩盖上游类型错误；应在明确模块边界做一次清晰校验，内部数据结构保持强类型与单一真源。
2. **严禁占位实现、词法敷衍与作弊式适配**：
   - **禁止**打着原生 AST/CFG 旗号实际仍写正则/字符串子串匹配（如历史 Java provider 占位问题）。
   - **禁止**在规则或反证器中硬编码 Range 专属函数名、变量名、文件名或特定错误码；所有检测逻辑必须基于通用语言/编译器语义或已发布 `ContractRegistry` 契约。
   - **禁止**修改 `native/clang-indexer/ProgramEvents.h` 后不重编译工具、只拿手写 mock JSON 跑通单测就宣称完成；必须实际在 WSL 编译 `zscope-clang-indexer` 并运行真实 Clang 提取正反例。
3. **严禁为了“过测试/提召回”破坏安全与治理门禁**：
   - **禁止**放松或删减 `zscope/core/validation/claims.py`、`proofs.py`、`zscope/rules/catalog.py`、`zscope/rules/qualification.py` 中的既有硬门禁。
   - **禁止**为绕过 `qualification.py` 门槛而伪造 `qualification_evidence` JSON 或编造外部项目数据。
   - **禁止**为了迁就新改动而把既有测试的严格断言改宽松、删除失败用例，或修改 `test/range/benchmark/ground_truth.json`、`zscope/agents/*/AGENT.md`、历史 benchmark 报告。
4. **严禁范围蔓延与不规范环境执行**：
   - **禁止**对未改动文件运行格式化工具（Black）或顺手重构无关模块。
   - **禁止**在原生 Windows Python 解释器下运行测试或形成任何自测结论；所有 `pytest`、`compileall`、`mypy` 与 native 工具构建**一律在 WSL Linux 虚拟环境中执行**。
   - **禁止**替验收方签发“最终验收通过”或声称“已达到发布门禁”；只如实汇报改动清单、自测命令与真实输出。

---

## 1. 已冻结的核心架构决策（开发方直接按此执行，不得推翻）

### 1.1 伪 CFG 状态机的处置：渐进分层迁移，非一次性全量重写

- **现状问题**：`zscope/core/candidates/clang_ast_cfg.py` 及 `cpp_domains/memory_bounds_integer.py`（3,498 行、41 条规则均未消费 `program_facts`）本质是在按行切分的源码文本上跑正则 + 轻量伪 CFG 状态机。它在四方面严重制约发现与精准度：
  1. 跨行函数调用/宏展开失效（如 `ISSUE44-009` 单行 `fullmatch` 直接漏掉两行调用）；
  2. 无真实 `RecordDecl`/数组布局，把内嵌数组 `char key[64]` 当堆指针导致典型误报（`F#73`/`B#70`/`F#45`）；
  3. 无精确 `sizeof`、整型位宽及 `ImplicitCastExpr` 隐式符号/缩窄转换事实；
  4. 无精确 Clang CFG 支配关系与符号 USR，导致互斥 `if/else`、`goto cleanup`、释放后重赋值等场景频发漏误报。
- **确定方案**：
  - **不做** 184 条规则一次性重写；保留轻量 `cpp_regex` / 协议 `cpp_graph` 规则作为低成本前置候选及无 `compile_commands.json` 降级路径。
  - **必须迁移/基于原生事实新建**：在 `native/clang-indexer/ProgramEvents.h` 单次 TU 解析中增量导出 `zscope.memory-bounds-facts.v1`，把**核心内存/资源生命周期、UAF/Double Free/资源族错配、关键边界/整数/未初始化/空指针规则、以及全部 7 条 `cpp_clang_matcher` 规则**统一接入 `zscope-clang-indexer` 原生 AST/CFG 事实。

### 1.2 SVF / Saber 的处置：严禁强开 `-uaf`，修路径 + 试 `-fileck` + 组合打 UAF

- **确定结论**：当前工具链 SVF 3.2 / LLVM 18 的 `saber` **不支持 `-uaf` 标志**（见 `zscope/retrieval/svf_runner.py:125`）。**严禁**强行向 `saber` 追加 `-uaf`。
- **必须落地**：
  1. 修复 `svf_runner.py` 与 `svf_parser.py:365-390`：停止把 `source_func` 和 `sink_func` 写死为空字符串，改为持久化并解析 Saber 原始值流/调用点输出，填充真实 `source_func`、`sink_func` 与 `backend_path`；
  2. 在 `SvfRunner` 中为 `saber -fileck`（`CWE-775` fd/file 泄漏）建立受控探测与解析支持（先验证当前 WSL 中 `saber --help` 确认支持 `-fileck`，若支持则纳入跨函数 fd 泄漏信号并补正反例；若当前二进制不支持则清晰记录工具能力，不做伪实现）；
  3. UAF（`CWE-416`）通过**原生 CFG（`clang_cfg_use_after_release` + 迁移后的 `clang_ast_release_then_call_argument_use` + 持久槽释放未清空检测）+ `wpa -ander` 间接调用边 + 受控 ASan 复现**组合解决。

### 1.3 实验规则与未执行规则的解禁治理红线（务必核对 `catalog.py` 与 `qualification.py`）

源码硬约束如下，**不得破坏**：
- `zscope/rules/catalog.py:428-431`：`status == "experimental"` 的规则**必须** `default_enabled: false`，否则启动直接报 `RuleCatalogError`。
- `zscope/rules/qualification.py:185-210, 304-323`：
  - **`legacy_id: true` 规则**：允许在完成原生升级与正反例回归后，直接在 `builtin_catalog.yaml` 中升级为 `status: stable`、`default_enabled: true`（同步递增 `revision`），走既有 `legacy_stable_policy: legacy_stable_pending`。
  - **`legacy_id: false`（规范 `zscope.c_cpp.*`）规则**：转 `stable` 强制要求 `qualification_registry.yaml` 中具备 `state: qualified` 及满足 `external_projects>=3, positive_cases>=10, near_miss_negative_cases>=20, metamorphic_variants>=3, vulnerable_fixed_pair=true, external_precision>=0.90` 的真实证据包。**本任务不使用外部全量项目且严禁伪造证据**，因此：
    - 既有 `zscope.c_cpp.*` 实验规则（`resource_family_release_mismatch`、`typed_resource_leak`、`waitpid_status_read_without_success_check`）以及本次新增的 `zscope.c_cpp.*` 规则，**保持 `status: experimental, default_enabled: false`**，完成原生实现升级与完整正反例/变体测试（通过 `rules.enabled_ids` 验证），绝不破坏 `qualification.py`；
    - 对于已有对应 `legacy_id: true, stable` 规则的 CWE（如 `CWE-401/415/416/457/476/125/131/190/195/762`），优先升级/解禁这些 `legacy_id: true` 规则及迁移 7 条本就是 `stable` 的 `cpp_clang_matcher` 规则，使其**默认开箱即生效**。
- `cpp_clang_matcher`（7 条 `stable` 规则）：**禁止**把 `ZSCOPE_ENABLE_CLANG_TOOLING` 改成默认 `1`（逐函数启外部 `clang` 子进程会严重拖慢扫描）；必须将其事实来源迁移到已批量解析的 `zscope-clang-indexer`（`program_facts`）。

---

## 2. 详细工作包设计与实施要求（WP1 – WP4）

请按 **WP1 → WP2 → WP3 → WP4** 顺序推进；每完成一个 WP 先跑对应定向自测，确认无回退再进入下一个 WP。

---

### WP1：验证证据转交闭环修复 + 低成本程序反证前置 + 根因去重止血

**目标**：先解决实测中“模型已判对却被门禁误杀”和“明显非漏洞却消耗 LLM 并误报”的高 ROI 痛点。

#### 1.1 修复 V3 证据转交与 `FACT_V3` 目录丢失 Bug
- **定位文件**：`zscope/core/validation/runner.py`（`_apply_v3_investigation_facts`，约 L3159-L3337）、`zscope/core/validation/claims.py`（L121-L325）、`zscope/agents/validator_agent/investigation.py`。
- **已知根因**：
  1. `runner.py:3204-3214` 过滤 V3 调查注册的 `FACT_V3_*` 时，要求同时满足 `producer_engine == "validator_readonly_tool_session"`、非空 `dependency_code_hash`、非空 `backing_refs`、所有 `backing_refs` 都在 `tool_catalog` 中、以及 `has_locations` 为真。当某个合法 `FACT_V3`（例如来自 `condition_tasks` 确认或 `get_semantic_context`/`query_code_graph` 引用）因 `backing_refs` 引用了输入 catalog 项、或缺少非空 `dependency_code_hash`/`locations` 时，会被**静默丢弃**而不进入 `replay_catalog`，随后 `claims.py:211` 以 `unknown_evidence_ref:FACT_V3_...` 直接拒掉本已 `verified` 的真漏洞（实测案例如 `ISSUE41-009`）。
  2. `claims.py:121-182` 的 `_role_presence()` 与 `claims.py:305-309` 的 `_RULE_POSITIVE_FACT_REQUIREMENTS` 未能完整消费 V3 调查写入 `decision_fact_slice.facts` 的结构化事实角色（例如 `contract`、`runtime_bound_controllable`、`safe_upper_bound_absent`），导致 `ISSUE43-008`、`RANGE-033` 等被误打回 `needs_review`。
  3. `runner.py:2858-2868` 将 V3 执行异常/空返回统一写成 `stop_reason="investigation_exhausted"`，导致 Deep 出现 18 次“0 轮即耗尽”的错误归类。
- **具体改造**：
  1. 在 `investigation.py` 登记 `FACT_V3` 时，确保每条经只读工具支撑的事实必然带上可追溯的当前源码 `dependency_code_hash`（从已读文件/符号事实提取）与规范化 `locations`（至少含 `file`+`line` 或 `function`）；允许 `backing_refs` 合法引用 `tool_catalog` **或**当前候选已验证的初始 `validator_evidence_ref_catalog` 条目（不可引用未知 ID）。
  2. 在 `_apply_v3_investigation_facts` 中，对任何未通过准入的 `FACT_V3` 显式记录结构化 `v3_fact_rejection_reasons`（便于审计，严禁静默吞掉）；对通过校验的事实，同步写入 `validator_evidence_ref_catalog`、`decision_fact_slice.fact_uids`、`decision_fact_slice.facts` 及 `satisfies_fact_kinds`。
  3. 在 `claims.py` 中保持全部严格门禁不变，确保 V3 合法登记并带 `satisfies_fact_kinds` 的事实（如 `caller_contract`/`contract`、`runtime_bound_controllable`/`safe_upper_bound_absent`/`uninitialized_on_reachable_path`）能被 `_fact_kinds()` 与 `_role_presence()` 正常识别回放。
  4. 在 `runner.py:2858-2868` 区分真实达到迭代上限（`investigation_exhausted`）与工具/模型异常无有效结果（记录明确 `validator_v3_error_kind` / `investigation_error`，不再伪装成 0 轮 `investigation_exhausted`）。

#### 1.2 在 `ReviewClaimChecker` / V0 前置 4 类确定性内存/资源反证器
- **定位文件**：`zscope/core/validation/review_checks.py`、`zscope/core/validation/proofs.py`、`zscope/retrieval/raii_lifecycle.py`。
- **具体改造**（优先复用已有 `program_facts` / `CompleteFactStore` 的编译 AST/CFG，严禁按变量名猜测）：
  1. **内嵌固定数组成员非堆分配反证**（解决 `F#73`/`B#70`/`F#45`）：对父对象释放漏成员泄漏类候选，检查成员在完整 `RecordDecl` 中的类型；若为 `ConstantArrayType`（如 `char key[64]`）或纯标量/内嵌结构体值成员（非指针且无嵌套指针成员），签发确定性反证拒绝该成员堆泄漏主张。
  2. **分配失败 `NULL`/负 fd 分支非存活资源反证**：对出口泄漏类候选，在当前函数原生 CFG 上核验所报退出边是否被 `ptr == NULL`（或 `fd < 0`）支配且该路径不存在其他存活获取对象；成立则签发确定性反证。
  3. **跨 Callee（1~2 跳）支配上界守卫反证**（解决 `B#34`）：对 `resource_allocation_without_limits` / `excessive_allocation` 候选，若在分配点之前存在同 TU 或真实链接组内的校验 callee 调用，调用方检查其失败返回并提前退出，且该 callee 的原生 CFG 上对同一长度参数/字段在所有成功路径存在常数或配置宏上界检查（如 `len > MAX_SIZE` 返回失败），签发确定性反证。
  4. **合法所有权转移与 interior-pointer 返回反证**（解决 `B#42`/`D#14`/`D#25`）：在原生 CFG 上确认获取指针沿可行路径通过 `return p`、`return p + const_offset`（或 `return (T*)((char*)p + off)`）、输出参数 `*out = p` 完整转交给调用方，或受已核验局部 RAII guard（复用 `raii_lifecycle.py`）托管时，否决“本函数局部未 free 导致泄漏”的错误主张。
  - **严格约束**：每类反证只作用于对应的原主张，不宣称整个函数安全；若遇到未建模宏、跨变体构建不匹配、union 或 CFG 不完整，必须返回 `unknown`（fail-closed）。

#### 1.3 通用 Wrapper vs 调用点根因去重 & 配额信任边界收紧
- **定位文件**：`zscope/common/issue_identity.py`、`zscope/reporting/` 去重入口、`zscope/rules/validation_obligations.py`。
- **具体改造**：
  1. **调用链根因归并**：在程序化语义去重中，当两条已确认/待审 finding 位于直接调用边（如 caller `A` 调用通用日志/分配 wrapper `W`）且属于同一缺陷族、共享同一对象或同一 source→sink 链路时，保留**更贴近违约责任方/调用点**为主根因（格式串保留不安全调用方、泄漏保留漏释放的责任方而非纯 allocator），将另一条折叠进 `duplicate_sources`/`alternate_evidence`，消除大量 `truth_covered_additional` raw FP。
  2. **规则方向一致性校核**：若模型在 `verified` 理由中实际论证的缺陷类型/行号与原候选相反（例如原规则为 `unlock_without_lock` 在正常 `UNLOCK` 行，模型却改口说前面分配失败提前 return 未解锁，即 `B#17` 形态），不允许把错位原候选直接晋升为 `confirmed`（应保留 `needs_review` 并提示锚点/方向不符，或走关联候选登记）。
  3. **配额类信任边界收紧**：在 `availability` obligation profile（`CWE-770/789`）的 `claims.py` 回放要求中明确：`proven_absent`（本地未见上限检查）**不能**替代 `source_controllability`；缺少外部 I/O 源或已确认不可信入口证据时，不得仅因“头文件导出函数”直接晋升为 `confirmed`。

---

### WP2：扩展 `zscope-clang-indexer` 原生事件 + 迁移 `cpp_clang_matcher` + 解禁第一梯队规则

**目标**：补齐原生编译器内存/边界事实底座，把默认不执行的 7 条 `cpp_clang_matcher` 规则无痛激活，消除典型伪 CFG 语法盲区，并合规解禁第一梯队规则。

#### 2.1 扩展 `native/clang-indexer/ProgramEvents.h` 导出 `zscope.memory-bounds-facts.v1`
- **定位文件**：`native/clang-indexer/ProgramEvents.h`、`native/clang-indexer/main.cpp`、`zscope/retrieval/clang_batch.py`、`zscope/retrieval/code_index.py`。
- **设计要求**（在现有单次 TU `RecursiveASTVisitor` + `CFG::buildCFG` 中采集，**严禁**新增第二次 TU 解析或每函数重启 Clang）：
  1. **能力收据**：在函数/TU 事实元数据中声明 schema `zscope.memory-bounds-facts.v1`（保持向后兼容既有 v7/v5 消费者）。
  2. **类型与数组布局事实（`layouts` / `array_decls`）**：
     - 局部/全局变量及结构体字段的 `ConstantArrayType`（元素类型、元素个数 `count`、总字节大小 `byte_size`、`is_char_array`）；
     - 涉及到的 `RecordDecl` 完整成员表（`name`、`type`、`kind`: `pointer | fixed_array | scalar | record | union`、`is_complete`）；
     - 源码中 `sizeof(...)` 表达式的 Clang 常量求值字节数及操作数类型是否为指针（用于 `CWE-131` `sizeof(ptr)` 误算）。
  3. **算术与隐式类型转换事实（`arith_ops` / `casts`）**：
     - `BinaryOperator` 中 `+`、`-`、`*` 的位置、左右操作数（`DeclRefExpr`/`MemberExpr`/常量）、类型位宽、是否无符号（`is_unsigned`）、结果类型；
     - `ImplicitCastExpr` / `CStyleCastExpr` 中会导致**符号变化**（signed ↔ unsigned）或**位宽缩窄**（如 `size_t`/`uint64_t` → `int`/`uint16_t`/`uint32_t`）的转换节点及上下文（是否作为数组下标、分配尺寸或拷贝长度参数）。
  4. **解引用与指针算术事实（`derefs` / `pointer_offsets`）**：
     - `*p`、`p->m`、`p[i]` 的所在 CFG block ID、行号、基址符号 `Decl` ID / USR、索引表达式与类型；
     - 指针偏移表达式（`p + off`、`p - off`、`++p`、`--p`）及指向同一分配基址的别名记录。
  5. **未初始化局部变量 Def-Use 事实（`uninit_decls`）**：
     - 函数内无初始化器的 `VarDecl`（`id`/`name`/`type`/`is_pointer`/`is_scalar`/`decl_block`/`line`），以及对它的写操作块（赋值、取地址传出 `&v`、结构体成员写入）和读操作块，直接支撑原生 CFG 可达未定义路径判定。
- **重建要求**：完成后必须在 WSL 用 `python scripts/build_clang_indexer.py ...` 真实构建二进制，并在自测中通过 `Z_SCOPE_TEST_CLANG_INDEXER` 运行真实提取用例。

#### 2.2 将 7 条 `cpp_clang_matcher` 规则迁移到 `zscope-clang-indexer` 原生事件
- **涉及规则**（全部原为 `stable`）：
  - `clang_ast_unbounded_copy_sink` (`CWE-125`)
  - `clang_ast_copy_size_relation` (`CWE-125`)
  - `clang_ast_resource_balance_gap` (`CWE-401`)
  - `clang_ast_same_argument_released_twice` (`CWE-415`)
  - `clang_ast_release_then_call_argument_use` (`CWE-416`)
  - `clang_ast_format_string_control` (`CWE-134`)
  - `clang_ast_command_string_control` (`CWE-78`)
- **具体改造**：
  - 改造消费链路（`zscope/core/candidates/adapters.py` / `clang_ast_cfg.py` / `zscope/orchestration/parallel_analyzer.py` / `zscope/rules/implementation.py`），使上述 7 条规则在 `program_facts` 存在且完整时**直接从 `zscope-clang-indexer` 的原生调用/CFG/参数事件生成**，不再依赖 `ZSCOPE_ENABLE_CLANG_TOOLING=1` 启动外部 `clang -ast-dump=json`！
  - `ClangToolingEvidenceProvider` 仅在显式开启该环境变量时保留调试扩展用途，但默认扫描下 7 条规则已 100% 由 `program_facts` 驱动激活。
  - **同步注意**：`zscope/rules/implementation.py` 会静态核对每个引擎发射的 rule ID 与 `builtin_catalog.yaml` 的 `engine` 一致——若规则 `engine` 保持 `cpp_clang_matcher` 或调整归属，必须确保 `validate_builtin_implementation()` 严格通过且保留原 canonical ID 不变（按 `docs/agent-rules/rule-development/AGENTS.md` 递增 `revision`）。

#### 2.3 修复已实证伪 CFG 盲区 + 第一梯队实验规则处理
1. **修复多行调用盲区（`ISSUE44-009` 形态）**：将 `zscope/core/candidates/cpp_domains/protocol_ownership_logic.py` 中的 `_emit_unchecked_native_status_masking` 从单行正则 `fullmatch` 改为消费 `program_facts` 的多行原生 `call` 事件与 `return` 语句控制流，支持任意换行/缩进/宏包装调用。
2. **补齐 `send(..., 0)` 的 SIGPIPE 检测（`ISSUE44-003` 形态）**：在 `write_without_sigpipe_handling` 中识别 `send`/`sendto`/`sendmsg`（检查 flags 参数未包含 `MSG_NOSIGNAL` 且未见 `SIGPIPE` 忽略/屏蔽），同时确保有 `MSG_NOSIGNAL` 或 `signal(SIGPIPE, SIG_IGN)` 时作为反例不误报。
3. **第一梯队实验规则处理（严守治理规则）**：
   - **`clang_cfg_realloc_lost_original`（`legacy_id: true`, `CWE-401`）**：接入原生赋值/调用事件，精准排除已备份原指针（如 `tmp = p; p = realloc(p, n);` 或 `new_p = realloc(p, n);`）的反例后，在 `builtin_catalog.yaml` 升级为 `status: stable, default_enabled: true`（递增 `revision`）。
   - **`zscope.c_cpp.cpp_clang_cfg.resource_family_release_mismatch`（`CWE-762`）、`typed_resource_leak`（`CWE-772`）、`waitpid_status_read_without_success_check`（`CWE-457`）**：均为 `legacy_id: false` 新规范 ID。
     - 完成基于 `zscope.memory-bounds-facts.v1` 原生类型/控制流的升级实现（覆盖 `FILE*`/`DIR*`/`malloc`/`new`/`new[]`/`mmap` 族错配、类型资源泄漏与 `waitpid` 失败未初始化读），并补齐正例、近邻反例与变体（重命名/换行/宏包装）测试；
     - **治理合规**：保持 `status: experimental, default_enabled: false`（不得伪造外部项目证据强转 `stable`，亦不得破坏 `qualification.py`）；同时把 `CWE-762` / `CWE-457` 对应的**已有 `legacy_id: true, stable` 规则**（如 `alloc_free_mismatch`、`clang_cfg_pointer_may_be_uninitialized_before_use`）同步增强消费同一套原生事实引擎，确保默认扫描即刻受益！

---

### WP3：薄弱内存/资源 CWE 原生检测补强 + 第二梯队实验规则解禁 + SVF/Saber 路径增强

**目标**：补齐 C/C++ 内存/资源最薄弱的 `CWE-415`、`CWE-416`、`CWE-131`、`CWE-191`、`CWE-197`、持久槽泄漏/UAF 与跨函数长度关系，并激活第二梯队 `legacy_id: true` 实验规则。

#### 3.1 第二梯队 `legacy_id: true` 实验规则原生化升级与解禁
以下 5 条均为 `legacy_id: true` 规则，须在接入 `zscope-clang-indexer` 原生 CFG/类型事实并通过严格反例测试后，于 `builtin_catalog.yaml` 升级为 `status: stable, default_enabled: true`（递增 `revision`）：
1. **`clang_cfg_same_object_released_twice`（`CWE-415`）**：在原生 CFG 上追踪同一变量/成员 USR 的释放状态；必须过滤：① 互斥 `if/else` 分支各自释放；② 释放后已置 `NULL` 且二次释放受非空守护；③ 两次释放之间存在重新分配/重赋值。
2. **`clang_cfg_use_after_release`（`CWE-416`）**：在原生 CFG 上追踪释放点到后续解引用/传参点的可达路径；必须过滤释放后重赋新值、置 `NULL` 后判空退出、以及互斥分支。
3. **`clang_cfg_acquire_without_release_on_exit`（`CWE-401`）**：接入 WP1 的 4 类前置程序反证（内嵌数组、NULL 失败分支、return/out-param/容器转移、RAII guard）后再解禁，确保不放大 FP 和 Validator 负载。
4. **`clang_cfg_alloc_result_deref_without_null_guard`（`CWE-476`）**：在原生 CFG 上检查从分配调用到首次解引用（`*p`/`p->m`/`p[i]`/`memcpy(p,...)`）路径是否存在支配判空（含 `if (!p) return/goto/abort/exit` 或 `assert(p)` 或已知永不返回 NULL 的 `xmalloc` 契约）。
5. **`clang_cfg_out_param_used_before_success_check`（`CWE-252`）**：收窄为仅对**已知可能失败且失败不写 out-param 的标准 API / 已确认项目契约**生效（如 `read`/`recv`/`stat`/`waitpid`/`snprintf`/`sscanf` 及项目语义标注的 fallible out-param API），过滤已显式初始化的变量和已检查成功返回值的路径。

> **注意**：`cpp_regex` 中的 `same_pointer_freed_twice`、`same_expression_freed_twice`、`free_non_owner_pointer` **保持 `experimental, default_enabled: false` 不解禁**，避免纯词法噪声。

#### 3.2 薄弱/缺失 CWE 专项原生检测增强
1. **持久槽覆盖泄漏 & 持久槽释放后未清空 UAF（`CWE-401` / `CWE-416` / `CWE-672`，对应 `RANGE-036`、`B#20`/`D#41`）**：
   - 基于原生 `ProgramEvents` 对全局变量/结构体持久指针成员的写入与释放事件：
     - **覆盖泄漏**：同一持久指针槽被新分配覆盖前未释放旧值（且未检查为首次初始化/置空后写入）；
     - **释放未清空后访问**：`munmap`/`free`/`close` 释放全局/成员槽指针后未立即置 `NULL`/`-1`，且同 TU/链接组存在读取/解引用该槽的函数路径（结合 `retained_slots.py` 能力，但不要求单槽池契约才能触发普通 `malloc`/`munmap` 全局槽）。
2. **尺寸误算、无符号减法下溢与宽转窄整数截断（`CWE-131` / `CWE-191` / `CWE-197`）**：
   - 消费 WP2 新增的 `zscope.memory-bounds-facts.v1`：
     - 增强已有 `size_limit_mismatch` (`CWE-131`, `stable`)：精准检出 `malloc(sizeof(ptr))`（对指针本身求 `sizeof` 而非 `*ptr`）、字符数组元素个数与字节数混淆、`strlen(s)` 分配未加 1 存 `\0`；
     - 新增 `zscope.c_cpp.cpp_clang_cfg.unsigned_underflow_before_sink` (`CWE-191`, `experimental` + `rules.enabled_ids` 自测) 与 `zscope.c_cpp.cpp_clang_cfg.integer_truncation_before_sink` (`CWE-197`, `experimental` + `rules.enabled_ids` 自测)，同时增强已有 `clang_cfg_signed_unsigned_length` (`CWE-195`, `stable`) 与 `clang_cfg_allocation_size_arithmetic_without_overflow_guard` (`CWE-190`, `stable`) 消费原生类型宽度与转换事实。
   - **必须配反例**：已存在支配比较守卫（如 `if (len < hdr_len) return;` 后做 `len - hdr_len`；或 `if (n > INT_MAX) return;` 后强转 `int`）不得触发候选。
3. **跨函数（1~2 跳）缓冲区容量-长度不等式传播（`CWE-125`/`CWE-787`，对应 `ISSUE44-005`）**：
   - 在 `cpp_graph`（`memory_bounds_integer.py` 图规则层）利用精确 `BuildContext + USR` 与原生固定数组/分配大小事件，追踪 caller 传入 `(dst, dst_cap)` 与 `want_len` 到 `recv`/`read`/`memcpy` helper 时，是否存在 `want_len` 来源不可信且未以 `dst_cap` 截断或根本未传递 `dst_cap` 的情形。
4. **偏移指针非法释放识别（`CWE-761` / `CWE-590`）**：
   - 增强已有 `clang_cfg_free_derived_pointer_alias`（`stable`）消费原生 `pointer_offsets` 事实，检出分配基址经 `p++`/`p + off` 偏移后直接传入 `free(p)`，并排除已恢复基址（`free(p - off)`）或合法配对的自定义释放器。

#### 3.3 SVF / Saber 证据链路修复与 `-fileck` 评估
- **定位文件**：`zscope/retrieval/svf_runner.py`、`zscope/retrieval/svf_parser.py`、`zscope/core/candidates/svf_value_flow.py`。
- **具体改造**：
  1. 在 `SvfRunner.run_saber()` 中保存原始 Saber 输出摘要文件（如 `saber_raw.log`），扩展 `_parse_saber_output()` 提取 SVF 3.x 输出中的源函数/分配点（`source_func`、`source_file`、`source_line`）、汇函数/释放或退出点（`sink_func`、`sink_file`、`sink_line`）与路径节点序列（`backend_path`）；无法解析时显式标记 `parse_completeness: "partial"` 并保留原始告警行，不静默填成空串。
  2. 在 `SvfOutputMapper.import_saber_bugs()` 中写入真实的 `source_func`、`sink_func` 及路径 payload（若需扩展 KnowledgeDB 字段，遵循现有迁移规范或存于结构化 JSON 字段），确保 `SvfValueFlowCandidateGenerator` 直接拿到完整跨函数值流证据。
  3. 探测 WSL 中 `saber --help` 是否支持 `-fileck`；若支持，补充 `-fileck` 解析映射（→ `fd_leak` / `CWE-775`）并用构造跨函数 `fopen`/`open` 泄漏与正常关闭正反例验证；若当前 SVF 二进制不支持 `-fileck`，在交接回执中如实写明命令输出，不做硬编码假支持。

---

### WP4：程序证明面确认证书扩展 + 受控动态复现 UBSan/多 TU 增强 + 主动发现假设消解

**目标**：提高 V0 确定性确认比例（减负 LLM + 提精度），完善受控动态复现与主动发现验证闭环。

#### 4.1 扩展原生 V0 Confirm 证书（`zscope/core/validation/proofs.py` & `evidence_completion.py`）
新增 4 类**严格绑定 `zscope-clang-indexer` 原生事实与当前 `build_context_id`** 的 V0 确认证明（缺失原生收据、存在未建模外部调用或 CFG 不完整时一律不签发，退回 V1/V3）：
1. `native_cfg_exit_leak`（`CWE-401/772/775`）：完整原生 CFG 上存在可行退出边（非分配失败分支、无释放、无 `return`/出参/全局逃逸、无 RAII guard、无未知函数接收该指针）。
2. `native_resource_family_mismatch`（`CWE-762`）：原生值流明确同对象从 A 族获取直接进入不兼容的 B 族释放器。
3. `native_same_object_double_or_nonheap_free`（`CWE-415/590`）：原生 CFG 单条可行无重赋值无空置路径连续两次释放同对象，或明确释放栈局部/全局数组地址。
4. `native_constant_bounds_violation`（`CWE-121/125/787/193`）：固定数组 `T buf[N]` 遭到可静态求值的常量越界下标/拷贝长度写入或读取（含明确的 `off-by-one` `buf[N]`）。

#### 4.2 受控动态复现（ASan + UBSan + 多 TU 真实链接目标）
- **定位文件**：`zscope/core/validation/dynamic_reproduction.py`、`zscope/core/validation/reproduction_planner.py`、`zscope/config/v3.py`。
- **具体改造**：
  1. 在 `SANITIZER_FAMILY_TOKENS` 与日志解析器中补齐 **UBSan** 支持（`-fsanitize=undefined,bounds,signed-integer-overflow,null,alignment -fno-sanitize-recover=all`），映射 `CWE-190`/`CWE-476`/`CWE-704`/`CWE-125`/`CWE-787`；
  2. 扩展 `SessionReproductionPlanner.plan()`：当存在有效 `zscope-link-record` 且所有成员 TU 当前有效时，支持将多个 TU 编译并链接为独立复现可执行文件（仍写入会话独立临时目录，严禁污染业务工程目录，不伪造业务输入或改写源码）；
  3. 接通 `zscope/config/v3.py` 中当前为 `DECLARED_ONLY` 的 `scan.reproduction`（保持缺省关闭不变；当用户显式配置 `scan.reproduction: auto` 时，按明确规则映射开启 `dynamic_reproduction_mode`，并仅对 V1/V3 未决的高危内存候选尝试触发，未复现永不作安全反证）。

#### 4.3 打通主动发现假设消解（解除 `claims.py` 一刀切拦截）
- **定位文件**：`zscope/core/validation/claims.py`（L274-L276, L356-L358）、`zscope/core/validation/runner.py`、`zscope/agents/validator_agent/investigation.py`。
- **具体改造**：
  - 现状：`hierarchical_contract.hypothesis.assumptions` 只要非空，即使 V3 调查已经用源码工具证伪/核实了该假设，也会永久触发 `unresolved_semantic_hypothesis_assumptions`。
  - 改造：允许 V3 调查工具在登记 `FACT_V3` 时声明针对某条 assumption 的核实记录（绑定源码 `FACT_V3` 引用与 `dependency_code_hash`）；`claims.py` 改为检查 `remaining_assumptions = assumptions - verified_discharged_assumptions`，仅当仍有未消解假设时阻断确认，严禁允许无源码事实支撑的口头消解。

---

## 3. 开发方定向自测清单与构造用例规范（必须在 WSL Linux 虚拟环境执行）

> **重申**：严禁执行完整 Range Benchmark；严禁在 Windows 原生 Python 中执行测试；严禁以修改测试断言掩盖回归。

### 3.1 必须复用的已有定向测试（按改动 WP 选择对应运行）
- **WP1**：`tests/test_validation_pipeline.py`、`tests/test_validation_runner.py`、`tests/test_validator_v3_protocol.py`、`tests/test_review_fact_checks.py`、`tests/test_raii_lifecycle.py`、`tests/test_evidence_completion.py`
- **WP2**：`tests/test_rule_catalog.py`、`tests/test_rule_runtime_governance.py`、`tests/test_clang_tooling_evidence.py`、`tests/test_build_context.py`、`tests/test_native_model_cache.py`
- **WP3**：`tests/test_lifecycle_paths.py`、`tests/test_retained_slot_teardown.py`、`tests/test_svf_saber_parallel.py`、`tests/test_svf_memory_budget.py`、`tests/test_candidate_pipeline.py`、`tests/test_candidate_build_identity.py`
- **WP4**：`tests/test_dynamic_reproduction.py`、`tests/test_dynamic_reproduction_execution.py`、`tests/test_reproduction_planner.py`、`tests/test_reproduction_identity_acceptance.py`、`tests/test_hierarchical_discovery.py`、`tests/test_config_v3.py`（或相关 v3 配置测试）
- **静态检查**：对所有改动的 Python 文件运行 `python -m compileall -f -q <改动范围>` 与 `python -m mypy zscope`。

### 3.2 必须补充的构造正反例测试集（放在 `tests/fixtures/` 或新增专项 `tests/test_cpp_memory_*.py`）
每组至少包含 **1 个明确正例 + 1 个近邻安全反例**，全部使用真实 `compile_commands.json` + 重建后的 `zscope-clang-indexer` 运行：
1. **反证与去重组**：内嵌 `char key[64]` 成员（反例）vs 独立堆指针成员泄漏（正例）；`ptr == NULL` 失败返回（反例）vs 分配成功后早退泄漏（正例）；跨 callee 校验 `MAX_SIZE` 后分配（反例）vs 无校验外部长度分配（正例）；`return raw + 8` 合法偏移分配器（反例）vs 指针 `++p` 后 `free(p)`（正例）。
2. **多行与原生语法组**：多行换行状态掩盖调用（正例）vs 检查返回并传播错误（反例）；`send(..., 0)`（正例）vs `send(..., MSG_NOSIGNAL)`（反例）；宏包装 `malloc`/`free` 正反例。
3. **内存/资源弱 CWE 组**：
   - `CWE-415`：同路径 double free（正例）vs 互斥 `if/else` 分支 free、free 后置 `NULL` 判空再 free、free 后重新 `malloc` 再 free（3 反例）；
   - `CWE-416`：释放后解引用/作参数调用、全局 `munmap` 后未清空另一函数访问（2 正例）vs 释放后置 `NULL` 判空、释放后重赋值（2 反例）；
   - `CWE-401/772`：`p = realloc(p, n)` 丢原指针、持久全局指针覆盖未释放旧值、`FILE*` 泄漏（3 正例）vs `tmp = realloc(p, n)`、覆盖前先释放、`fclose` 全路径闭合（3 反例）；
   - `CWE-762`：`new[]` 配 `free`/`delete`、`fopen` 配 `free`（正例）vs `new[]` 配 `delete[]`、`fopen` 配 `fclose`（反例）；
   - `CWE-131/191/197`：`malloc(sizeof(ptr))`、无符号 `len - hdr` 下溢、`size_t` 截断为 `uint16_t` 入 `malloc`（3 正例）vs `malloc(sizeof(*ptr))`、`if (len >= hdr)` 守护、`if (n <= UINT16_MAX)` 守护（3 反例）；
   - `CWE-125/787` 跨函数 `(buf_cap, want_len)`：`recv` 写超目的容量（正例）vs 按 `min(want_len, dst_cap)` 截断（反例）；
   - `CWE-457/476`：`waitpid` 失败读 `status`、`malloc` 未判空解引用（2 正例）vs `waitpid > 0` 守卫、`if (!p) return` 守卫（2 反例）。
4. **V0 证明 + UBSan/多 TU 动态复现 + V3 证据闭环组**：
   - 构造最小单测验证 `FACT_V3` 注册→`replay_catalog`→`claims.py` 放行，以及 `discharged_assumptions` 核实后放行、未核实仍拦截；
   - 构造 2-TU C 程序（含真实 `zscope-link-record`）验证 ASan（UAF/heap-OOB）与 UBSan（signed-integer-overflow）自动复现与修复版不误报。

---

## 4. 交付物与自测回执格式要求（交接给验收方）

开发完成后，请向验收方提供一份**简洁、基于事实的自测回执**，必须逐项包含：
1. **修改文件清单**：按 WP 列出全部新增/修改文件及每文件的核心改动点（不含无关改动）。
2. **原生工具构建信息**：WSL 中重建 `zscope-clang-indexer` 的实际命令与工具校验结果；`saber --help` 关于 `-fileck` 的真实核查输出。
3. **规则变更明细**：每个变更/新增规则的 `id`、`cwe`、`status`、`default_enabled`、`revision` 变更前后对照。
4. **自测执行记录**：在 WSL 中实际执行的每条 `pytest` / `compileall` / `mypy` 命令与**原始通过/失败/跳过计数**（严禁合并夸大或隐藏跳过项）。
5. **未完成项与偏离说明**：若有任何边界未覆盖或设计偏离，明确列出原因，不得静默绕过。

> **最终验收声明**：以上开发与自测完成后，由主审核 Agent 独立执行代码审查、反例穿透及受控大模型端到端验证，开发方无需也不可自行签发最终验收通过。
