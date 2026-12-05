# Z-SCOPE 过度防御（Over-Defensive）实现清理与整改方案

> **适用对象**：接手本整改任务的开发模型（GPT / Coding Agent）与人工评审者。
> **文档性质**：整改执行规格书（覆盖规则生效、候选生成、语义授权、Validator 认定、V3 调查闭环、编排与报告全链路）。
> **核心目标**：系统性清除项目中以“零信任/精确收据/全失败（fail-closed）”为名堆砌的过度防御实现，恢复规则正常触发、候选正常流转与真实缺陷正常认定（`confirmed`），同时守住合理的低误报底线，不走回“乱报/无证据强确认”的另一极端。

---

## 0. 强制工程红线（禁止再引入过度防御 / 屎山）

在修改现有问题以及未来所有提交中，**必须无条件遵守以下 10 条红线**。凡违反任一条的改动一律视为不合格：

1. **禁止“一损俱损”的整仓 / 整 TU fail-closed**：单个 TU 缺少 `compile_commands`、单条编译参数不认识、单个函数含 `#ifdef` 或部分 AST 不完整、或单个无关文件被编辑，**绝不允许**导致整仓扫描崩溃、丢弃其他健康 TU 的候选、或把整个 TU 的标准库 API 全部拉黑。局部缺口必须记录为覆盖缺口（coverage gap）并允许其余健康单元继续分析。
2. **禁止在没有生产者的前提下在下游新增强制门禁**：严禁在 `claims.py`、`validation_obligations.py`、`runner.py` 或 `pipeline.py` 中新增任何字段/角色/fact_kind 强制校验，除非在**同一变更**中证明：(a) 上游检测器或工具确实能稳定产出它；(b) Prompt / schema 明确向模型说明了它；(c) 至少有真实端到端正例能走通到达 `confirmed`。
3. **禁止“隐藏清单”与 Prompt 互相打架**：不要在 Prompt 里对模型说“这是词表不是清单 / 可引用目录中任意 ref”，却在代码里偷偷按隐藏硬编码列表否决模型的 `verified` 裁决，也不要把一引用就会被拒的空 `summary` ref 放进模型的 `enum`。
4. **禁止用“未调用即否定”破坏语义配对**：一个 TU 没调用 `free`/`fclose`/`pthread_mutex_unlock` 往往正是泄漏缺陷本身，**绝不允许**因此把释放 API 加入 `shadowed_symbols` 进而删除 `(acquire, release)` 配对。
5. **禁止更严格引擎在“未产出任何结果”时删除兜底引擎的候选**：去重/覆盖替代只能发生在更严格引擎**实际产出了对应候选或确定性反证**之后；严禁仅凭“原生 AST 见过这个变量”或“传入了 `program_facts_provider`”就把源码/regex 兜底直接删掉。
6. **禁止用脆弱文本正则冒充语义证明或安全拦截**：不要再用“12 个硬编码 C 函数名正则”决定外部输入可控性，不要用“函数里任意位置出现 `free(x)`”推翻错误路径泄漏，不要用“全文 token 逐字相等”识别池/引用计数/句柄包装器，也不要用过宽的正则把业务源码里的 `password = ctx->pwd;` 或 `src/report/` 目录当机密拦截。
7. **禁止在单语言/单一场景上加全局一刀切硬门槛**：不要把仅适用于“带 `compile_commands.json` 的 Linux glibc 64位纯 C”的约束（如强制 `build_context_id`、强制 `c:@F@name`、强制 `/usr/include` 属主 root、强制 `.c` 单文件链接收据）写成全局无条件 gate，导致 Java、C++、musl、`_FORTIFY_SOURCE`、自定义规则包和后端信号全军覆没。
8. **禁止制造“永远卡死在 `needs_review`”的双重陷阱**：既不许把大量真实漏洞因为格式/元数据洁癖锁死在 `needs_review`，也不许把明显误报因关闭普通反证通道全部淤积在 `needs_review`；更禁止在未给出用户可控出口的情况下留下死配置开关（如永远不生效的 `validation_uncertain_confirm_threshold`）或仅对内部测试可见的永久 shadow 路径。
9. **禁止为了“保旧测试通过”而保留过度防御或叠床架屋打补丁**：如果既有单元测试断言的是过度防御本身（例如断言“Java/扩展规则必须返回 `binding=None`”或“`close(fd)` 未检查返回值必须忽略”），**必须直接修正原实现并同步更新测试到真实业务语义**；禁止在外层再包一层特判、新版本协议或旁路补丁来绕开旧屎山。
10. **禁止把离线文档/哈希冻结官僚流程做成默认运行时阻断**：规则资格证明、快照校验、输入指纹服务于审计与缓存失效，**不能**把“缺少离线多仓库证据包”变成永远关闭全部新内置规则的死锁，也**不能**把“改了一行代码”变成无法运行增量扫描的硬报错。

---

## 1. 整改总览与分批执行顺序

建议严格按 **Batch 1 → Batch 4** 分 4 个独立可验证的批次推进，每批完成后在 WSL Linux 虚拟环境跑完该批针对性 pytest 与真实小型正反例验证再进入下一批。

| 编号 | 批次 | 优先级 | 核心问题 | 涉及主文件 |
|---|---|---|---|---|
| OD-01 | Batch 1 | **P0** | 义务绑定缺失：47/48 Java 规则、扩展规则、后端信号、`typed_resource_leak` 全被阻断 | `zscope/rules/validation_obligations.py`, `zscope/core/validation/runner.py` |
| OD-02 | Batch 1 | **P0** | `claims.py` 无条件强制 `build_context_id`，Java / regex / Joern 0% 可确认 | `zscope/core/validation/claims.py` |
| OD-03 | Batch 1 | **P0** | `claims.py` 角色判定与事实词表脱节（幽灵 `state`、`exit` 要 `event:release`、`provider_absence` 被忽略） | `zscope/core/validation/claims.py`, `zscope/rules/validation_obligations.py` |
| OD-04 | Batch 1 | **P0** | 隐藏正向事实清单与 12 函数 C 正则墙否决合法 `verified` | `zscope/core/validation/claims.py`, `zscope/tools/source_access.py`, `zscope/agents/validator_agent/investigation.py` |
| OD-05 | Batch 1 | **P0** | `evidence_ref_catalog` 空 `summary` 毒丸、128 条截断、`validator_decision_critical_omissions` 永不清零 | `zscope/core/validation/evidence.py`, `zscope/core/validation/claims.py`, `zscope/core/validation/runner.py` |
| OD-06 | Batch 1 | **P0** | `instance_semantics.py` 整批封杀标准 C/POSIX API，且未调用释放函数反删泄漏配对 | `zscope/semantics/instance_semantics.py`, `zscope/semantics/c_linux_catalog.py` |
| OD-07 | Batch 1 | **P0** | `restrict_to_semantics=True` 下数学上 100% 死亡的规则（`strcpy/sprintf/gets/snprintf`/`munmap`/`waitpid`/26+ API） | `zscope/core/candidates/adapters.py`, `zscope/semantics/standard_api.py`, `zscope/core/candidates/regex.py` 等 |
| OD-08 | Batch 1 | **P0** | fast-static SVF `path_kind` 拼写打崩整构建批次 + 兜底误杀 + 任意 use 即逃逸 | `zscope/orchestration/parallel_analyzer.py`, `zscope/core/analysis/analyzer.py`, `zscope/core/candidates/clang_ast_cfg.py`, `zscope/core/candidates/cpp_domains/native_memory.py` |
| OD-09 | Batch 2 | **P1** | 未检查返回值的 `close`/`munmap`/`pthread_mutex_lock/unlock` 判为 `unknown` 破坏检测 | `zscope/semantics/standard_api.py`, `zscope/core/candidates/cpp_domains/resource_lifecycle.py`, `typed_resources.py`, `concurrency_shared_state.py` |
| OD-10 | Batch 2 | **P1** | `analyzer.py` 在 `clang`/`unified` 下跳过 40 条 `cpp_regex` 规则 & `realloc` 源码兜底永久失效 | `zscope/core/analysis/analyzer.py`, `zscope/core/candidates/cpp_domains/resource_lifecycle.py` |
| OD-11 | Batch 2 | **P1** | `#ifdef` 剥离 `build_context_id`、C++ 花括号初始化截断函数体、局部不完整 `program_facts` 跳过全引擎 | `zscope/semantics/build_scope.py`, `zscope/core/candidates/function_facts.py`, `zscope/orchestration/parallel_analyzer.py` |
| OD-12 | Batch 2 | **P1** | `current_function_facts` 签名不匹配致 `LifecyclePaths` 静默失效、`AsyncLifecyclePaths` 崩溃 | `zscope/orchestration/parallel_analyzer.py`, `zscope/core/candidates/cpp_domains/lifecycle_paths.py`, `async_paths.py` |
| OD-13 | Batch 2 | **P1** | `native_wrappers.py` 拒绝真实包装器并反删源码契约 + 5 个协议检查器全文 token 相等 | `zscope/semantics/native_wrappers.py`, `zscope/semantics/contract_compiler.py`, `zscope/semantics/*_protocols.py` |
| OD-14 | Batch 2 | **P1** | Python Provider 丢失 `default_enabled`/`additional_cwes` + 扩展候选缺 `source`/`sink`/`build_context_id` + `java_rules.py` 过拟合与 IDOR 误抑 | `zscope/rules/extensions.py`, `zscope/core/analysis/analyzer.py`, `zscope/core/candidates/java_rules.py` |
| OD-15 | Batch 3 | **P1** | V3 强制终局剥离登记工具死锁 + Review 模式引用 `TOOLFACT_*` 100% 必败 + `v2b` 空枚举 | `zscope/agents/validator_agent/investigation.py`, `zscope/framework/llm_client.py`, `zscope/core/validation/runner.py`, `review_protocol.py` |
| OD-16 | Batch 3 | **P1** | `balanced` 模式默认开启 4 项降级/误杀保护（含 M3' 词法 `free` 误杀与 `uncertain_confirm_hold`）+ V1/V2 重复请求碰撞 | `zscope/core/validation/runner.py`, `zscope/core/validation/proofs.py`, `zscope/core/validation/evidence_completion.py`, `pipeline.py` |
| OD-17 | Batch 3 | **P1** | `observation_view` 漏删随机 `read_receipt` 致条件复用 100% 失效 + 跨 TU `assumption_witness` 无解 + `FACT_LOCAL_*` 缺 `build_context_id` | `zscope/core/validation/condition_tasks.py`, `zscope/tools/read_code.py`, `zscope/core/validation/claims.py`, `evidence_completion.py` |
| OD-18 | Batch 3 | **P1** | V3 严格解析（DSML 恢复死代码、单次盲修、无 `strict: true` 回退、死配置 `uncertain_confirm_threshold`）+ `semantic_modeler` 整快照丢弃 | `zscope/common/validator_protocol.py`, `zscope/agents/validator_agent/agent.py`, `output.py`, `zscope/agents/semantic_modeler/*` |
| OD-19 | Batch 3 | **P1** | `source_access.py` 把项目正常目录（`report/`/`records/`/`artifacts/`）与正常代码赋值误拦为敏感文件 | `zscope/tools/source_access.py` |
| OD-20 | Batch 4 | **P1** | 全仓 SHA-256 语义门禁卡死增量修改 + 单 TU 不可用/异常连坐整仓崩溃、静默禁用 `deep` | `zscope/config/project_semantics.py`, `zscope/config/semantics_workflow.py`, `zscope/orchestration/parallel_analyzer.py` |
| OD-21 | Batch 4 | **P1** | `link_targets.py` 苛刻到真实项目不可达成，致跨 TU 规则、跨 TU wrapper 与人工确认语义全部失效 | `zscope/retrieval/link_targets.py`, `zscope/config/project_semantics.py`, `zscope/orchestration/parallel_analyzer.py` |
| OD-22 | Batch 4 | **P2** | `ScopedCodeIndex` 拒绝 C++ 重载与 1 行行号偏移 + `graph.py` 丢弃重名 `static` 函数 | `zscope/retrieval/instance_index.py`, `zscope/core/candidates/graph.py` |
| OD-23 | Batch 4 | **P2** | 15 条内置规则（含 8/8 新 v2 规则）被资格认证死锁长期关闭 + `snapshot_observations.py` 永久不可达 | `zscope/rules/builtin_catalog.yaml`, `zscope/rules/qualification.py`, `zscope/orchestration/snapshot_observations.py` |
| OD-24 | Batch 4 | **P2** | `issue_aggregation.py` 8 行单链吞并独立漏洞 + `AlertVerifier` 丢弃工具/`code_flows` 且无法 reject | `zscope/reporting/issue_aggregation.py`, `zscope/alerts/verifier.py` |

---

## 2. Batch 1（P0）：解除“规则与确认通道全面瘫痪”的硬阻断

### OD-01：验证义务绑定缺失导致 47/48 Java 规则、扩展规则、后端信号与 `typed_resource_leak` 无法验证/确认

- **源码位置**：
  - `zscope/rules/validation_obligations.py:244-388, 436-443, 469-522, 568-581`
  - `zscope/core/validation/runner.py:1381-1390`
  - `zscope/core/validation/claims.py:298-302, 400-401, 453-457`
- **现状与危害**：
  1. `binding_for_rule()` 只查询 `_builtin_catalog()`，且 `_binding()` 只查 `_DEFECT_PROFILE.get(descriptor.defect_class)`，**连同文件的 `_DEFECT_PROFILE_ALIASES` 都没查**。
  2. `_DEFECT_PROFILE` 中完全没有 Java 常见缺陷类（`sql_injection`、`jpa_injection`、`nosql_injection`、`path_traversal`、`ssrf`、`file_upload`、`unsafe_deserialization`、`xxe`、`template_injection`、`xss`、`authz_bypass`、`weak_crypto`、`crypto_misuse`、`jwt_misuse`、`jndi_injection`、`ldap_injection`、`code_injection`、`open_redirect`、`xpath_injection`、`cors_misconfiguration`、`insecure_cookie`、`header_injection`、`sensitive_log`、`sensitive_info_exposure`、`secret_exposure`、`weak_random`、`insecure_tls`、`regex_dos`、`resource_exhaustion`、`reflection_injection`、`dynamic_class_loading`、`temp_file_risk`、`insecure_file_permission`、`concurrency_race` 等）。48 条 Java 内置规则中 **47 条返回 `binding=None`**，在 Java 唯一的 `fast` 模式下连 Validator 都不调用直接判 `typed_evidence_not_ready`；在所有模式下也永无法通过 `replay_positive_claim`。
  3. C/C++ 新规则 `zscope.c_cpp.cpp_clang_cfg.typed_resource_leak` 的 `defect_class` 为 `"resource_leak"`（只写在 `_DEFECT_PROFILE_ALIASES`），即使手动启用也返回 `binding=None`。
  4. **100% 的自定义 YAML rule pack、Python Provider V2 规则、SVF/Saber、Joern、Java signal provider 后端信号**因为 `rule_id` 不在内置目录里，全部返回 `binding=None`，永远无法 `confirmed` 或 `rejected`。
- **怎么改**：
  1. 在 `_DEFECT_PROFILE` 中补齐全部 48 条 Java 内置规则对应的 `defect_class` 到合理 profile（例如注入/SSRF/XSS/XXE/反序列化/路径穿越/模板/反射/JNDI/LDAP/OpenRedirect → `taint_sink` 或新增 `web_taint_sink`；弱加密/TLS/Cookie/CORS/硬编码密钥/敏感日志/权限配置 → `local_source_sink` 或 `security_config`；`authz_bypass` → `protocol` 或 `authz_guard`；`resource_exhaustion`/`regex_dos` → `availability`；`concurrency_race` → `concurrency`），并让 `_binding()` 同时回退查询 `_DEFECT_PROFILE_ALIASES`（立刻修复 `typed_resource_leak`）。
  2. 在 `binding_for_issue()` 中，对已通过 `EffectiveRuleSet` 预检的扩展规则（`yaml_pack` / `python_provider`）以及受信任的 `backend_signal`（`candidate_kind == "backend_signal"`），按其规范化 `defect_class` / `category` 映射到治理后的 `PROFILES`（可标注 `origin="extension_rule"` / `origin="backend_signal"`），不再因不在 `_builtin_catalog()` 就直接返回 `None`。
  3. 将 `builtin_obligation_coverage()` 扩展为覆盖**所有语言、所有内置规则（含 Java 与非默认启用规则）**，杜绝再漏检。
  4. `validation_obligations.py:513-522` 的 `declared_revision != binding.rule_revision` 仅对**历史缓存复用**失效，不应对当前扫描现场构造的候选直接返回 `None`。
- **验收标准**：
  - `builtin_obligation_coverage()` 对 Java（48/48）与 C/C++（187/187）均达到 100% 绑定。
  - 新增端到端测试：Java SQL 注入、XSS、自定义 YAML 规则、SVF 后端信号在 Validator 返回合法 `verified` 时均可正常确认（`candidate_disposition == "confirmed"`）。

---

### OD-02：`claims.py` 无条件强制 `build_context_id`，导致 Java、C/C++ `regex` 后端与 Joern 规则 0% 可确认

- **源码位置**：
  - `zscope/core/validation/claims.py:233-248`
  - `zscope/core/validation/runner.py:1209-1216`
- **现状与危害**：
  - `_identity_checks()` 在 `replay_positive_claim`、`replay_counter_claim`、`replay_semantic_counter_claim` 中均无条件执行 `if not issue_build_context_id(issue): failures.append("build_context_missing")`。
  - Java 项目、无 `compile_commands.json` 的 C/C++ `regex` 扫描、以及 `RuleDrivenAnalyzer`（Joern）根本不产生 Clang `build_context_id`，导致即便绑定了义务（如 `java_command_execution`），也 100% 失败于 `build_context_missing`。
- **怎么改**：
  1. 区分“多构建变体编译实例作用域（instance-scoped C/C++）”与“非编译变体扫描（Java、C/C++ regex、Joern、无 `compile_commands` 项目）”。
  2. 仅当当前扫描处于 `instance_scoped` / 存在显式 `scoped_build` 上下文（或候选声称属于多变体构建）时，才要求 `issue_build_context_id(issue)` 非空且匹配；对 Java、regex、Joern 等无多编译变体的候选，允许 `build_context_id == ""`（或统一赋予稳定的项目级非空上下文标识），不得以 `build_context_missing` 阻断确认。
  3. 同步确保 `_remaining_assumptions`（`claims.py:270`）和 `replay_semantic_counter_claim`（`claims.py:433`）在无构建变体模式下按同样规则比较，不因空串阻断。
- **验收标准**：
  - Java 扫描和 C/C++ `backend: regex` 扫描下，`replay_positive_claim` 不再报 `build_context_missing`；而在 C/C++ 多变体扫描下，跨变体伪造/错配的 `build_context_id` 仍会被拒绝。

---

### OD-03：`claims.py` 角色判定与上游事实词表严重脱节（幽灵字段 + 泄漏要求释放 + `proven_absent` 被忽略）

- **源码位置**：
  - `zscope/core/validation/claims.py:107-188, 345-350`
  - `zscope/rules/validation_obligations.py:118-241`
  - `zscope/core/candidates/decision_facts.py:386-491`
  - `zscope/core/validation/evidence_completion.py:269-307, 503-512`
- **现状与危害**：
  1. **幽灵角色 `"state"`（21+ 条 C/C++ 规则在全模式数学上 0% 可确认）**：`protocol`（18）、`state_transition`（2）、`retained_slot`（1）要求 `required_roles` 含 `"state"`，但 `claims.py:176-185` 检查的 `issue["protocol_state"]`、`issue["state_identity"]`、fact_kind `"protocol_state"`/`"state_transition"` **全仓没有任何代码产出，V3 也不允许注册**。
  2. **泄漏规则要求 `"exit"` 却绑定到 `event:release`（22 条 `resource_lifecycle` 规则在 `fast`/V1 无法确认）**：`claims.py:168-169` 只在 `{"cleanup_coverage", "event:release"}` 存在时才授予 `"exit"`，而真正的 `event:exit` 在第 144 行只给了 `"sink"`；`DecisionFactGraph` 发的是 `cleanup_path` 不是 `cleanup_coverage`；`EvidenceCompletionQueue` 查无释放时发的 `provider_absence`（`provider_outcome == "proven_absent"`）又在 `claims.py:113-115` 被直接跳过！同时 `ownership` 只认 `event:acquire`/`ownership_transfer`，漏掉 `event:allocation`/`event:fd_open`/`event:realloc_assign`。
  3. **`concurrency`（24 条规则）要求 `"synchronization"` 与 `"access"`**：无锁竞态天然无 `event:lock`/`lockset`（`provider_absence` 又被跳过），且 `"access"`/`"shared_state_access"` 不在 V3 `allowed_fact_kinds` 中，导致大量竞态规则全模式卡死。
  4. **`temporal_memory`（11 条规则）要求 `"release"`**：`claims.py:168` 只认 `event:release`/`cleanup_coverage`，漏掉 `event:free`/`event:deallocate`/`event:destroy` 及 SVF/深挖 UAF；且 `temporal_memory` 自身 profile 根本没把 `cleanup_coverage` 放进 `allowed_missing_fact_kinds`。
  5. **`unchecked_result`（4 条规则）要求 `"contract"`**：`contract_identity` 全仓无生产者，而 `DecisionFactGraph` 产出的是 `contract_precondition`/`contract_postcondition`/`caller_responsibility`。
- **怎么改**：
  1. **统一角色映射与上游实际词表**（`claims.py:_role_presence`）：
     - `"exit"`：接受 `event:exit`、`cleanup_path`、`cleanup_coverage`、以及已完成的 `cleanup_coverage` 穷尽缺失收据（`provider_outcome == "proven_absent"` 且 `requested_fact_kind == "cleanup_coverage"` — **注意**：穷尽查不到释放恰恰支持“退出未释放”，不能把它当成角色缺失！）。
     - `"ownership"`：同时接受 `event:acquire`、`event:allocation`、`event:fd_open`、`event:realloc_assign`、`ownership_transition`、`ownership_transfer`、以及 `resource_identity` + source/sink 完整切片。
     - `"release"`：同时接受 `event:release`、`event:free`、`event:deallocate`、`event:destroy`、`cleanup_coverage`、`cleanup_path`。
     - `"synchronization"`：接受 `lockset`、`happens_before`、`event:lock`、`event:unlock`，**以及**针对无锁竞态的 `lockset`/`happens_before` 穷尽缺失收据或 V3 已登记的同步事实。
     - `"access"`：接受 `event:shared_state_access`、`shared_state_access`、`access`、以及 `concurrency` 规则具备明确 `source` 或 `sink` 访问点的切片（同时若仍需角色，把相关事实加入 V3 词表）。
     - `"contract"`：接受 `contract_precondition`、`contract_postcondition`、`caller_responsibility`、`caller_contract`、`contract`。
     - `"state"`：对于 `protocol` / `state_transition` / `retained_slot`，直接从候选已有事实（如 `event:*` 状态事件、完整 `source`+`sink`+`path` 或 `caller_contract`/`source_sink_reachability`）满足，或从对应 profile 的 `required_roles` 中移除无生产者的幽灵 `"state"` 角色。
  2. **增加不变量单元测试**：遍历 `PROFILES` 中每一个 profile，验证仅靠现有检测器 + provider/V3 可产出的标准事实即可满足全部 `required_roles`，以后绝不允许再出现“全仓无生产者”的角色要求。
- **验收标准**：
  - `protocol`、`state_transition`、`resource_lifecycle`（真实泄漏）、`concurrency`（真实无锁竞态）、`temporal_memory`（真实 UAF/Double-Free）、`unchecked_result` 各有至少 1 个正例通过 `replay_positive_claim` 晋级 `confirmed`，且无真实证据/缺事实的反例仍被拦截。

---

### OD-04：隐藏正向事实清单 `_RULE_POSITIVE_FACT_REQUIREMENTS` 与 12 函数 C 正则墙 `has_external_input_call`

- **源码位置**：
  - `zscope/core/validation/claims.py:54-67, 351-369`
  - `zscope/tools/source_access.py:134-156`
  - `zscope/agents/validator_agent/investigation.py:195-204, 387, 522-525, 574-591, 801-808`
- **现状与危害**：
  1. `_RULE_POSITIVE_FACT_REQUIREMENTS` 硬编码要求 4 条默认启用的规则具备 6 个特殊字符串 `fact_kind`（如 `uninitialized_on_reachable_path`、`unheld_lock_at_reported_unlock`、`overflow_value_reachable`+`overflow_reaches_security_sink`、`runtime_bound_controllable`+`safe_upper_bound_absent`）。但没有内置 provider 产出它们，Prompt 反而声明 `"Fact kinds are a vocabulary, not a checklist"`，`fast` 模式与 `v2b` 根本没机会注册它们；且 `unheld_lock_at_reported_unlock` 在 `investigation.py:574-591` 遇到行范围 `foo.c:42-45` 或模型只读了 caller 没重读当前函数时直接拒绝登记。
  2. `claims.py:352-361` 对 `CWE-770`/`CWE-789`/`excessive_allocation`/`clang_cfg_external_size_allocation_without_limit` 强制要求引用的 `source_controllability` 带有 `external_source_observed is True`，而该字段仅在 `read_code` 源码命中 `source_access.py:134-156` 中 12 个裸 POSIX C 函数名正则时才为真——直接否决 `main(argc, argv)`、公开库 API 入口参数（与 `AGENT.md:57-62` 冲突）、`SSL_read`/`BIO_read`/`obj->read()`/`std::getline()`/`check(read(...))`、所有 Java 规则及全部 `fast` 模式扫描。
- **怎么改**：
  1. **移除隐藏清单错配**：要么彻底移除 `_RULE_POSITIVE_FACT_REQUIREMENTS` 中未纳入标准 `ValidationObligationProfile.required_fact_kinds` 的私有字符串，统一用标准 `fact_kind`（如 `value_range`、`guard_dominance`、`source_sink_reachability`、`lockset`、`source_controllability`）完成重放；若某规则确需专用事实，必须将其写入对应 `ValidationObligationProfile`、提供确定性 provider 或在 Prompt 中显式告知模型必须登记它，且在 `investigation.py:574-591` 中正确解析行范围（`42-45`）并允许复用 `evidence_slice["code"]` 中已提供的当前函数代码。
  2. **废除 12 函数硬编码正则墙**：删除 `claims.py:352-361` 对 `has_external_input_call()` 12 函数正则的硬拦截。外部可控性应基于：(a) 扫描入口/公开 API 形参或已注册回调参数；(b) 配置/内置 `recv_sources` 或项目语义中的外部输入契约；(c) V3 已引用的 `source_controllability` 事实（配合 `guard_dominance` 缺失）。保留“明确证明为常量/受限内部值时不确认”的逻辑，但绝不靠 12 个 libc 名字的文本正则一刀切封杀真实入口。
- **验收标准**：
  - 公开函数 `void *alloc_pkt(size_t wire_len) { return malloc(wire_len); }`、`SSL_read`/封装输入读取的长度分配、以及上述 4 条 `clang_cfg_*` 规则在模型按标准证据完成验证后均可正常 `confirmed`；同时常量大小分配或带明确上限校验的分配仍被拒绝或保留 review。

---

### OD-05：`evidence_ref_catalog` 空 `summary` 毒丸、128 条截断与 `validator_decision_critical_omissions` 永不清零

- **源码位置**：
  - `zscope/core/validation/evidence.py:1051-1138`
  - `zscope/core/validation/claims.py:214-230, 325-327, 420-421`
  - `zscope/core/validation/runner.py:2510-2523, 3440-3520, 4249-4256`
- **现状与危害**：
  1. **空 `summary` 毒丸**：`evidence.py:1098-1099`（`pack["evidence_refs"]` → `"candidate_evidence"`）和 `1118-1119`（`delta["evidence_refs"]` → `"evidence_delta"`）把 `summary=""` 写入 `evidence_ref_catalog` 并暴露给模型的 `enum`；一旦模型引用，立刻触发 `claims.py:222-223` 的 `unreadable_evidence_ref:{ref}` 导致整个 `verified` 裁决作废。
  2. **128 条上限挤掉关键事实**：`evidence.py:1055` 在 `len(catalog) >= 128` 时静默丢弃后续条目，且把无界的 `pack["evidence_refs"]` 排在 V2 `evidence_delta_fact` 和 `project_knowledge` 之前，导致模型引用最新补证事实时报未知 ref 解析失败。
  3. **`validator_decision_critical_omissions` 永不清零**：函数 >12k token、证据 >8 条或单条字符串 >1200 字即写入 `validator_decision_critical_omissions`。虽然 `runner.py:2514-2518` 在 `v3_evidence_closure.complete == True` 时放行了 `verified`，但 `raw_issue["validator_decision_critical_omissions"]` 从未清除，导致 `claims.py:325-327`（及 `420-421`）依然永久阻断确认与语义反驳。
- **怎么改**：
  1. 在 `evidence.py:1053-1138` 中：
     - 为 `candidate_evidence` 和 `evidence_delta` 填充真实非空 `summary`（或若本身无独立内容且非决策事实，则**绝不放入暴露给模型的 `evidence_ref_catalog` / `enum`**，从根源消除毒丸）；
     - 调整注册优先级：先注册 `decision_facts.facts`/`edges`、`evidence_delta.facts`、`deterministic_proofs`、`location`、`positive`/`negative`、`project_knowledge`，最后再放剩余低优先级 `pack["evidence_refs"]`，并适当放宽上限或按优先级截断，保证 V2/V3 关键事实永不被挤出。
  2. 在 `claims.py:325-327, 420-421`（以及 `runner.py:_apply_v3_investigation_facts`）中：当 `v3_evidence_closure.get("complete") is True`（模型已通过 `read_code`/工具补齐证据并闭合义务）时，豁免/清理已由 V3 补齐的 `validator_decision_critical_omissions`（特别是 `code.function_context` 等上下文裁剪项）；此外，不要因单条人类可读描述超过 1200 字符被截断尾字就把整个候选永久标成“缺失决定性证据”。
- **验收标准**：
  - 构造模型引用 `pack["evidence_refs"]` 与 `evidence_delta` 的用例，确认不再误报 `unreadable_evidence_ref`；
  - 构造 >12k token 大函数经 V3 `read_code` 补齐并闭合证据的用例，确认能成功进入 `confirmed`。

---

### OD-06：`instance_semantics.py` 整批封杀标准 C/POSIX API，且“漏释放的 TU 反删泄漏配对”

- **源码位置**：
  - `zscope/semantics/instance_semantics.py:183-212, 726-1037, 1268-1277, 1669-1676`
  - `zscope/semantics/c_linux_catalog.py:33-275`
- **现状与危害**：
  1. **常见编译参数一票否决整 TU**：`-include`、`-imacros`、`-Wp,-MD`、`@response_file`、`--sysroot`/`-isysroot`、`-Xclang`、`-B`、单个失效 `-I` 路径、环境变量 `INCLUDE`/`SDKROOT` 均置 `has_response_file=True`，导致整 TU 所有标准 API 返回 `ORIGIN_UNVERIFIABLE_COMMAND` 全部失效。
  2. **`-D_FORTIFY_SOURCE=2` 封杀 glibc 函数**：`instance_semantics.py:1010`（及 `adapters.py:169`、`native_memory.py:29`）只要 `has_definition is True` 就判为 `ORIGIN_PROJECT_DEFINED`，把 `/usr/include/bits/*_fortified.h` 里的系统内联封装 `memcpy/strcpy/sprintf/snprintf/read/open` 全部拉黑。
  3. **`-I/usr/include` 封杀全部系统头文件**：`instance_semantics.py:1033-1034` 将显式 `-I/usr/include` 判为用户覆盖目录。
  4. **未调用释放函数反手删除 `(acquire, release)` 配对**：`instance_semantics.py:1000-1001, 1274` 把 TU 中未调用的标准 API（如 `free`/`fclose`/`pthread_mutex_unlock`）判为 `ORIGIN_NO_RECEIPT` 并加入 `shadowed_symbols`；随后第 1673 行 `if pair.acquire.name in shadowed or pair.release.name in shadowed: continue` 直接把配对删掉——**越是忘了释放的泄漏代码，越会触发自删配对！**
  5. **仅限 Linux x86_64/aarch64 64位 glibc 纯 C**：非 root `/usr/include`、symlink（Nix/Conda/容器）、musl、32 位、C++ `std::*` 及重载函数（USR 非 `c:@F@name`）、aarch64 `va_list` 签名差异全部被拒绝。
- **怎么改**：
  1. **立刻修复 `ORIGIN_NO_RECEIPT` 误杀配对**：`ORIGIN_NO_RECEIPT` 仅表示“本 TU 未观测到对该符号的调用”，**绝不等于“该符号被用户重定义/shadow”**。`shadowed_symbols` 只能包含真正被项目自定义实现覆盖的符号（`ORIGIN_PROJECT_DEFINED` / `ORIGIN_NON_SYSTEM_RECEIPT` / `ORIGIN_USER_INCLUDE_DECLARATION`）。未在本 TU 调用的内置配对伙伴不得导致 `(acquire, release)` 被移除。
  2. **支持 `_FORTIFY_SOURCE` 系统内联函数**：当 `is_system_header is True` 且声明/定义文件位于系统头目录（或非项目根目录下的系统 sysroot/include）时，即使 `has_definition is True`（glibc fortified inline 或 C++ 标准库 inline），也应视为系统库实现，而不是 `ORIGIN_PROJECT_DEFINED`（同步修复 `adapters.py:169` 和 `native_memory.py:29`）。
  3. **取消对常规构建标志的一票否决**：
     - 放行 `-Wp,-MD`/`-Wp,-MMD`/`-Wp,-D*`（依赖文件与宏参数）、`@response_file`（展开读取而不是直接报错）、`-include`/`--sysroot`/`-isysroot`/`-Xclang`/`-B` 等常见构建参数；
     - 忽略单个不存在的 `-I` 路径（记为 warning/gap，而非直接 `unverifiable=True`）；
     - 过滤 `-I/usr/include` 等已知系统头目录，不把它们加入用户 `include_roots`；
     - 不要因环境变量存在 `SDKROOT`/`INCLUDE` 就一票否决。
  4. **解除宿主/glibc/纯 C 硬锁**：
     - 只要 Clang 原生事实已标明 `is_system_header is True` 且符号不在 `project_root` 内定义，就应信任其标准库归属，不再硬锁 `st_uid == 0`、非 symlink、`glibc`、`64-bit`、`/usr/include/features.h`；
     - 支持 C++ 标准库命名空间与重载 USR（如 `std::malloc`/`std::free`/`std::memcpy`/`c:@N@std@F@...` 或按规范化非限定名 + `is_system_header` 校验），不再要求 `usr == "c:@F@" + name` 和逐字符单一 ABI 签名完全一致。
- **验收标准**：
  - 构造以下 5 类真实 C/C++ 测试场景，确认标准 API 均正常授权且核心规则正常出候选：(1) 仅调用 `malloc` 未调用 `free` 的泄漏 TU；(2) 带 `-O2 -D_FORTIFY_SOURCE=2 -Wp,-MD,foo.d -include config.h` 编译的 TU；(3) 带 `-I/usr/include` 和一个不存在的 `-I/nonexistent` 的 TU；(4) 使用 `std::malloc`/`std::memcpy` 的 C++ TU；(5) 反例：用户在项目内自定义了同名 `void *malloc(size_t) { ... }` 时，仍能正确识别为 `ORIGIN_PROJECT_DEFINED` 并加以区分。

---

### OD-07：`restrict_to_semantics=True` 下数学上 100% 死亡的内置规则（角色错配与目录缺失）

- **源码位置**：
  - `zscope/core/candidates/adapters.py:169-182`
  - `zscope/semantics/standard_api.py:162, 365-384`
  - `zscope/core/candidates/cpp_domains/resource_lifecycle.py:308`
  - `zscope/core/candidates/cpp_domains/concurrency_shared_state.py:3100`
  - `zscope/core/candidates/cpp_domains/memory_bounds_integer.py:1499, 1607`
  - `zscope/core/candidates/regex.py:194-272`
- **现状与危害**：
  1. `adapters.py:170-182` 在 `restrict_to_semantics=True` 下检查 `"standard_operation" in roles`，但 `standard_api.py` 给 `strcpy`/`strcat` 配的是 `"copy"`、给 `sprintf`/`snprintf` 配的是 `"format_sink"`、且未收录 `gets` → **`clang_ast_unbounded_copy_sink` 100% 死亡，`clang_ast_copy_size_relation` 对 `snprintf` 100% 死亡**。
  2. `resource_lifecycle.py:308` 与 `concurrency_shared_state.py:3100` 检查 `_semantic_call_allowed("munmap", "io_release")`，但 `standard_api.py:162` 只给 `munmap` 配了 `"deallocator"` → **两条 `munmap` 规则 100% 死亡**。
  3. `memory_bounds_integer.py:1499,1607` 要求 `waitpid` 具有 `"standard_operation"`，且 `regex.py:194-272` 把 `waitpid`/`access`/`faccessat`/`fstatat`/`chmod`/`fchmod`/`fcntl`/`ioctl`/`poll`/`select`/`gets`/`sscanf`/`tmpfile`/`strlcpy`/`va_start`/`ftok`/`be16toh`/`be32toh`/`be64toh`/`bswap`/`ARRAY_SIZE`/`kmalloc`/`kfree`/`kzalloc` 等 26+ API 列入受限名单但它们不在 `standard_api.py` 中 → **全部被替换成 `(?!)` 永远不命中**。
- **怎么改**：
  1. 修复 `adapters.py:169-182`：
     - `strcpy`/`strcat` 检查 `system or "copy" in roles`；
     - `sprintf`/`snprintf` 检查 `system or "format_sink" in roles`；
     - `gets` 收录进 `standard_api.py`（或按 `is_system_header` 且未被项目重定义放行）。
  2. 修复 `munmap` 角色：在 `resource_lifecycle.py:308` 与 `concurrency_shared_state.py:3100` 接受 `("io_release", "deallocator")`（或在 `standard_api.py` 中同步赋予 `munmap` 对应角色）。
  3. 审计并对齐 `regex.py:_builtin_pattern_roles()` 与 `standard_api.py`：
     - 所有标准 POSIX/C 库函数（`waitpid`/`access`/`faccessat`/`fstatat`/`chmod`/`fchmod`/`fcntl`/`ioctl`/`poll`/`select`/`gets`/`sscanf`/`tmpfile`/`strlcpy`/`va_start`/`ftok`/`be16toh`/`be32toh`/`be64toh`/`bswap`）补齐到 `standard_api.py`；
     - 宏/内核/通用辅助符号（`ARRAY_SIZE`/`min`/`MIN`/`IS_ERR`/`kmalloc`/`kfree`/`kzalloc` 等）不要放进“无系统头收据就改写成 `(?!)`”的强制否决名单，仅在明确被项目 shadow 为无害自定义函数时排除。
  4. 新增一致性单测：断言 `_builtin_pattern_roles()` 中每一个被强约束的符号都能在默认 `standard_api` + 理想构建下通过 `_semantic_call_allowed` 检查，杜绝“放进限制表却不在白名单里”的死规则。
- **验收标准**：
  - 在 `restrict_to_semantics=True` 的真实 Clang 扫描下，`strcpy`/`sprintf`/`snprintf`/`munmap`/`waitpid`/`ftok`/`access` 对应正例全部稳定产出候选。

---

### OD-08：fast-static SVF `path_kind` 拼写打崩整构建批次 + `_remove_covered_lifetime_fallbacks` 误杀兜底 + `native_memory` 任意 use 即逃逸

- **源码位置**：
  - `zscope/orchestration/parallel_analyzer.py:4865-4871, 4967-4977`
  - `zscope/core/analysis/analyzer.py:4722-4744`
  - `zscope/core/candidates/clang_ast_cfg.py:228-338`
  - `zscope/core/candidates/cpp_domains/native_memory.py:410-446, 771-913`
- **现状与危害**：
  1. **SVF 报出即崩溃**：`parallel_analyzer.py:4869` 传入 `path_kind="fast_project_backend_static"`，但 `analyzer.py:4722` 只认 `path_kind == "backend_signal"`，导致所有 SVF 候选进入确定性规则校验并抛出 `RuleCatalogError`，进而**中止整个 `build_context_id` 的 fast-static 扫描并丢弃该构建全部候选**。
  2. **原生引擎没报却删掉源码兜底**：`clang_ast_cfg.py:228-338` 中 `_remove_covered_lifetime_fallbacks` 只对 `acquire_without_release_on_exit` 检查 `leak_pairs`；对其余 4 条规则（UAF、double-free、null-deref、out-param）只要 AST 出现过该变量就无条件 `return True` 删掉源码候选——例如 `char *p = malloc(n); strcpy(p, src);` 被原生覆盖逻辑删掉了源码 null-deref 候选，而 `native_memory.py:410-414` 只认 `memcpy/memmove/memset` 根本没产出候选，最终 0 召回！
  3. **任意 use 即判逃逸**：`native_memory.py:894-895` 写成 `for use in event.get("uses", ()): escaped.add(use.get("usr", ""))`，对指针做任何读写（`*p = 0;`、`p[0] = 1;`、`memcpy(p, src, n);`）都会把 `p` 标成逃逸，导致 `exit_leak`/`double_release`/`family_mismatch` 几乎失效。
- **怎么改**：
  1. 修复 `parallel_analyzer.py:4869`（传 `path_kind="backend_signal"`）并在 `analyzer.py:4722` 支持后端信号 path_kind 集合或按 `issue.get("candidate_kind") == "backend_signal"` 判断，避免拼写脆弱性；同时在 `adapters.py:627-639` 补上 `"clang_native_fact"` 并允许基于相同 `(file, line, defect_family, build_context_id)` 合并 Clang 与 SVF 候选。
  2. 修复 `_remove_covered_lifetime_fallbacks`（`clang_ast_cfg.py:306-338`）：对所有 5 条受管规则，**只有在原生引擎确实针对同一 `(subject_usr, origin_offset, sink_offset)`（或相同规则+同一对象+同一行）实际产出了 `native_memory_candidate` 时，才移除重复的源码兜底候选**；原生未产出候选时一律保留源码兜底。
  3. 修复 `native_memory.py:886-913` 的逃逸判定：普通解引用读/写、`memcpy`/`memmove`/`memset`/`strcpy` 目标写入等**非逃逸使用**不得加入 `escaped`；仅当指针值本身作为返回值 `return p`、存入外部/堆/全局对象/输出参数（`*out = p`、`ctx->buf = p`）、或作为实参传给未知外部函数（且非纯只读/标准库拷贝函数）时才标记 `escaped`；并放宽 `lifetime_uses`（补齐 `strcpy`/`strcat`/`sprintf`/`read`/`write` 等常见解引用接口）和 Yoda/复合空指针检查处理。
- **验收标准**：
  - fast-static 启用 SVF 且返回缺陷时，不再抛出 `RuleCatalogError`，该构建其余候选与 SVF 候选均完整保留；
  - `char *p = malloc(n); strcpy(p, src);`、`char *p = malloc(n); p[0] = 1; return 0;`、`char *p = malloc(n); p[0] = 1; free(p); free(p);` 均稳定产出对应候选。

---

## 3. Batch 2（P1）：修复候选漏报、未检查返回值与引擎跳过

### OD-09：未检查返回值的 `close`/`munmap`/`pthread_mutex_lock/unlock` 判为 `"unknown"` 破坏检测

- **源码位置**：
  - `zscope/semantics/standard_api.py:119-128, 162, 171, 179, 185, 187-195`
  - `zscope/core/candidates/cpp_domains/resource_lifecycle.py:2318-2335`
  - `zscope/core/candidates/cpp_domains/typed_resources.py:167-176`
  - `zscope/core/candidates/cpp_domains/concurrency_shared_state.py:1853-1915`
- **现状与危害**：
  - `close`、`munmap`、`dlclose`、`iconv_close`、`shmdt`、`pthread_mutex_lock`、`pthread_mutex_unlock` 声明了 `return == 0` 才生效；常规 C 代码直接调用 `close(fd);`、`pthread_mutex_lock(&mu);`、`pthread_mutex_unlock(&mu);` 不接收返回值时，契约返回 `"unknown"`，导致 double-close、use-after-close、unlock-without-lock 失效，且 `return_with_lock_held` 在锁与解锁都未检查返回值时被静默跳过。
- **怎么改**：
  1. 区分“返回值被显式检查且走失败分支（确定 `does_not_apply`）”与“返回值被忽略的常规无条件调用（在静态缺陷发现语义下应按正常生效处理，即 `applies` 或由调用点视为生效）”。
  2. 对 `close`/`munmap`/`dlclose`/`shmdt`：按 POSIX 语义（Linux `close()` 即便返回 `EINTR`/`EIO` 描述符也已关闭，不得重复 close）以及默认消费语义，无条件调用即记录为已释放。
  3. 对 `pthread_mutex_lock`/`pthread_mutex_unlock`：未捕获返回值时，解锁无对应加锁必须触发 `unlock_without_matching_lock`；加锁后在未解锁分支 `return` 必须触发 `return_with_lock_held`；只有明确写了 `if (pthread_mutex_lock(&mu) != 0) return;` 的失败分支才视为未持锁。
- **验收标准**：
  - `close(fd); close(fd);`、`close(fd); read(fd, buf, 1);`、`pthread_mutex_unlock(&mu);`（无锁）、`pthread_mutex_lock(&mu); if (err) return -1; pthread_mutex_unlock(&mu);` 全部正常命中；
  - 反例：`if (pthread_mutex_lock(&mu) != 0) return -1;` 不误报 `return_with_lock_held`。

---

### OD-10：`analyzer.py` 在 `clang`/`unified` 下跳过 40 条已启用 `cpp_regex` 规则 & `realloc` 源码兜底永久失效

- **源码位置**：
  - `zscope/core/analysis/analyzer.py:2086-2128`
  - `zscope/core/candidates/cpp_domains/resource_lifecycle.py:2083-2088, 2154`
- **现状与危害**：
  1. `analyzer.py:2086` 用 `elif profile == "regex":` 隔离了 `RegexCandidateGenerator`，导致 `balanced`/`deep`/单入口扫描在 `clang`/`unified` 配置下完全跳过 40 条已在 `EffectiveRuleSet` 中显示为 `enabled` 的 `cpp_regex` 规则。
  2. `resource_lifecycle.py:2154` 写死 `if not self.program_facts_provider and api in self._reallocator_names:`，生产环境永远存在 `program_facts_provider`，导致源码级 `realloc` 丢原指针规则在原生未覆盖结构体成员（`ctx->buf = realloc(ctx->buf, n)`）或强转（`p = (char *)realloc(p, n)`）时永久失效。
- **怎么改**：
  1. 在 `analyzer.py:2086-2128` 中与 `parallel_analyzer.py:4541-4565` 对齐：当 `language != "java"` 且 `profile in {"regex", "clang", "unified"}` 时，均运行 `RegexCandidateGenerator`（仍受 `rule_policy` 和去重治理）。
  2. 修复 `resource_lifecycle.py:2154`：移除 `not self.program_facts_provider` 禁令；改为仅在原生 `_native_realloc_overwrites()` 已覆盖该 `(var, line)`（依赖 `emitted_realloc` 去重）时跳过源码重复发射，并在原生解析中支持成员表达式与显式类型转换。
- **验收标准**：
  - `clang`/`unified` 下 `Analyzer` 单入口扫描能稳定触发 `cpp_regex` 规则；
  - `ctx->buf = (char *)realloc(ctx->buf, n);` 在提供 `program_facts_provider` 时仍稳定产出 `clang_cfg_realloc_lost_original`。

---

### OD-11：`#ifdef` 剥离构建身份、C++ 花括号初始化截断函数体、局部不完整 `program_facts` 跳过全引擎

- **源码位置**：
  - `zscope/semantics/build_scope.py:116-125, 138-154`
  - `zscope/core/candidates/function_facts.py:54-103`
  - `zscope/orchestration/parallel_analyzer.py:4262-4298`
- **现状与危害**：
  1. `build_scope.py:152` 只要函数源码里出现任何 `#if`/`#ifdef`/`#ifndef`/`#elif`/`#else`/`#endif`（真实 C/C++ 代码极为普遍），`source_scope_problem()` 即返回 `"unexpanded_conditional_source"`，导致 `bind_candidate_build_scope()` 剥离候选的 `build_context_id`（后续验证直接失败），并中止合约编译、wrapper 推导与路径分析。
  2. `function_facts.py:54-103` 查找首个 `{` 来定位函数体，遇到 C++ 构造函数成员初始化列表（`Foo() : x{1} { ... }`）或默认参数花括号（`void f(Opts o = {}) { ... }`）会把 `{1}`/`{}` 当成整个函数体。
  3. `parallel_analyzer.py:4262-4298` 当某个函数的 `program_facts.get("complete") is not True` 时直接 `continue`，连只需要源码文本的 `RegexCandidateGenerator` 和扩展规则也一并跳过。
- **怎么改**：
  1. `bind_candidate_build_scope()` 应尊重当前 Clang 编译实例已提供的 `facts["build_context_id"]`，**不再因为函数体内存在 `#ifdef` 就剥离 `build_context_id`**；`unexpanded_conditional_source` 只能作为只读提示/覆盖缺口或仅限要求“全分支无条件编译证明”的特定确定性 proof 检查器使用，不能用来封杀常规候选绑定与分析。
  2. 修复 `function_facts.py:54-103`：优先使用索引器/Clang 提供的函数精确行/偏移范围，或正确跳过函数签名括号 `(...)` 与 C++ 构造函数 `:` 初始化列表中的嵌套 `{...}` 后再匹配函数体开大括号 `{`。
  3. 修改 `parallel_analyzer.py:4262-4298`：当 `program_facts` 不完整时，记录覆盖缺口并跳过强依赖完整原生 CFG 的检查器，但**继续运行 `RegexCandidateGenerator`、源码级 `ClangAstCfgCandidateGenerator` 和扩展规则**，绝不整函数直接 `continue`。
- **验收标准**：
  - 含 `#ifdef DEBUG` 的 C 函数能正常保留 `build_context_id` 并产出可确认候选；
  - `Foo::Foo() : x{1} { int *p = new int; delete p; delete p; }` 能完整提取函数体并命中 double-free；
  - `program_facts["complete"] == False` 的函数仍能运行 regex/源码级规则。

---

### OD-12：`current_function_facts` 回调签名不匹配导致 `LifecyclePaths` 静默失效、`AsyncLifecyclePaths` 崩溃

- **源码位置**：
  - `zscope/orchestration/parallel_analyzer.py:4519-4526`
  - `zscope/core/candidates/cpp_domains/lifecycle_paths.py:306`
  - `zscope/core/candidates/cpp_domains/async_paths.py:591, 1167`
- **现状与危害**：
  - `parallel_analyzer.py:4519` 传入的 `current_function_facts(name, path="")` 不接受 `build_context_id` 关键字参数，也没有绑定 `linked_targets` 属性。
  - `lifecycle_paths.py:306` 传 `build_context_id=build` 触发 `TypeError` 并被吞为 `Unclosed("exact_callee_facts_unavailable")`，导致所有跨函数生命周期路径分析静默失效；`async_paths.py:591,1167` 未捕获 `TypeError`，直接把整个构建上下文打崩。
- **怎么改**：
  1. 统一 `program_facts_provider` 协议签名，使 `current_function_facts(name, file_path="", *, build_context_id="")` 正确接受 `build_context_id`，并在按 USR / `(file, name)` 查找时均能命中当前构建及已链接成员的事实摘要。
  2. 在 `lifecycle_paths.py:143,194` 中，单条分支遇到 `Unclosed` 时仅中止该分支并记录 gap，**不要清空其他已完整闭合分支产生的合法 `self.observations`**。
- **验收标准**：
  - 跨函数生命周期与 `pthread_create` 回调在 fast-static 路径下不再触发 `TypeError`，且单分支未闭合时不抹除同函数其他闭合分支的缺陷观察。

---

### OD-13：`native_wrappers.py` 拒绝真实包装器并反删源码契约 + 5 个协议检查器全文 token 相等

- **源码位置**：
  - `zscope/semantics/native_wrappers.py:117-130, 259-267, 439-443, 1091-1096`
  - `zscope/semantics/contract_compiler.py:919-942, 1372-1381, 1434-1447`
  - `zscope/semantics/{single_slot_pool,handle_protocols,refcount_protocols,retention_protocols,pool_protocols}.py`
- **现状与危害**：
  1. `native_wrappers.py` 只认 `.c`（拒绝 `.h` `static inline` 和 `.cpp`）、拒绝任何初始化结构体字段的分配器（`o->x = x` 报 `unresolved_store_identity`）、拒绝所有锁/IO 包装器、拒绝 `<32` 位整数/无符号返回值/日志辅助调用。
  2. 更糟的是：`contract_compiler.py:924-932` 一旦看到 `native["attempted"] == True` 但推导失败，就**把 `_derive_source_contracts` 已经推导出的 `allocator`/`deallocator` 契约全部删除**，导致连普通 `my_alloc`/`my_free` 包装器都无法生效。
  3. `contract_compiler.py:1372-1381` 检查 `parameters[idx] + member_path` 必须是源码原样 token 子串（对 `void *arg; Obj *o = arg; free(o->buf);` 必败）；`1434-1447` 用 `re.findall(r"\d+", lines)` 校验行号，把 `"line 125 (arg0)"` 中的 `0` 当行号导致越界拒收。
  4. 5 个协议检查器要求函数体 token 逐字等于 3~6 行合成模板（连 `INT_MAX` 写成宏、加一句空指针判断或日志就全失败）。
- **怎么改**：
  1. 解除 `contract_compiler.py:924-932` 的破坏性删除逻辑：`NativeWrapper` 失败应回退保留已通过结构校验的源码/语义契约（可标记 `verification_tier="source_verified"`），绝不因原生子集不支持就把有效契约删掉。
  2. 放宽 `native_wrappers.py`：允许 `.h`/`.cpp`、允许对本函数新分配的局部对象做字段初始化（`local_alloc->field = ...`）、允许标准 IO/FD/锁包装器与无副作用日志调用。
  3. 修复 `contract_compiler.py:1372-1381`（允许通过局部类型强转别名访问成员）与 `1434-1447`（解析显式行号范围而非抓取任意数字）。
  4. 5 个协议检查器改为基于语义结构（关键字段读写/返回/释放动作）匹配，允许空指针守卫、宏常量（如 `INT_MAX`）、日志、`.h`/`.cpp` 和局部辅助语句，去掉“整函数体 token 字符串精确相等”。
- **验收标准**：
  - `Obj *obj_new(int x) { Obj *o = malloc(sizeof *o); if (o) o->x = x; return o; }`、`static inline` 头文件包装器、以及通过 `void *arg` 强转释放成员的 wrapper 均可正常生成可执行契约。

---

### OD-14：Python Provider 丢失字段崩溃 + 扩展候选缺验证字段 + `java_rules.py` 过拟合与 IDOR 误抑制

- **源码位置**：
  - `zscope/rules/extensions.py:123-147, 499-515, 702-707`
  - `zscope/core/analysis/analyzer.py:2160-2201`
  - `zscope/core/candidates/java_rules.py:814, 831, 1555-1800`
- **现状与危害**：
  1. `extensions.py:499-515`（`load_providers`）重建 `external_descriptor` 时漏传 `default_enabled` 和 `additional_cwes`，任何 Python Provider 声明 `status="experimental"` 都会被重置为 `default_enabled=True` 并在预检阶段直接崩溃。
  2. `extensions.py:123-147`（`Candidate.to_issue()`）未填充 `source`/`sink`，且 `analyzer.py:2160-2201` 未对扩展候选调用 `bind_candidate_build_scope()`，导致扩展规则在 `fast` 模式报 `source_or_sink_missing`、在 scoped 模式报 `candidate_build_missing`。
  3. `extensions.py:702-707` 的 YAML rule pack 强制要求填写 `guards`/`evidence` 且拒绝 `title`/`summary`/`status`/`default_enabled`/`additional_cwes`。
  4. `java_rules.py` 多条规则把 benchmark 变量名硬编码进检测条件（如 `chain.doFilter` 漏掉 Spring 常见的 `filterChain.doFilter`；`java_template_utext_xss` 硬编码 `"payload" in context`）；且 `java_missing_object_authorization`（1578 行）只要查询行里出现 `owner`/`tenant` 和 ≥2 个参数就抑制告警，把 `findByTenantAndId(req.getTenantId(), req.getOrderId())` 这类真实 IDOR 直接漏掉。
- **怎么改**：
  1. `extensions.py:500-515` 透传 `default_enabled=forced.default_enabled` 与 `additional_cwes=forced.additional_cwes`；`Candidate.to_issue()` 默认从 `evidence`/`match` 或 `location`/`snippet` 填充 `source`/`sink`；`analyzer.py:2160-2201` 对扩展候选补齐 `bind_candidate_build_scope()`；YAML pack 允许 `guards`/`evidence` 缺省为空列表并兼容标准元数据键。
  2. 清理 `java_rules.py` 中写死 `"payload"`/`"chain.dofilter"` 等 benchmark 变量名的条件，改为按 AST/API 形态匹配（如任意 `*.doFilter(`、`th:utext` 任意非字面量表达式）；对 IDOR 守卫检查，区分来自会话/安全上下文的主体（`SecurityContext`/`Principal`/`Authentication`/`session`）与来自请求参数（`req.get*`/`@RequestParam`/`@PathVariable`）的伪租户 ID。
- **验收标准**：
  - 注册一个 `experimental` Python Provider 规则与一个最小 YAML rule pack 规则，预检不崩溃且能走通候选生成 → Validator → `confirmed`；
  - Spring `filterChain.doFilter`、非 `payload` 变量名的 `th:utext`、以及请求参数传 `tenantId` 的 IDOR 正例全部命中。

---

## 4. Batch 3（P1）：打通 Validator V3 调查闭环、复用机制与源码读取

### OD-15：V3 强制终局剥离事实登记工具死锁 + Review 模式必败 + `v2b_adjudication` 空枚举

- **源码位置**：
  - `zscope/agents/validator_agent/investigation.py:180-204, 664-673, 836-860, 972-989`
  - `zscope/framework/llm_client.py:2703-2797, 2944-3000`
  - `zscope/core/validation/runner.py:3226-3249, 3353-3466`
  - `zscope/core/validation/claims.py:214-218, 371-374`
- **现状与危害**：
  1. **终局工具死锁**：连续 2 轮无新 atom 触发 `no_new_evidence_fact_stop`（或达到 `max_iterations`）后，`llm_client.py` 把工具列表裁剪成**只剩 `emit_validator_result_v3`**，剥离了 `record_validator_investigation_fact`；而终局校验又拒绝直接引用 `TOOLFACT_*`，不引用 `FACT_V3_*` 又会导致 `v3_evidence_closure.complete = False`（`no_cited_tool_backed_fact`），模型被数学上死锁，只能降级成 `needs_review`。
  2. **Review 模式（`review_enabled=True`）100% 失败**：Review 模式明确让模型直接引用 `TOOLFACT_*`，`adjudicate_review()` 也放行了，但 `runner.py:3419-3427` 看到没有 `FACT_V3` 直接提前 `return`，没把 `TOOLFACT_*` 合并进 `validator_evidence_ref_catalog`，导致 `replay_positive_claim()` 必报 `unknown_evidence_ref` + `investigation_evidence_closure_incomplete`。
  3. **无缺失事实的 V3 复核强制要求凭空登记 `FACT_V3`**：候选本身 `missing_fact_kinds == []` 时，若模型通过 `read_code` 确认了输入事实并引用原有 `FACT_*` 返回 `verified`，仍会被 `no_cited_tool_backed_fact` 降级。
  4. **`v2b_adjudication` 空枚举**：`runner.py:3226-3249` 未传 `autonomous_validation=True`，对 `local_source_sink`/`local_path`/`local_source_centric` 等规则生成 `"fact_kind": {"enum": []}`，无法登记任何事实。
- **怎么改**：
  1. **解除终局死锁**：允许在终局提交时直接把已验证的 `TOOLFACT_*` 引用合法化，或允许 `emit_validator_result_v3`（与/或在最后 1 轮保留 `record_validator_investigation_fact`）完成事实绑定；同时当模型已读过相关源码（存在有效 `tool_fact_catalog`）且 `missing_fact_kinds == []` 时，允许引用当前输入 `FACT_*` + 已验证 `TOOLFACT_*` 直接闭合 `v3_evidence_closure`，不再强制必须多跑一轮 `record_validator_investigation_fact`。
  2. **修复 Review 模式目录合并**：在 `runner.py:3419-3466` 中，先将所有被引用的合法 `TOOLFACT_*`（经本次会话真实工具产出的记录）合并进 `validator_evidence_ref_catalog` 并计入 `v3_evidence_closure`，不再因 `accepted == []` 提前 `return` 丢弃 `TOOLFACT_*`。
  3. **修复 `v2b_adjudication`**：为其提供完整的 `SUPPORTED_FACT_KINDS` 词表（避免 `enum: []`）；并将 `no_new_evidence_fact_stop` 的阈值适当放宽且不把“合法的空结果查询（如 `get_callers` 返回 `[]`）”或“工具不支持查询”计入无效空转。
- **验收标准**：
  - 模拟 Review 模式直接引用 `TOOLFACT_*` 返回 `verified`、V3 在第 2 次空转后触发终局、以及 `v2b_adjudication` 跑 `local_path` 规则，均不再死锁或报 `unknown_evidence_ref`。

---

### OD-16：`balanced` 模式默认开启 4 项降级/误杀开关（含 M3' 词法 `free` 误杀）+ V1/V2 重复请求碰撞

- **源码位置**：
  - `zscope/core/validation/runner.py:575, 620-625, 2736-2845, 4166-4213, 4379-4390`
  - `zscope/core/validation/proofs.py:301-321, 361-380`
  - `zscope/core/validation/evidence_completion.py:168-171, 3939-3972, 4103-4111`
  - `zscope/core/validation/pipeline.py:716-748, 887-970, 1136-1256`
- **现状与危害**：
  1. **`_depth_scoped_flag` 的 `balanced` 悖论**：当配置未显式指定时，`runner.py:4379-4390` 仅在 `depth == "balanced"` 下把 4 个开关自动置 `True`（`deep` 反而关闭）：
     - `validation_checked_proofs=True` → 触发 `proofs.py:319-321,371-380` **屏蔽全部 30+ 确定性否决证明**（除非极窄的 `ReviewClaimChecker` 产出回执），同时关闭缓存与 `ConditionTable`，导致大量误报无法 reject 全部堆积在 `needs_review`；
     - `validation_obligation_infunction_release_guard=True` → 触发 `evidence_completion.py:3939-3972` 纯文本正则，只要函数体里**任意一行**写了 `free(p)`（如正常返回路径的释放），就把**错误路径内存泄漏**的 V0 确认证明一并取消；
     - `validation_uncertain_replay_review=True` → 哪怕重放调查把 `uncertain` 彻底查实变成 `verified`，也会被 `uncertain_confirm_hold` 硬按在 `needs_review`。
  2. **V1/V2 重复请求碰撞**：`runner.py:4166-4198` 在 V1 前就跑了一遍 `resolve_required_facts()` 写进 `evidence_completion_request_hashes`，却仍把同名 `fact_kind` 留给 V1 的 `allowed_missing_fact_kinds`；V1 一旦请求，V2 撞上 `duplicate_request` 直接中止并覆盖掉 V1 推理。
  3. **结构性否决过度拦截 + 分类修正硬锁 `needs_review`**：`pipeline.py:1195-1201` 只要模型否决推理里含 `"current"`/`"当前"`/`"目前"`/`"未证明"` 等常见词就把否决打回 `needs_review`；`pipeline.py:925` 只要模型把类别修正成更准确的真实漏洞（如 `alloc_free_mismatch` → `memory_leak`）就硬编码 `corrected_status = "needs_review"`。
- **怎么改**：
  1. 清理 `_depth_scoped_flag` 的 `balanced` 特权降级：
     - **移除 `validation_obligation_infunction_release_guard` 的纯文本 `free` 误杀**（仅当 CFG 支配性分析证明所有可达退出路径均释放时才取消泄漏证明，绝不看全文有无 `free` 字符串）；
     - **取消 `uncertain_confirm_hold` 对已通过完整 `replay_positive_claim` 的 `verified` 结果的拦截**；
     - **解除 `proofs.py:371-380` 因 `review_checked_proofs_enabled` 对全部非编译器否决证明的一刀切屏蔽**：仅对 `ReviewClaimChecker` 实际支持且已有反例证明缺陷的特定规则优先走编译器核验，其余规则保留既有完整确定性反证能力。
  2. 修复 V1/V2 碰撞：凡已在 pre-LLM 阶段穷尽执行过且无新信息的 `fact_kind`，从 V1 的 `allowed_missing_fact_kinds` 中剔除（明确告知 V1 这些 provider 已执行完毕），若仍需调查直接进入 V3 而不是空跑 V2 撞 `duplicate_request`。
  3. 收紧 `_should_downgrade_structural_rejection` 的正则（去掉 `"current"`/`"当前"`/`"目前"` 等泛用词，仅匹配明确的“仅因当前调用方未传外部输入而否决结构性缺陷”表述）；对于 `corrected_category`，若修正后类别在当前证据切片上能通过 `replay_positive_claim`（或重新进入一次定向复核），允许正常晋级 `confirmed`。
- **验收标准**：
  - 正常路径 `free(p)`、错误路径 `return -1` 漏释放的 C 函数在 `balanced` 模式下能正常确认；
  - V1 请求未闭合事实时不再出现 `duplicate_fact_request` 自杀。

---

### OD-17：`condition_tasks.py` 漏删随机 `read_receipt` 致复用 100% 失效 + 跨 TU `assumption_witness` 无解 + `FACT_LOCAL_*` 缺 `build_context_id`

- **源码位置**：
  - `zscope/core/validation/condition_tasks.py:54-69, 256-289`
  - `zscope/tools/read_code.py:217-240`
  - `zscope/core/validation/claims.py:251-289`
  - `zscope/agents/validator_agent/investigation.py:504-509, 527-561`
  - `zscope/core/validation/evidence_completion.py:668-684`
- **现状与危害**：
  1. **条件复用 100% 失效**：`read_code.py:230-239` 每次读取都生成随机 `secrets.token_hex(24)` 的 `read_receipt`，但 `condition_tasks.py:54-69`（`observation_view`）只 pop 了 `revision` 未 pop `read_receipt` 和 `build_context_id`，导致所有带 `read_code` 的计划重放对比永远不相等（误报 `"changed"`），模型再去读又撞上 `validator_v3_duplicate_tool_query`。
  2. **跨 TU 假设消除无解 & 跨 TU `FACT_V3` 被拒**：`read_code.py:226` 仅对当前 TU 的 `dependencies` 发 `read_receipt`（绝不包含另一 TU 的 `.c` 文件），且 `investigation.py:504-509` 只要 backing `TOOLFACT` 带了另一 TU 的 `build_context_id` 就以 `"fact evidence belongs to a different build"` 拒绝登记 `FACT_V3`；同时 `assumption_witness` 要求单行 verbatim SHA-256 哈希匹配且 Prompt 里从未说明必须填 `discharge_assumption`/`source_line`。
  3. **`FACT_LOCAL_*` 无法被 V3 引用**：`evidence_completion.py:668-684` 从未给 `FACT_LOCAL_*` 写入 `build_context_id`，导致 `validator_protocol.py:63-66` 将其排除出 `current_input_fact_records()`。
- **怎么改**：
  1. 在 `condition_tasks.py:observation_view()` 中同时剔除 `source["read_receipt"]` 与 `source["build_context_id"]`（保留实际 `code`、`location` 与覆盖信息）；并移除 `condition_tasks.py:263-266` 禁止 `summary` 出现 UID 的过严过滤（以及把 `recipe["input_queries"]` 收窄为该条件实际引用的 `evidence_queries`，避免超过 8 条全局上限就被全部丢弃）。
  2. 修复跨 TU `FACT_V3` 与 `assumption_witness`：
     - 允许 V3 引用来自同项目其他当前有效 TU 的只读源码观测（记录其来源 `build_context_id` 供审计，而不是当作“不同构建变体污染”直接拒绝；仅当同一源文件的**冲突编译宏变体**混用时才拦截）；
     - 若存在 `hierarchical_contract.hypothesis.assumptions`，在 `session.prompt()` 中显式列出待核验假设及所需参数，放宽 `source_line` 匹配为规范化空白后的多行/子串包含检查（而非单行逐字符哈希），并允许跨 TU 当前 `read_code` 观测消除跨 TU 假设。
  3. 在 `evidence_completion.py:_normalize_resolved_facts()` 中继承并写入 `issue_build_context_id(issue)`，确保 `FACT_LOCAL_*` 可在 V3 中正常引用。
- **验收标准**：
  - 同一代码上两次运行 V3，`read_code` 观测被准确识别为 `"unchanged"` 且 `CONDITION_R*` 复用命中；
  - 跨 TU 函数的 V3 事实登记与 `hierarchical_discovery` 假设消除均可正常通过。

---

### OD-18：V3 严格解析（DSML 恢复死代码、盲修 1 次、无 `strict: true` 回退、死配置）与 `semantic_modeler` 整快照丢弃

- **源码位置**：
  - `zscope/common/validator_protocol.py:295-377, 403-415, 589-623`
  - `zscope/agents/validator_agent/agent.py:246-326, 417-430, 473-476, 726-732`
  - `zscope/agents/validator_agent/output.py:47-76`
  - `zscope/core/validation/pipeline.py:188, 318, 864-885`
  - `zscope/agents/semantic_modeler/{agent.py,validation.py,schema.py}`
- **现状与危害**：
  1. `normalize_validator_provider_payload_v3` 仍在检查已被精简的 `set(value) == {"schema_version"}`，对紧凑 V3 schema 成为死代码。
  2. `bind_validator_decision` 要求 `set(value) == _DECISION_FIELDS`（多一个无害字段如 `confidence_score` 或省掉 `missing_fact_request: null` 即拒收）、`reasoning > 4000` 或单条证据 `> 1000` 字符即硬拒收而非安全截断、错误原因被折叠成笼统字符串导致盲修重试失败。
  3. `agent.py:475` 启用 `strict: true` 但 schema 含 `pattern`/`maxLength`/`maxItems`/`anyOf`，兼容网关 4xx 拒绝时直接 `engine_failed` 不回退普通 tool calling；且最后 1 轮若模型在正文输出合法 JSON（未调终局工具）会被 `is_incomplete()` 直接丢弃。
  4. `validation_uncertain_confirm_threshold` 是彻底的死代码（配置校验通过、文档声称支持、但 `pipeline.py:188` 直接 `del threshold`）。
  5. `semantic_modeler` 把 `conditions: {maxItems: 0}` 留在 schema 里诱发模型报错、对 `protocol.*_path` 强制 `^->[A-Za-z_]\w*$` 拒绝嵌套路径/点号访问、隐藏 `anyOf` 具体报错，且**单条格式小错即整函数快照作废并关闭 JSON 修复重试**。
- **怎么改**：
  1. **解析容错但守住关键语义**：
     - 放宽 `bind_validator_decision`：允许省略可空字段（`missing_fact_request` 默认 `None`、`negative_evidence` 默认 `[]`），忽略已知无害附加字段（或先清理再校验核心 7 字段），过滤空白证据项并对超长文本做有界截断+标记；
     - 在修复重试和终局报错中**明确指出具体失败字段/非法 ref/长度超限原因**；
     - 更新 DSML 恢复逻辑以适配当前 7 字段紧凑 schema 与 `</｜DSML｜parameter>`；
     - `_direct_v3_completion` 在网关因 `strict: true` 返回 4xx 时自动回退非 strict JSON 或 tool calling；
     - 末轮若 `message["content"]` 包含合法完整的终局 JSON 载荷，允许经同一严格校验后接收，不直接丢弃。
  2. **清理死配置**：明确二选一——要么按原设计在 `pipeline.py:864-885` 真正接通 `uncertain_confirm_threshold`（显式配置为非 `None` 时生效），要么从配置/文档中彻底删除该死开关和误导性的 `policy_pending_promotion` 标签。
  3. **修复 `semantic_modeler`**：从 schema 删除 `conditions` 陷阱字段、统一 `argument_index`/`index`、放宽 `*_path` 正则支持多级成员与 `.` 访问（如 `->pool->head`、`.slot`）、在 `validation.py` 返回 `anyOf` 的具体子分支错误、并仅丢弃单条不合法的 `interface_contract` 而保留该函数其余有效的 `summary`/`effects`/`parameters`（并允许 JSON 修复）。
- **验收标准**：
  - 带轻微附加字段/Markdown 前缀/超长推理的合法模型输出能被干净解析；网关拒绝 `strict: true` 时能平滑回退；`semantic_modeler` 单条 contract 格式错误不再销毁整函数快照。

---

### OD-19：`source_access.py` 把项目正常目录与普通业务赋值误拦为敏感文件

- **源码位置**：`zscope/tools/source_access.py:26-55, 77-83, 181-210`
- **现状与危害**：
  1. `_PRIVATE_DIRS` 对路径中**任意层级**的 `report`、`reports`、`records`、`artifacts`、`truth` 一律返回 `corpus_denied`——真实 Java/C++ 项目的 `src/report/`、`com/acme/records/`、`src/artifacts/` 全部无法被 Validator 读取和搜索！
  2. `_SECRET` 正则 `^\s*["']?(?:api[_-]?key|password|secret|access_token)["']?\s*[:=]...` 会命中普通业务代码行（如 C/Java 中的 `password = ctx->pwd;`、`secret = derive_key(buf);`），导致 `read_code` 返回 `sensitive_content` 整文件禁读。
- **怎么改**：
  1. 将 `report`/`reports`/`records`/`artifacts`/`truth` 从通用 `_PRIVATE_DIRS` 中移除，或仅当它们位于**仓库顶层且实际包含 Z-Scope 报告/truth 产物**（而非含 `.c/.cpp/.h/.java` 源码目录）时才屏蔽。
  2. 收紧 `_SECRET` 正则：仅拦截**硬编码字符串字面量或私钥块**（例如等号/冒号右侧为引号包裹的长字面量密钥，而非变量/函数调用/成员表达式如 `ctx->pwd`、`derive_key(...)`），且优先做单行脱敏掩码而非整文件拒绝读取。
- **验收标准**：
  - Validator 能正常读取 `src/report/ReportService.java` 和含 `password = req->pass;` 的 C/Java 源码；同时真实 `.env`、`id_rsa`、硬编码 `"sk-..."` / `BEGIN PRIVATE KEY` 仍被阻断或脱敏。

---

## 5. Batch 4（P1–P2）：解除全仓连坐、跨 TU 死锁、新规则死锁与报告/告警缺陷

### OD-20：全仓 SHA-256 语义预检卡死增量扫描 & 单 TU 失败连坐整仓崩溃

- **源码位置**：
  - `zscope/orchestration/scan_session.py:189-198`
  - `zscope/config/project_semantics.py:750-755, 942-1055`
  - `zscope/config/semantics_workflow.py:111-150, 243-345`
  - `zscope/orchestration/parallel_analyzer.py:999-1125, 1270-1292, 2835-2848, 5527-5572`
- **现状与危害**：
  1. 每次 C/C++ 扫描前，`require_project_semantics_ready` 都对全仓所有 C/C++ 源文件及 `compile_commands.json` 做 SHA-256 对比，任意文件改 1 行即整次扫描中止，增量/PR 扫描完全无法开箱即用；`project_semantics.py:750-755` 改一个注释也会清空整文件的已审阅 `variants`。
  2. `_extend_fast_project_semantic_scopes` 把全仓所有 `BuildContext` 塞进同一个 manifest，只要**任意 1 个 TU** 不可用就抛出 `instance_semantics_incomplete_manifest` 整仓崩溃。
  3. `_run_scoped_fast_static_pass` 只要有**任意 1 个 TU** 抛异常，就回滚丢弃所有健康 TU 的全部候选，并导致 `deep` 分层发现被静默跳过。
- **怎么改**：
  1. 语义预检按**受影响文件 / 目标入口范围**做精细失效：未改动的语义条目继续有效，仅对真正发生签名/正文语义变化的函数标 `stale`（且用 token/AST 级摘要而非整文件原字节哈希，避免改注释/无关函数导致全文件失效）；增量扫描默认允许在存在局部 `stale` 条目时降级运行并记录 gap，而不是整仓中止。
  2. 将 `require_current_instance_inputs` 和 `_run_scoped_fast_static_pass` 改为**按 TU / BuildContext 隔离故障**：只排除/记录失败 TU 的 coverage gap，所有健康 TU 的候选与分层静态输入清单照常发布和验证。
  3. 修复 `parallel_analyzer.py:2777-2801`：无 `validation_scope_identity` 的多入口可达候选不要丢入不进 Validator 也不进 `observations` 的 `ungrouped` 黑洞，应按稳定主构建上下文归组验证或至少保留可见状态。
- **验收标准**：
  - 修改仓库中 1 个无关 `.c` 文件或注释后，C/C++ 扫描与增量扫描仍可正常完成；
  - 构造 2 个 TU（1 个健康、1 个缺失源文件/编译失败），健康 TU 的候选与 `deep` 发现正常执行并出报告，坏 TU 记入 coverage gap。

---

### OD-21：`link_targets.py` 苛刻到真实项目不可达成，致跨 TU 规则、wrapper 与人工确认语义全部失效

- **源码位置**：
  - `zscope/retrieval/link_targets.py:83-209, 293-374`
  - `zscope/config/project_semantics.py:843-875`
  - `zscope/orchestration/parallel_analyzer.py:4079-4085, 4721, 4979-5159`
  - `zscope/orchestration/hierarchical_discovery.py:268-286`
- **现状与危害**：
  - `record_link` 仅限 Linux、仅限 `.c`（100% 拒 C++）、拒 `clang++`/`g++`、拒除 `-o/-g/-O0/-pie/-no-pie` 外的**所有链接参数**（`-lpthread`/`-lm`/`-O2`/`-fPIC`/`.a`/`.so` 全拒）、拒弱符号、拒 GCC 对象、拒多 TU 不同 `-D`/`-I`、拒共享 `.o` 链接进 >1 个目标。
  - 没有 link receipt 时，用户在 `project_semantics` 里人工确认的分配器/释放器/锁在调用方 TU 被吊销（`caller_outside_observed_link`），所有跨 TU 图规则、跨 TU wrapper 传播、以及 `deep` 跨 TU 调用边全部瘫痪。
- **怎么改**：
  1. 放宽 `link_targets.py`：支持 `clang++`/`g++`/`.cpp`/`.cc`、常见优化与链接参数（`-O*`/`-fPIC`/`-l*`/`-L*`/`-Wl,*`/`.a`/`.so`）、弱符号、不同 TU 的合法编译选项、以及被多个可执行目标共享的 `.o`。
  2. **提供无 link receipt 时的项目级唯一 USR 回退**：当项目未显式录制 `link_targets`，但某跨 TU 被调函数或人工确认的项目语义接口在当前项目索引中**按精确 USR（或全局唯一签名）无歧义解析到唯一定义**时，允许跨 TU 传播契约、执行跨 TU 图规则和构建分层调用边（可在元数据标记 `link_resolution="unique_project_usr_fallback"` 供审计，而不是一刀切全部禁用）。
  3. 同步解除 `project_semantics.py:386-407` 中 `external_model`（如 `g_malloc`/`OPENSSL_malloc`）绑定单一 TU `build_context_id` 的限制：外部库接口模型应默认作用于项目内所有匹配 USR/签名的 TU。
- **验收标准**：
  - 含 `alloc.c` + `main.c`（使用 `-O2 -lpthread` 编译、未跑 `record_link`）的双文件 C/C++ 项目，能够跨 TU 识别自定义分配器/释放器泄漏并传递人工确认的项目语义。

---

### OD-22：`ScopedCodeIndex` 拒绝 C++ 重载与 1 行行号偏移 + `graph.py` 丢弃重名 `static` 函数

- **源码位置**：
  - `zscope/retrieval/instance_index.py:709-752, 852-873, 1887-1897`
  - `zscope/core/candidates/graph.py:424-425, 465, 566-576`
- **现状与危害**：
  1. `ScopedCodeIndex` 已经持有精确的 `self.scope.usr`，却在 `_entry_navigation_identity`/`_scoped_function_infos` 中按裸名查重并在 `len(matches) > 1` 时直接返回 `None`/`[]`（导致 C++ 函数重载全面失效）；且要求 `start_line == native_line` 精确相等，多行模板头偏移 1 行即丢失函数体。
  2. `graph.py:424-425` 的 `by_name` 直接丢弃所有出现次数 `>1` 的短名函数（C 项目中极常见的 `static init/cleanup/destroy/reset` 以及 C++ 重载方法），导致这些函数上的批量图规则和跨函数解析静默消失。
- **怎么改**：
  1. `ScopedCodeIndex` 优先按 `self.scope.usr`（其次按 `(file_path, signature, line_overlap)`）消歧，而不是在裸名重名时直接返回空；函数起始行校验改为允许小幅声明头行号包含/重叠（如模板行/返回类型换行）。
  2. `graph.py` 内部映射改以 `(file_path, usr)` / 完整符号键为主，仅在明确找不到 USR 时才按同文件优先、再按全局唯一短名回退，不再因为两个 `.c` 文件里各有一个 `static cleanup()` 就把两者全部从图分析中扔掉。
- **验收标准**：
  - C++ 同文件重载函数、多行 `template<typename T>\nvoid foo()`、以及两个 `.c` 文件各含一个 `static void cleanup()` 的项目均可正常提取函数体并参与图规则分析。

---

### OD-23：15 条内置规则被 `qualification.py` 准入死锁长期关闭 + `snapshot_observations.py` 永久不可达

- **源码位置**：
  - `zscope/rules/builtin_catalog.yaml`
  - `zscope/rules/qualification.py:160-210, 304-323`
  - `zscope/orchestration/snapshot_observations.py:239-370`
  - `zscope/orchestration/snapshot_candidates.py:233-395`
- **现状与危害**：
  1. 8/8 条新 v2 核心 C/C++ 规则（无符号下溢、常量数组越界、整数截断、`waitpid`、资源族释放错配、`typed_resource_leak` 等）因 `qualification_registry.yaml` 为空且晋升门槛包含不可自动满足的离线 3 外部项目 SHA-256 证据包，全部被强制锁死在 `default_enabled: false`。
  2. `snapshot_observations.py:239-316` 拒绝任何存在 `compile_commands.json`、包含 `#include <stdio.h>` 等系统头文件、或包含 `.java` 的项目，且结果被硬锁在 `shadow_observation` 中不可见，属于彻底的死代码/死功能。
- **怎么改**：
  1. **解除新规则启用死锁**：将“离线外部多项目资格证据包”降级为发布治理/评测脚本的检查项，**不再作为 `preflight_rules()` 阻止内置成熟规则默认启用的硬崩溃门禁**；结合本批修复后，逐条评估并将成熟的 v2 高价值内存/边界/资源规则（如 `unsigned_underflow_before_sink`、`constant_array_bounds_violation`、`integer_truncation_before_sink`、`waitpid_status_read_without_success_check`、`resource_family_release_mismatch`、`typed_resource_leak`）提升为 `stable`、`default_enabled: true`（确实高噪的实验规则如 `object_protocol_path`、`retained_slot_release` 可保持显式 opt-in）。
  2. 对 `snapshot_observations.py` 与 `snapshot_candidates.py`：明确产品定位——若保留作为语义线索源，移除“禁止存在 `compile_commands.json` / 禁止 `#include <...>`”这类反常识前提；若确定已由 `hierarchical_discovery` 取代，则干净下线或明确标记废弃，不再保留误导性的不可达死门禁。
- **验收标准**：
  - 提升后的核心 v2 C/C++ 规则在默认配置下自动生效，且有对应正反例测试通过，不引入显著误报。

---

### OD-24：`issue_aggregation.py` 8 行单链吞并独立漏洞 + `AlertVerifier` 丢弃工具/`code_flows` 且无法 reject

- **源码位置**：
  - `zscope/reporting/issue_aggregation.py:229-275`
  - `zscope/alerts/verifier.py:49-57, 218-273, 304-321`
- **现状与危害**：
  1. `issue_aggregation.py:229-275` 的 `_site_bucket_key` 不包含变量/资源/主体标识，且 `_cluster_by_sink_line` 使用 8 行传递单链合并——同一函数中第 10、17、24、31 行的 4 个不同变量的独立泄漏/越界会被全部链式吞并成 1 条。
  2. `AlertVerifier` 初始化了 `self.tools_runtime` 却给 `ValidatorAgent` 传了 `[]`，丢弃了 SARIF `code_flows`，并在 `304-321` 行将模型的 `rejected` 强行改写成 `uncertain`/`needs_review`（`rejected` 计数恒为 0）。
- **怎么改**：
  1. 在 `_site_bucket_key` 中纳入规范化后的 `subject_identity` / `resource_identity`（当两者均明确存在且不同时不合并），并将 `_cluster_by_sink_line` 改为基于**首锚点距离**而非传递单链（或仅在同变量/同调用站点时才允许行号容差合并）。
  2. 在 `AlertVerifier` 中：
     - 将 SARIF `code_flows` 纳入验证证据切片；
     - 在需要跨函数确认时把只读工具集传给 `ValidatorAgent`（支持有界调查）；
     - 保留清晰的 `rejected` 裁决结果（区分 `rejected_with_evidence` / `needs_review`），不再无条件把模型有据否决覆盖成 `uncertain`。
- **验收标准**：
  - 同函数内隔 6 行的两个不同变量泄漏（`p1` 与 `p2`）不会被错误合并为 1 条；
  - `AlertVerifier` 能看到 SARIF `code_flows` 并按工具证据完成跨函数验证与合法否决。

---

## 6. 验证要求与提交前自检清单

### 6.1 验证执行要求（遵循 `AGENTS.md`）
- 所有测试与静态检查**必须在 Linux / WSL Linux 虚拟环境**下执行，不得以 Windows 原生解释器作为验收结论。
- 按批次选择受影响的针对性 pytest 回归，并**为每一项修改补充至少 1 个真实正例 + 1 个真实反例**（验证既恢复规则生效/问题确认，又未引入明显误报）。
- 修改涉及规则目录与模块职责时，同步更新 `zscope/rules/builtin_catalog.yaml`（含必要的 `revision`）、对应 `docs/modules/*.md`，并运行 `python -m pytest -q tests/test_agent_docs.py`。
- 每批结束执行受影响范围的 `python -m compileall -f -q ...` 与 `python -m mypy zscope`。

### 6.2 提交前反“屎山”自检（每条必须回答“是”）
- [ ] 是否清除了原有过度防御代码本身，而不是在外面又套了一层新绕过/新开关？
- [ ] 所有新增或保留的 `required_roles` / `required_fact_kinds` / `evidence_ref_catalog` 项，是否都在代码中有真实生产者，并与 Prompt/Schema 一致？
- [ ] 在普通真实项目条件（含 `-O2 -D_FORTIFY_SOURCE=2`、`-Wp,-MD`、`-include`、`#ifdef`、C++、Java、无 `link_targets`、修改单个文件后增量扫描）下，规则是否能正常产出候选并走到 `confirmed`？
- [ ] 是否没有引入任何新的“单 TU/单字段异常连坐整仓崩溃”或“未产候选即删兜底”逻辑？
- [ ] 对应反例（合法释放、有效边界/空指针守卫、用户自定义覆盖 `malloc`、真实密钥文件）是否仍然正确不误报？

---

## 7. 可直接发给 GPT 的执行指令

可将下面这段话直接发给 GPT 启动整改（建议按批执行）：

> 请严格阅读并按 [docs/plans/2026-12-03-over-defensive-remediation-plan.md](2026-12-03-over-defensive-remediation-plan.md) 执行整改。
> 1. **先完整阅读第 0 节“强制工程红线”并在整轮开发中严格遵守**，禁止再引入零信任连坐、无生产者的隐藏校验清单、文本正则冒充语义证明、未产候选即删兜底、或为保旧测试而叠床架屋打补丁的做法。
> 2. 从 **Batch 1（OD-01 ~ OD-08）** 开始，逐项直接根治原实现（若旧单测测的是过度防御行为本身，按文档中的正确业务语义同步修正测试，并补充正反例）。
> 3. 所有测试和 `mypy` 一律在 WSL Linux 虚拟环境运行；完成 Batch 1 并全部验证通过后汇报变更与测试结果，再继续下一批。
