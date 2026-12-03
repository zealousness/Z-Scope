# C/C++ 内存与资源开发自测回执

## 第二轮退回后的整改（2026-12-02）

依据[第二轮独立验收回执](task1_cpp_memory_resource_acceptance_r2.md)。P1-4、P2-1、P2-2 已完成开发整改与定向自测。P0-6 仅补了已有 UBSan 日志的分类和两个正常程序对照。自动多 TU 漏洞复现仍未交付，整体尚未达到第三轮独立复验的准入条件。

| 项目 | 改动与实测 |
|---|---|
| P1-4 自定义资源和 C++ 生命周期 | 原生候选与旧候选的取舍共用生效契约、实参槽位及对象 USR。替换要求两端的事件类型、语句位置和对象都能唯一对应。C++ 泄漏还需命中原生见证的同一分配和同一退出点。真实 Clang 索引下，互斥分支的自定义释放和 `delete[]` 均为 0 条；自定义双次释放、释放后使用、分配后直接解引用，以及 C++ 双次 delete、释放后使用和分支泄漏，各为 1 条原生候选。无原生事实的回退用例仍有候选。|
| 同行不同对象 | 实测发现两个不同指针在同一行分别重复释放时，旧键只保留 1 条。候选身份现包含操作偏移和对象路径。回归要求保留 2 条，且候选 ID、对象 USR 和列号各不相同。|
| P2-1 可选构建参数 | 真实 ReadCodeTool 接受显式 `build_context_id: null`。直接读取源码时不据此签发构建凭据。调查会话用当前候选的构建核验读取并签发凭据。已有跨构建拒绝用例通过。|
| P2-2 复合条件中的读取 | 真实源码读取覆盖 `!fgets(...)`、`fd >= 0 && read(...)` 和 `fd < 0 || read(...)`。注释、字符串及跨行函数原型反例均未被识别为外部输入。|
| P0-6 已验证部分 | 修正已有日志解析器误把 `unsigned integer overflow` 当成有符号溢出的问题，拒绝零行号或零列号。记录已知位置的空指针、未对齐、读越界、写越界及方向未知的越界诊断。新增固定的两文件正常 C 程序，实际生成双成员链接记录，分别在临时目录编译 ASan 和 UBSan 版本并运行。两个版本均以 0 退出且无诊断。|
| P0-6 缺口 | 上述对照直接运行已知正常的测试程序。未实现从未决候选自动制定多 TU 复现计划、确认实际漏洞和 `scan.reproduction: auto` 接线，亦无这条新路径对缺失、陈旧、冲突链接记录的端到端结果。没有 2-TU 漏洞自动触发输出。|

**文件与版本。** 生命周期取舍在 `zscope/core/candidates/clang_ast_cfg.py` 与 `cpp_domains/{native_memory,memory_bounds_integer,typed_resources}.py`；读取逻辑在 `zscope/tools/{read_code,source_access}.py` 与 `zscope/agents/validator_agent/investigation.py`；已有日志解析在 `zscope/core/validation/dynamic_reproduction.py`。本轮同步调整 `zscope/rules/builtin_catalog.yaml`、`zscope/core/validation/review_checks.py` 和相应版本断言。重复释放、释放后使用及未判空规则的修订号为 13，出参规则为 12，退出泄漏为 16，配额规则为 12。静态用例在 `tests/test_cpp_memory_{native,families,certificates,review}.py` 和 `tests/test_validator_investigation_session.py`，双 TU 正常对照在 `tests/test_cpp_memory_reproduction.py`。行为说明见[分析流水线](../modules/analysis-pipeline.md)。

**构建环境。** 沿用经第二轮独立重编译核验的索引器，本轮没有修改 `native/clang-indexer/`。WSL 重新读取 `/tmp/zscope-r2-native/bin/zscope-clang-indexer` 的 SHA-256 为 `9c1b9876e49dd5a50ad8419ab6289728b1c878ee0c2306b3c532bae7585f7af8`。测试使用 Ubuntu 非登录 shell、默认 PATH、Python 3.13.15；仅激活现有 venv 并指定索引器、Saber 与 bitcode 编译器。PATH 上可发现 `clang-18`，找不到无版本后缀的 `clang`。

### WSL 原始结果

| 检查 | 结果 |
|---|---|
| 改动前的 4 个定向用例 | `4 failed in 17.28s`。捕获自定义分支误报、C++ 同次告警重复、显式 null 校验失败及复合表达式漏认。 |
| 修复中 | V3 调查与读取工具 `144 passed in 14.14s`；原生专项第一遍 `1 failed, 3 passed in 25.63s`。Clang 的目标变量记录在具有相同 USR 的定义中，即使返回值文本为空也能核对。补上该判定后通过。 |
| 下列 A、B 两组，含 `test_config_v3.py` | A 为 `535 passed, 78 skipped in 282.87s`；B 为 `513 passed in 396.46s`。78 项都因旧资源协议夹具只查找无版本后缀的 clang 而跳过。改用已有编译器发现函数后，生命周期、留存槽位和候选流水线复跑 `82 passed in 21.82s`。两组合计 1,126 项各有通过记录。 |
| 加入同行双对象断言后 | 原生内存、C++ 资源族、V0 证书、候选构建身份、Clang CFG 和 RAII 共 `154 passed in 141.02s`。其中含上述两条独立释放及全部 P1-4 正反例。 |
| 双 TU 正常对照 | `python -m pytest -q -rs --tb=short tests/test_cpp_memory_reproduction.py` 返回 `2 passed in 4.65s`。测试使用生产的链接记录函数核对两个成员；运行的 sanitizer 二进制单独从这两个固定源文件构建。 |
| 既有动态模块的防御性回归 | `test_dynamic_reproduction.py`、参数及身份检查，加上 planner 与 execution 文件中选择的证据拒签、参数校验和正常程序对照，原始结果 `161 passed, 10 skipped in 30.09s`；补验陈旧源码、参数与静态对象身份为 `4 passed, 1 skipped in 3.25s`。其中 7 项的旧夹具要求无版本后缀的 clang，3 项 TSan 可用性探针失败，1 项可选证据导出未设置路径。主动触发漏洞的用例未执行。 |
| 类型与字节码 | `python -m mypy zscope` 返回 `Success: no issues found in 398 source files`；`python -m compileall -f -q zscope tests` 退出 0。新增双 TU 用例和最后格式化的测试文件也单独通过 compileall。 |

A、B 两组命令如下。上表列出的复跑与两组有重叠。未运行完整 Range Benchmark 或外部 LLM 验收。

```bash
source ~/.venvs/zscope-audit-fixes-20261104/bin/activate
export Z_SCOPE_TEST_CLANG_INDEXER=/tmp/zscope-r2-native/bin/zscope-clang-indexer
export Z_SCOPE_TEST_SABER="$HOME/.local/svf/SVF-linux-x86_64/bin/saber"
export Z_SCOPE_TEST_BITCODE_CLANG=/usr/lib/llvm-18/bin/clang
# A
python -m pytest -q -rs --tb=short \
  tests/test_cpp_memory_native.py tests/test_cpp_memory_certificates.py tests/test_cpp_memory_families.py \
  tests/test_cpp_memory_saber.py tests/test_cpp_memory_review.py tests/test_rule_catalog.py \
  tests/test_rule_runtime_governance.py tests/test_rule_qualification.py \
  tests/test_validator_v3_protocol.py tests/test_validator_investigation_session.py \
  tests/test_review_fact_checks.py tests/test_raii_lifecycle.py tests/test_evidence_completion.py \
  tests/test_validation_pipeline.py tests/test_validation_runner.py tests/test_lifecycle_paths.py \
  tests/test_retained_slot_teardown.py tests/test_svf_saber_parallel.py tests/test_svf_memory_budget.py \
  tests/test_svf_value_flow_candidates.py tests/test_candidate_pipeline.py
# B
python -m pytest -q -rs --tb=short \
  tests/test_candidate_build_identity.py tests/test_native_model_cache.py tests/test_build_context.py \
  tests/test_clang_tooling_evidence.py tests/test_regex_candidates.py tests/test_graph_candidates.py \
  tests/test_hierarchical_discovery.py tests/test_config_v3.py tests/test_core_tool_source_review.py \
  tests/test_clang_ast_cfg_candidates.py tests/test_report_views.py tests/test_svf_build_identity.py \
  tests/test_svf_cache.py tests/test_agent_docs.py tests/test_instance_analysis.py \
  tests/test_knowledge_db_ir_and_config.py tests/test_report_assembler.py
```

## 首轮退回后的整改（2026-12-02）

按[独立验收回执](task1_cpp_memory_resource_acceptance.md)逐项核对。本轮针对八项静态分析和证据回放问题做了整改。P0-6 仍未完成，任务整体尚未达到第二轮独立验收准入条件。下方“首轮交付记录”保留的是上轮结论。

### 整改与自测对照

表中的路径以仓库根为基准。原生用例由真实 Clang 索引，Saber 用例只编译为 LLVM bitcode 并静态分析。

| 项目 | 修改文件 | 验证到的行为 |
|---|---|---|
| P0-1 假设消解 | `zscope/tools/read_code.py`、`zscope/retrieval/{clang_backend,code_index,instance_index}.py`、`zscope/agents/validator_agent/investigation.py`、`zscope/core/validation/claims.py`、`tests/test_validator_investigation_session.py` | 真实 ReadCodeTool 和 ProjectSourceAccess 返回的整行与当前构建依赖、文件 SHA-256 和读取凭据绑定。纯源码和带显示行号的引用均可核验。V3 回放逐条消解一项或两项假设。缺少引用、伪造源码行或读取凭据、跨构建、剩余假设及修改源码后的旧引用均被拒绝。凭据在本进程内有界保存，重启或淘汰后须重新读取。 |
| P0-2 配额与解锁 | `zscope/tools/{source_access,read_code}.py`、`zscope/agents/validator_agent/investigation.py`、`zscope/core/validation/claims.py`、`tests/test_validator_investigation_session.py` | 真实读取覆盖独立 read、强转赋值、while、scanf、fscanf、pread，以及字符串、跨行注释和跨行函数原型。外部输入识别检查读到的调用位置，atoi／strtoul 自身只证明发生转换。解锁点按真实返回行范围核对，支持相对路径和同一文件的绝对路径，拒绝其他目录里的同名文件。 |
| P0-3 Saber | `zscope/retrieval/{svf_runner,svf_parser,svf_analyzer,knowledge_db}.py`、`tests/test_cpp_memory_saber.py` | 真实双次释放产生 Double Free，单次释放无此告警。兼容三类告警的连写、分词和大小写变体。真实 Clang 知识库按确定归属的文件和行号补齐源函数 main，保留原始告警、路径以及 partial 状态。汇函数须有后端证据。已更新缓存身份。 |
| P0-4 matcher 误报 | `zscope/core/candidates/adapters.py`、`zscope/core/candidates/cpp_domains/native_memory.py`、`tests/test_cpp_memory_native.py` | 工厂返回指针、互斥分支分配后统一释放、复制两字节字面量、受限 memcpy、按 cap 调用 snprintf，五例均无对应候选。分配计数改为可达退出路径上的所有权见证。另测未知容量时的外部长度、负长度、读入后重赋值及同变量上界。 |
| P0-5 强转、契约、C++ 与降级 | `native/clang-indexer/MemoryBoundsFacts.h`、`zscope/core/candidates/clang_ast_cfg.py`、`zscope/core/candidates/cpp_domains/{native_memory,memory_bounds_integer}.py`、`tests/test_cpp_memory_{native,families,certificates}.py` | 指针到指针的保值强转保留原调用身份与偏移。真实索引覆盖强转 realloc、持久槽连续写入、强转 malloc、带实际 USR 的自定义分配与释放、C++ delete 后使用、new 后分支退出。无原生事实时仍可生成局部 CFG 候选。原生替换要求同一函数、规则、编译对象和已建模的源与使用事件。 |
| **P0-6 动态复现** | 本轮无新增实现 | WP4.2 目前只有既有 UBSan 诊断文本解析。自动多 TU 链接、ASan／UBSan 漏洞触发与 `scan.reproduction: auto` 均未交付，2-TU 动态验收未执行。 |
| P1-1 整数守卫 | `zscope/core/candidates/cpp_domains/native_memory.py`、`tests/test_cpp_memory_native.py` | 检查两侧操作数、支配分支和常数范围蕴含。回执中的乘法、加法、窄化、正长度、反向减法守卫及较严数组上界六例均无对应候选。70000 对 uint16、32 对 16 字节缓冲区仍检出。 |
| P1-2 V0 确认 | `native/clang-indexer/MemoryBoundsFacts.h`、`zscope/core/candidates/cpp_domains/native_memory.py`、`zscope/core/validation/review_checks.py`、`tests/test_cpp_memory_certificates.py` | return 后的复制没有原生见证。常量 sizeof 分配和复制、单次分配后仅判空退出均可签发证书。交给未知函数、返回指针、写入出参、别名释放、尾后指针、变长 sizeof 和含副作用的 sizeof 均未获误确认。 |
| P1-3 wrapper、规则版本和工具发现 | `zscope/reporting/issue_aggregation.py`、`zscope/core/validation/review_checks.py`、`tests/cpp_memory_tools.py`、`tests/test_cpp_memory_{review,native,certificates,families,saber}.py` | 两个调用方锚定各自调用行，wrapper 锚定内部汇，两个调用方均保留旁证，wrapper 计一个别名。跨构建及间接调用不合并。配额规则按当前修订核验，999 拒签。新增 fixture 按 clang、clang-18、LLVM 18 安装位置依次发现编译器。 |

`zscope/rules/builtin_catalog.yaml` 同步递增本轮语义有变化的 18 条规则修订。复制与资源平衡 matcher 均为 4，配额规则为 11，退出泄漏为 15，分配大小算术为 11，常量数组越界为 2。验证夹具同步更新于 `tests/test_validation_runner.py`、`tests/test_validation_pipeline.py` 和 `tests/test_raii_lifecycle.py`。模块行为见[分析流水线](../modules/analysis-pipeline.md)及[后端与检索](../modules/retrieval-backends.md)。

### 构建与真实 Saber 对照

在 WSL Ubuntu、Python 3.13.15 和 Clang 18.1.3 下执行：

```sh
source ~/.venvs/zscope-audit-fixes-20261104/bin/activate
python scripts/build_clang_indexer.py --llvm-prefix /usr/lib/llvm-18 --build-dir /tmp/zscope-r2-build --prefix /tmp/zscope-r2-native --jobs 2
/tmp/zscope-r2-native/bin/zscope-clang-indexer --version
sha256sum /tmp/zscope-r2-native/bin/zscope-clang-indexer
```

```text
{"argument_check_protocol":"zscope.clang-arguments.v1","argument_policy_digest":"26be3c4c47575ac70811a88e6efed054cde5f0741afc963e57e7c9822408f3be","argument_policy_version":3,"clang_version":"18.1.3","include_lookup_version":1,"memory_bounds_facts":"zscope.memory-bounds-facts.v1","position_encoding":"utf-8","protocol":"zscope.clang-facts.v2","target_origin_version":1,"type_identity_version":1,"version":4}
9c1b9876e49dd5a50ad8419ab6289728b1c878ee0c2306b3c532bae7585f7af8  /tmp/zscope-r2-native/bin/zscope-clang-indexer
```

同一份小型 bitcode 同时含有可由 dfree 和 fileck 识别的静态信号。下表为各模式的一次墙钟实测，均以 0 退出。结果说明本机 Saber 的合并运行漏掉了两条独立可见的告警。三个进程合计 2.483 秒，付出了重复构图的时间。该耗时只代表本次小样本。

| Saber 参数 | 秒 | 实际解析到的告警 |
|---|---:|---|
| `-leak -dfree -fileck` | 1.250 | 0 |
| `-leak` | 0.862 | 0 |
| `-dfree` | 0.811 | Double Free，分配行 4 |
| `-fileck` | 0.810 | 文件未关闭，行 7 |

### WSL 验证记录

在仓库根启动 WSL 非登录 shell，仅激活 Python 虚拟环境。该环境的默认 PATH 找不到 `clang`，能找到 `/usr/bin/clang-18`。测试显式指定本次构建的索引器、Saber 与 bitcode Clang。未设置 `ZSCOPE_ENABLE_CLANG_TOOLING`。

```sh
source ~/.venvs/zscope-audit-fixes-20261104/bin/activate
export Z_SCOPE_TEST_CLANG_INDEXER=/tmp/zscope-r2-native/bin/zscope-clang-indexer
export Z_SCOPE_TEST_SABER="$HOME/.local/svf/SVF-linux-x86_64/bin/saber"
export Z_SCOPE_TEST_BITCODE_CLANG=/usr/lib/llvm-18/bin/clang
python -m compileall -q -f zscope tests
python -m mypy zscope
python -m pytest -q -rs --tb=short \
  tests/test_cpp_memory_{native,certificates,families,review,saber}.py \
  tests/test_validator_investigation_session.py tests/test_validator_v3_protocol.py tests/test_core_tool_source_review.py \
  tests/test_validation_runner.py tests/test_validation_pipeline.py tests/test_review_fact_checks.py \
  tests/test_clang_ast_cfg_candidates.py tests/test_candidate_build_identity.py tests/test_rule_catalog.py \
  tests/test_rule_runtime_governance.py tests/test_report_views.py tests/test_raii_lifecycle.py \
  tests/test_svf_value_flow_candidates.py tests/test_svf_build_identity.py tests/test_svf_saber_parallel.py tests/test_svf_cache.py \
  tests/test_agent_docs.py tests/test_clang_tooling_evidence.py tests/test_instance_analysis.py \
  tests/test_knowledge_db_ir_and_config.py tests/test_report_assembler.py
```

默认 PATH 下，`compileall` 退出码 0，未输出诊断。`mypy zscope` 原始结果为 `Success: no issues found in 398 source files`。上面的 26 个 pytest 文件共收集 754 项，首次原始结果为 **41 failed, 681 passed, 32 skipped in 319.72s**。40 项失败来自 RAII 夹具断言找不到无版本后缀的 clang++，另 1 项来自链接记录夹具直接调用 clang。32 项跳过来自已有的编译器反证夹具只查找 clang。

三个夹具（`tests/test_raii_lifecycle.py`、`tests/test_link_targets.py`、`tests/test_review_fact_checks.py`）现共用版本化编译器发现逻辑，保持原来的测试断言。修复后在同一默认环境复跑受影响文件和直接使用该夹具的用例：

```sh
python -m pytest -q -rs --tb=short tests/test_raii_lifecycle.py tests/test_review_fact_checks.py \
  tests/test_instance_analysis.py::test_link_group_runs_homonyms_once_with_their_member_semantics \
  tests/test_link_targets.py::test_actual_link_and_stale_inputs
```

本次复跑原始结果为 **76 passed in 121.04s**，0 失败、0 跳过。其中包括此前全部 41 项失败和 32 项跳过，另有 2 项同文件既有通过项，以及 1 项额外的链接记录检查。合并两次结果，原定 754 项各自均有通过记录。修正后的三个测试文件单独执行 compileall 也以 0 退出。

开发中另有下列分组记录。此处使用 WSL 登录 shell，其系统配置本身可找到无后缀的 clang，故单列。重复运行同一测试不累计入上面的 754 项。

| WSL 分组 | 原始结果（按执行批次） |
|---|---|
| 五个 C/C++ 内存专项文件 | 1 failed, 10 passed；自定义契约样例改为绑定真实 USR，定向 3 passed；加入告警拼写和真实知识库覆盖后分别为 17 passed、17 passed |
| V3 与源码工具的三个文件 | 4 failed, 195 passed；修正缺少规则身份的解锁夹具、假设建立顺序、返回位置字段及跨构建查询约束后，三轮分别为 199 passed、199 passed、199 passed |
| 验证器、局部 CFG、候选身份、规则治理、报告和 RAII | 两轮分别为 365 passed、365 passed |
| SVF 信号、构建身份、并行与缓存 | 两轮分别为 57 passed、57 passed |
| 文档、Clang tooling、实例、知识库与报告组装 | 1 failed, 115 passed。实例增量／全新扫描对照在执行中报告语义依赖变化，单项独立复跑 1 passed。 |
| 最后收紧原生替换条件后复核受影响候选和 RAII | 138 passed |
| 类型和字节码检查 | mypy 先后为 1 error、0、3 errors、0、0，均检查 398 个源文件。错误涉及 Optional 数值、布尔返回值、构建查询和 AST 语句集合标注。全目录及最后改动文件的 compileall 均退出 0。 |

这次没有运行完整 Range Benchmark，也没有使用外部 LLM 凭据。下列材料保留首轮当时的规则修订和自测数据，便于对照独立验收回执。

---

## 首轮交付记录

日期为 2026-12-02。范围见[任务书](../plans/task1_cpp_memory_resource_enhancement.md)。这次交付了原生内存事实、规则消费、V0 证明、V3 证据回放及 Saber 文件检查。WP4.2 仅完成对已有 UBSan 日志的解析。开发自测没有运行完整 Range 或外部大模型，最终验收留给独立审核方。

## 修改文件

下列路径相对于仓库根目录。共享文件只列出本任务所改的职责。

### WP1

| 文件 | 改动 |
|---|---|
| [zscope/common/validator_protocol.py](../../zscope/common/validator_protocol.py) | 扩展调查错误终态与输入事实记录。 |
| [zscope/agents/validator_agent/agent.py](../../zscope/agents/validator_agent/agent.py) | 按实际调查终态传递证据、阻断原因和轮次。 |
| [zscope/agents/validator_agent/investigation.py](../../zscope/agents/validator_agent/investigation.py) | 为当前输入事实与工具观察建立引用，登记源码行见证和依赖摘要。也供 WP4 使用。 |
| [zscope/core/validation/runner.py](../../zscope/core/validation/runner.py) | 接纳、持久化并回放同一候选、构建和来源的事实，接入原生确认检查。 |
| [zscope/core/validation/condition_tasks.py](../../zscope/core/validation/condition_tasks.py) | 让条件查询引用获准的已有事实及本轮工具观察。 |
| [zscope/core/validation/claims.py](../../zscope/core/validation/claims.py) | 重放正反主张，检查配额的外部来源、解锁方向，以及逐条已核实的假设。 |
| [zscope/core/validation/evidence.py](../../zscope/core/validation/evidence.py) | 区分调查工具错误和预算耗尽的证据状态。 |
| [zscope/core/validation/review_checks.py](../../zscope/core/validation/review_checks.py) | 为四种内存前提核验当前编译和 CFG，也签发 WP4 的确认收据。 |
| [zscope/retrieval/lifecycle_analysis.py](../../zscope/retrieval/lifecycle_analysis.py) | 识别同一分配内的常量字节偏移返回及所有权转移条件。 |
| [zscope/reporting/issue_aggregation.py](../../zscope/reporting/issue_aggregation.py) | 按相同构建、直接调用和一致的源和汇合并责任点，保留旁证。 |
| [zscope/rules/validation_obligations.py](../../zscope/rules/validation_obligations.py) | 给未检查返回值和留存槽位指定对应的事实要求。 |
| [tests/test_cpp_memory_review.py](../../tests/test_cpp_memory_review.py) | 检查直接 wrapper 合并及真假内嵌成员、失败出口、callee 守卫与所有权转交。 |
| [tests/test_validator_investigation_session.py](../../tests/test_validator_investigation_session.py) | 覆盖源码输入事实、工具引用、配额来源及假设消解。 |
| [tests/test_validator_v3_protocol.py](../../tests/test_validator_v3_protocol.py) | 精确区分窗口错误和耗尽，保留已获事实及未决状态。 |
| [tests/test_validation_pipeline.py](../../tests/test_validation_pipeline.py) | 用当前规则修订号复核编译器反证。 |
| [tests/test_raii_lifecycle.py](../../tests/test_raii_lifecycle.py) | 用当前修订和默认策略检查真实 RAII 候选。 |
| [tests/test_validation_runner.py](../../tests/test_validation_runner.py) | 用当前整数乘法规则修订号检查 V3 正例的完整晋升通路。 |

### WP2

| 文件 | 改动 |
|---|---|
| [native/clang-indexer/MemoryBoundsFacts.h](../../native/clang-indexer/MemoryBoundsFacts.h) | 在当前 TU 和现有 CFG 中采集类型、布局、整数转换、解引用、指针算术和调用位置。 |
| [native/clang-indexer/ProgramEvents.h](../../native/clang-indexer/ProgramEvents.h) | 把内存事实、CFG 条件起止位置接入函数记录。 |
| [native/clang-indexer/main.cpp](../../native/clang-indexer/main.cpp) | 输出内存事实能力，记录目标系统 SIGPIPE 与发送标志常数。 |
| [zscope/orchestration/parallel_analyzer.py](../../zscope/orchestration/parallel_analyzer.py) | 逐构建扫描按 callee USR 查询本次准备的同一实例事实。matcher 沿用该实例已批准的语义。 |
| [zscope/core/analysis/analyzer.py](../../zscope/core/analysis/analyzer.py) | 常规 clang/unified 的入口函数与被调函数从现有原生事实生成候选和工单，保留构建身份。 |
| [zscope/core/candidates/adapters.py](../../zscope/core/candidates/adapters.py) | 七个 matcher 从真实调用、契约、对象路径和 CFG 生成候选。 |
| [zscope/rules/implementation.py](../../zscope/rules/implementation.py) | 将原生 matcher 消费入口纳入规则实现核查。 |
| [zscope/semantics/compiler_fingerprint.py](../../zscope/semantics/compiler_fingerprint.py) | 函数语义指纹去除位置移动产生的局部 USR 差异。 |
| [zscope/core/candidates/cpp_domains/protocol_ownership_logic.py](../../zscope/core/candidates/cpp_domains/protocol_ownership_logic.py) | 检查丢弃且随后掩盖的状态，以及发送标志和本地信号处置。 |
| [zscope/core/candidates/cpp_domains/resource_lifecycle.py](../../zscope/core/candidates/cpp_domains/resource_lifecycle.py) | 基于原生成果检查 realloc 原指针及备份，并为 WP3 图规则接入实际资源族。 |
| [zscope/rules/builtin_catalog.yaml](../../zscope/rules/builtin_catalog.yaml) | 登记规则修订、六条默认规则、精确事实要求和实验规则。 |
| [tests/test_clang_tooling_evidence.py](../../tests/test_clang_tooling_evidence.py) | 更新调用事件验证，以当前对象与释放点核对 matcher。 |
| [tests/test_regex_candidates.py](../../tests/test_regex_candidates.py) | 让状态掩盖单元样例包含真实接口所要求的参数、返回与位置字段。 |
| [tests/test_cpp_memory_native.py](../../tests/test_cpp_memory_native.py) | 通过真实 CDB 检查七条 matcher、宏、多行、SIGPIPE 及 WP3 整数、资源和两跳容量正反例。 |

### WP3

| 文件 | 改动 |
|---|---|
| [zscope/core/candidates/cpp_domains/native_memory.py](../../zscope/core/candidates/cpp_domains/native_memory.py) | 共用对象路径、控制流守卫、整数范围与资源生命期见证。 |
| [zscope/core/candidates/cpp_domains/memory_bounds_integer.py](../../zscope/core/candidates/cpp_domains/memory_bounds_integer.py) | 生成有类型和编译位置的候选，沿同一 TU 的实际 USR 传播容量。 |
| [zscope/core/candidates/clang_ast_cfg.py](../../zscope/core/candidates/clang_ast_cfg.py) | 接入新规则，过滤相互排斥的释放、赋新值、失败或受保护使用。 |
| [zscope/retrieval/svf_runner.py](../../zscope/retrieval/svf_runner.py) | 探测 fileck、分别执行各检查器，保存原始日志、解析节点及部分输出。 |
| [zscope/retrieval/svf_parser.py](../../zscope/retrieval/svf_parser.py) | 将实际源、汇、路径、完整性及原始行送入知识库。 |
| [zscope/retrieval/knowledge_db.py](../../zscope/retrieval/knowledge_db.py) | schema 19 加入结构化 Saber 诊断，供现有查询和重启后读取。 |
| [zscope/retrieval/svf_analyzer.py](../../zscope/retrieval/svf_analyzer.py) | 按新的 Saber 检查能力和校验版本更新缓存身份。 |
| [zscope/core/candidates/svf_value_flow.py](../../zscope/core/candidates/svf_value_flow.py) | 从确有的端点和节点构造值流证据，文件未关闭对应 CWE-775。 |
| [zscope/core/validation/evidence_completion.py](../../zscope/core/validation/evidence_completion.py) | 通用补充事实不能填满留存槽位的专项生命期义务。 |
| [zscope/core/validation/pipeline.py](../../zscope/core/validation/pipeline.py) | 把未闭合义务写入留待复核的原因。 |
| [tests/test_cpp_memory_saber.py](../../tests/test_cpp_memory_saber.py) | 真实 fileck 静态正反例，以及完整路径写库和重开后的还原。 |
| [tests/test_cpp_memory_families.py](../../tests/test_cpp_memory_families.py) | 真实 C++ new/delete、文件、目录及 mmap 获取与释放的正反例。 |
| [tests/test_knowledge_db_ir_and_config.py](../../tests/test_knowledge_db_ir_and_config.py) | 核对知识库迁移后的版本与结构化诊断列。 |

### WP4

| 文件 | 改动 |
|---|---|
| [zscope/core/validation/proofs.py](../../zscope/core/validation/proofs.py) | 只消费经独立重算、仍有效并与本候选绑定的四类确认收据。 |
| [zscope/core/validation/dynamic_reproduction.py](../../zscope/core/validation/dynamic_reproduction.py) | 提供对已有 UBSan 文本的定位和分类。 |
| [tests/test_cpp_memory_certificates.py](../../tests/test_cpp_memory_certificates.py) | 验证四类 V0 签发、过期构建、复制收据、近邻安全样例及已有 UBSan 日志。 |

### 交接

| 文件 | 改动 |
|---|---|
| [docs/modules/analysis-pipeline.md](../../docs/modules/analysis-pipeline.md) | 说明候选、证书、调查和假设消解的范围。 |
| [docs/modules/retrieval-backends.md](../../docs/modules/retrieval-backends.md) | 说明编译器函数载荷、Saber 输出和部分证据的处理。 |
| [docs/reports/README.md](../../docs/reports/README.md) | 加入本回执入口。 |
| `docs/reports/task1_cpp_memory_resource_selftest.md` | 记录实际修改、自测和边界。 |

## 原生工具

在仓库根目录的 WSL Bash 中执行。虚拟环境为 `/home/zeal/.venvs/zscope-audit-fixes-20261104`，Python 3.13.15。

```bash
source ~/.venvs/zscope-audit-fixes-20261104/bin/activate
python scripts/build_clang_indexer.py --llvm-prefix /usr/lib/llvm-18 --build-dir /tmp/zscope-task1-build --prefix /tmp/zscope-task1-native --jobs 2
/tmp/zscope-task1-native/bin/zscope-clang-indexer --version
sha256sum /tmp/zscope-task1-native/bin/zscope-clang-indexer
~/.local/svf/SVF-linux-x86_64/bin/saber --help 2>&1 | rg -- "-fileck"
```

编译器报告 Clang 18.1.3、协议 `zscope.clang-facts.v2`、整数版本 4，内存能力为 `zscope.memory-bounds-facts.v1`。最后一次重建二进制的 SHA-256 为 `102460ddb5be07aa6f8de77ddc32dc5716eb525993bd165f625543701f4ca94b`。新事实实现首次编译出现 LLVM JSON 对象复制错误，修正后编译及安装成功。文件检查器在本机帮助中的原文为：

```text
  -fileck                        - File Open/Close Detection
```

真实样例先以 LLVM 18 产生位码，再分别运行 Saber 检查器。泄漏样例产生文件告警，关闭样例没有产生。该版本在泄漏样例中没有列全跨函数端点，系统保存原文并标记 `partial`。完整端点的落库和候选回放另由带显式路径的解析样本验证。

## 规则目录

变更前取本任务开始时的工作区修订，变更后取本次自测的 catalog。未显式填写 `default_enabled` 的稳定规则按目录实际默认值显示。多 CWE 规则同时列出附加类别。规范实验规则的启用仍由 `rules.enabled_ids` 控制。

| id | CWE | status 前 → 后 | default_enabled 前 → 后 | revision 前 → 后 |
|---|---|---|---|---|
| `clang_cfg_acquire_without_release_on_exit` | CWE-401 | experimental → stable | false → true | 13 → 14 |
| `clang_cfg_external_size_allocation_without_limit` | CWE-770 | stable → stable | true → true | 9 → 10 |
| `clang_cfg_out_param_used_before_success_check` | CWE-252 | experimental → stable | false → true | 9 → 10 |
| `clang_cfg_parent_release_without_owned_member_cleanup` | CWE-401 | stable → stable | true → true | 9 → 10 |
| `clang_cfg_unlock_without_matching_lock` | CWE-832 | stable → stable | true → true | 11 → 12 |
| `clang_ast_command_string_control` | CWE-78 | stable → stable | true → true | 2 → 3 |
| `clang_ast_copy_size_relation` | CWE-125 | stable → stable | true → true | 2 → 3 |
| `clang_ast_format_string_control` | CWE-134 | stable → stable | true → true | 2 → 3 |
| `clang_ast_release_then_call_argument_use` | CWE-416 | stable → stable | true → true | 4 → 5 |
| `clang_ast_resource_balance_summary` | CWE-401 | stable → stable | true → true | 2 → 3 |
| `clang_ast_same_argument_released_twice` | CWE-415 | stable → stable | true → true | 3 → 4 |
| `clang_ast_unbounded_copy_sink` | CWE-125 | stable → stable | true → true | 2 → 3 |
| `error_probe_can_return_success` | CWE-252 | stable → stable | true → true | 9 → 10 |
| `write_without_sigpipe_handling` | CWE-404 | stable → stable | true → true | 9 → 10 |
| `clang_cfg_realloc_lost_original` | CWE-401 | experimental → stable | false → true | 10 → 11 |
| `zscope.c_cpp.cpp_clang_cfg.resource_family_release_mismatch` | CWE-762 | experimental → experimental | false → false | 7 → 8 |
| `zscope.c_cpp.cpp_clang_cfg.typed_resource_leak` | CWE-772 | experimental → experimental | false → false | 8 → 9 |
| `zscope.c_cpp.cpp_clang_cfg.waitpid_status_read_without_success_check` | CWE-457、CWE-252 | experimental → experimental | false → false | 1 → 2 |
| `clang_cfg_pointer_may_be_uninitialized_before_use` | CWE-824、CWE-457 | stable → stable | true → true | 9 → 10 |
| `clang_cfg_same_object_released_twice` | CWE-415 | experimental → stable | false → true | 10 → 11 |
| `clang_cfg_use_after_release` | CWE-416 | experimental → stable | false → true | 10 → 11 |
| `clang_cfg_alloc_result_deref_without_null_guard` | CWE-476 | experimental → stable | false → true | 10 → 11 |
| `clang_cfg_free_non_owner_pointer_expression` | CWE-590 | stable → stable | true → true | 7 → 8 |
| `clang_cfg_sizeof_index_write` | CWE-193 | stable → stable | true → true | 6 → 7 |
| `clang_cfg_fixed_byte_limit_before_spec_count_check` | CWE-131 | stable → stable | true → true | 7 → 8 |
| `clang_cfg_free_derived_pointer_alias` | CWE-590 | stable → stable | true → true | 7 → 8 |
| `clang_cfg_allocation_size_arithmetic_without_overflow_guard` | CWE-190 | stable → stable | true → true | 9 → 10 |
| `clang_cfg_negative_length_cast_to_size_t` | CWE-195 | stable → stable | true → true | 8 → 9 |
| `clang_cfg_slot_overwrite_without_existing_owner_cleanup` | CWE-401 | stable → stable | true → true | 9 → 10 |
| `caller_limit_indexes_fixed_local_array` | CWE-125 | stable → stable | true → true | 8 → 9 |
| `callback_allocator_pair_not_enforced` | CWE-762 | stable → stable | true → true | 6 → 7 |
| `zscope.c_cpp.cpp_clang_cfg.unsigned_underflow_before_sink` | CWE-191 | — → experimental | — → false | — → 1 |
| `zscope.c_cpp.cpp_clang_cfg.integer_truncation_before_sink` | CWE-197 | — → experimental | — → false | — → 1 |
| `zscope.c_cpp.cpp_clang_cfg.retained_slot_release` | CWE-672 | experimental → experimental | false → false | 1 → 2 |
| `zscope.c_cpp.cpp_clang_cfg.constant_array_bounds_violation` | CWE-119、CWE-125、CWE-787 | — → experimental | — → false | — → 1 |

资源计数规则沿用了目录中的正式 ID `clang_ast_resource_balance_summary`。配对检查使用 `callback_allocator_pair_not_enforced`，尺寸误算使用 `clang_cfg_fixed_byte_limit_before_spec_count_check`，有符号长度使用 `clang_cfg_negative_length_cast_to_size_t`。常量数组读写和定长复制新增一条默认关闭的规范规则，已有的 `buf[N]` 写入仍走原规则。以上均未修改资格注册表。

## 自测执行记录

每行对应一次 WSL 调用，耗时和结果来自该次 pytest 的最后一行。未在该行显示的通过、失败、跳过、取消选择项目均为零。各轮包含重复用例，不能累加成独立用例数。首轮使用原安装路径 `$HOME/.local/zscope-native-current/bin/zscope-clang-indexer`，其余需要 native 的检查均指向本次重建工具。Saber 专项另指定本机 Saber 和兼容的位码编译器。综合回归为 813 项通过。最终两组定向复查分别为 498 项（扫描入口、规则和实例隔离）及 250 项（V3 协议、事实和晋升），各轮覆盖有重叠。下列变量缩写只用于展开命令中的文件清单。

```bash
source ~/.venvs/zscope-audit-fixes-20261104/bin/activate
export Z_SCOPE_TEST_CLANG_INDEXER=/tmp/zscope-task1-native/bin/zscope-clang-indexer
export Z_SCOPE_TEST_SABER=$HOME/.local/svf/SVF-linux-x86_64/bin/saber
export Z_SCOPE_TEST_BITCODE_CLANG=/usr/lib/llvm-18/bin/clang
W1='tests/test_validation_pipeline.py tests/test_validation_runner.py tests/test_validator_v3_protocol.py tests/test_validator_investigation_session.py tests/test_review_fact_checks.py tests/test_raii_lifecycle.py tests/test_evidence_completion.py'
W2='tests/test_cpp_memory_native.py tests/test_clang_tooling_evidence.py tests/test_regex_candidates.py tests/test_rule_catalog.py tests/test_rule_runtime_governance.py tests/test_build_context.py tests/test_native_model_cache.py'
W3='tests/test_lifecycle_paths.py tests/test_retained_slot_teardown.py tests/test_svf_saber_parallel.py tests/test_svf_memory_budget.py tests/test_candidate_pipeline.py tests/test_candidate_build_identity.py'
ALL='tests/test_cpp_memory_native.py tests/test_cpp_memory_certificates.py tests/test_cpp_memory_families.py tests/test_cpp_memory_saber.py tests/test_cpp_memory_review.py tests/test_rule_catalog.py tests/test_rule_runtime_governance.py tests/test_rule_qualification.py tests/test_validator_v3_protocol.py tests/test_validator_investigation_session.py tests/test_review_fact_checks.py tests/test_raii_lifecycle.py tests/test_evidence_completion.py tests/test_validation_pipeline.py tests/test_validation_runner.py tests/test_lifecycle_paths.py tests/test_retained_slot_teardown.py tests/test_svf_saber_parallel.py tests/test_svf_memory_budget.py tests/test_svf_value_flow_candidates.py tests/test_candidate_pipeline.py tests/test_candidate_build_identity.py tests/test_native_model_cache.py tests/test_build_context.py tests/test_clang_tooling_evidence.py tests/test_regex_candidates.py tests/test_graph_candidates.py tests/test_hierarchical_discovery.py tests/test_config_v3.py'
```

| 命令 | 本次 pytest 输出 |
|---|---|
| `python -m pytest -q $W1` | 3 failed, 420 passed in 128.35s (0:02:08) |
| `python -m pytest -q tests/test_cpp_memory_review.py tests/test_validation_pipeline.py::test_validation_pipeline_accepts_engine_verified_rejection_proof tests/test_raii_lifecycle.py::test_real_standard_header_and_distinct_acquisitions tests/test_raii_lifecycle.py::test_real_candidate_consumes_raii_without_enabling_experimental_default` | 1 failed, 3 passed in 15.38s |
| `python -m pytest -q tests/test_cpp_memory_review.py tests/test_validator_investigation_session.py::test_source_bound_input_fact_and_tool_read_survive_runner_replay --showlocals` | 2 failed, 1 passed in 8.50s |
| `python -m pytest -q tests/test_cpp_memory_review.py -k current_compilation --pdb` | 1 failed, 1 deselected in 7.97s |
| `python -m pytest -q tests/test_cpp_memory_review.py tests/test_validator_investigation_session.py::test_source_bound_input_fact_and_tool_read_survive_runner_replay tests/test_validation_pipeline.py::test_validation_pipeline_accepts_engine_verified_rejection_proof tests/test_raii_lifecycle.py::test_real_candidate_consumes_raii_without_enabling_experimental_default` | 5 passed in 11.86s |
| `python -m pytest -q $W2` | 1 failed, 97 passed in 64.12s (0:01:04) |
| `python -m pytest -q tests/test_native_model_cache.py::test_native_format_move_reuses_model_and_replaces_old_calls` | 1 passed in 8.08s |
| `python -m pytest -q $W2` | 98 passed in 70.75s (0:01:10) |
| `python -m pytest -q $W1 tests/test_cpp_memory_review.py` | 1 failed, 429 passed in 142.02s (0:02:22) |
| `python -m pytest -q tests/test_svf_saber_parallel.py tests/test_svf_memory_budget.py tests/test_svf_build_identity.py tests/test_svf_value_flow_candidates.py tests/test_knowledge_db_ir_and_config.py tests/test_svf_cache.py` | 117 passed in 45.97s |
| `python -m pytest -q tests/test_cpp_memory_saber.py` | 3 passed in 7.04s |
| `python -m pytest -q tests/test_cpp_memory_native.py tests/test_validator_investigation_session.py::test_source_bound_input_fact_and_tool_read_survive_runner_replay` | 2 passed in 5.84s |
| `python -m pytest -q tests/test_cpp_memory_native.py tests/test_rule_catalog.py tests/test_validator_v3_protocol.py::test_validator_window_failure_keeps_facts_but_cannot_accept_earlier_decision` | 19 passed in 10.45s |
| `python -m pytest -q tests/test_cpp_memory_certificates.py tests/test_cpp_memory_native.py tests/test_rule_catalog.py` | 1 failed, 18 passed in 16.89s |
| `python -m pytest -q tests/test_cpp_memory_certificates.py tests/test_cpp_memory_native.py` | 2 passed in 13.06s |
| `python -m pytest -q $W3` | 3 failed, 105 passed in 36.43s |
| `python -m pytest -q tests/test_validator_v3_protocol.py tests/test_validator_investigation_session.py tests/test_hierarchical_discovery.py tests/test_rule_runtime_governance.py tests/test_rule_catalog.py` | 231 passed in 17.34s |
| `python -m pytest -q tests/test_instance_builtin_consumers.py tests/test_clang_ast_cfg_candidates.py` | 484 passed in 51.78s |
| `python -m pytest -q tests/test_cpp_memory_native.py tests/test_cpp_memory_certificates.py tests/test_candidate_build_identity.py::test_generators_only_bind_complete_unambiguous_current_facts tests/test_retained_slot_teardown.py::test_generic_completion_cannot_discharge_protocol_obligations tests/test_retained_slot_teardown.py::test_slice_only_gap_survives_empty_top_level_and_high_score` | 1 failed, 6 passed in 18.48s |
| `python -m pytest -q tests/test_cpp_memory_native.py tests/test_graph_candidates.py tests/test_retained_slot_teardown.py::test_generic_completion_cannot_discharge_protocol_obligations` | 33 passed in 21.78s |
| `python -m pytest -q tests/test_cpp_memory_native.py tests/test_cpp_memory_certificates.py tests/test_clang_ast_cfg_candidates.py` | 96 passed in 21.08s |
| `python -m pytest -q tests/test_cpp_memory_families.py tests/test_raii_lifecycle.py::test_default_native_leak_candidate_consumes_raii tests/test_cpp_memory_certificates.py tests/test_rule_catalog.py` | 1 failed, 20 passed in 20.43s |
| `python -m pytest -q --tb=short $ALL` | 1 failed, 812 passed in 273.82s (0:04:33) |
| `python -m pytest -q --tb=short tests/test_cpp_memory_native.py tests/test_cpp_memory_families.py tests/test_cpp_memory_certificates.py tests/test_cpp_memory_review.py tests/test_rule_catalog.py tests/test_rule_qualification.py tests/test_validator_investigation_session.py` | 152 passed in 33.54s |
| `python -m pytest -q --tb=short tests/test_cpp_memory_native.py tests/test_validation_runner.py::test_v3_tool_backed_fact_closure_reenters_promotion_policy tests/test_dynamic_reproduction.py::test_parse_asan_report_extracts_kind_site_and_allocation_frames tests/test_dynamic_reproduction.py::test_parse_tsan_report_extracts_data_race_and_object tests/test_dynamic_reproduction.py::test_parse_sanitizer_report_dispatches_by_provider_kind tests/test_dynamic_reproduction.py::test_report_text_that_only_mentions_the_error_word_is_not_a_finding tests/test_dynamic_reproduction.py::test_acceptance_disabled_runner_never_launches` | 7 passed in 7.52s |
| `python -m pytest -q --tb=short $ALL` | 813 passed in 295.50s (0:04:55) |
| `python -m pytest -q tests/test_agent_docs.py` | 6 passed in 2.60s |
| `python -m pytest -q --tb=short tests/test_cpp_memory_native.py tests/test_cpp_memory_families.py tests/test_instance_analysis.py::test_fast_static_pass_analyzes_shared_functions_once_per_build tests/test_instance_builtin_consumers.py` | 393 passed in 74.42s (0:01:14) |
| `python -m pytest -q --tb=short tests/test_cpp_memory_families.py tests/test_cpp_memory_certificates.py` | 3 passed in 16.37s |
| `python -m pytest -q tests/test_agent_docs.py tests/test_reproduction_identity_acceptance.py tests/test_reproduction_planner.py::test_build_receipt_conflict_is_refused` | 9 passed in 8.91s |
| `python -m pytest -q --tb=short tests/test_cpp_memory_native.py tests/test_clang_tooling_evidence.py tests/test_clang_ast_cfg_candidates.py tests/test_candidate_pipeline.py` | 1 failed, 106 passed in 19.58s |
| `python -m pytest -q --tb=short tests/test_cpp_memory_native.py tests/test_clang_tooling_evidence.py tests/test_clang_ast_cfg_candidates.py tests/test_candidate_pipeline.py` | 107 passed in 18.28s |
| `python -m pytest -q --tb=short tests/test_cpp_memory_native.py tests/test_clang_tooling_evidence.py tests/test_clang_ast_cfg_candidates.py tests/test_candidate_pipeline.py tests/test_instance_analysis.py::test_fast_static_pass_analyzes_shared_functions_once_per_build tests/test_instance_builtin_consumers.py` | 498 passed in 84.69s (0:01:24) |
| `python -m pytest -q --tb=short tests/test_validator_investigation_session.py tests/test_validator_v3_protocol.py tests/test_validation_runner.py` | 250 passed in 10.22s |
| `python -m pytest -q tests/test_agent_docs.py` | 6 passed in 2.44s |

### 编译与类型检查

在同一 WSL 环境中，逐一编译本任务涉及的 Python 文件。实际命令如下。

```bash
python -m compileall -f -q zscope/common/validator_protocol.py zscope/agents/validator_agent/agent.py zscope/agents/validator_agent/investigation.py zscope/core/validation/runner.py zscope/core/validation/condition_tasks.py zscope/core/validation/claims.py zscope/core/validation/evidence.py zscope/core/validation/review_checks.py zscope/retrieval/lifecycle_analysis.py zscope/reporting/issue_aggregation.py zscope/rules/validation_obligations.py tests/test_cpp_memory_review.py tests/test_validator_investigation_session.py tests/test_validator_v3_protocol.py tests/test_validation_pipeline.py tests/test_raii_lifecycle.py tests/test_validation_runner.py zscope/core/candidates/adapters.py zscope/rules/implementation.py zscope/semantics/compiler_fingerprint.py zscope/core/candidates/cpp_domains/protocol_ownership_logic.py zscope/core/candidates/cpp_domains/resource_lifecycle.py tests/test_clang_tooling_evidence.py tests/test_regex_candidates.py tests/test_cpp_memory_native.py zscope/core/candidates/cpp_domains/native_memory.py zscope/core/candidates/cpp_domains/memory_bounds_integer.py zscope/core/candidates/clang_ast_cfg.py zscope/retrieval/svf_runner.py zscope/retrieval/svf_parser.py zscope/retrieval/knowledge_db.py zscope/retrieval/svf_analyzer.py zscope/core/candidates/svf_value_flow.py zscope/core/validation/evidence_completion.py zscope/core/validation/pipeline.py tests/test_cpp_memory_saber.py tests/test_cpp_memory_families.py tests/test_knowledge_db_ir_and_config.py zscope/core/validation/proofs.py zscope/core/validation/dynamic_reproduction.py tests/test_cpp_memory_certificates.py
```

上面首次运行的命令返回 0。接入逐构建 callee 查询后，以及补充 C++ 证书后，各执行了一次下面的完整命令，两轮均返回 0，无错误输出。

```bash
python -m compileall -f -q zscope/common/validator_protocol.py zscope/agents/validator_agent/agent.py zscope/agents/validator_agent/investigation.py zscope/core/validation/runner.py zscope/core/validation/condition_tasks.py zscope/core/validation/claims.py zscope/core/validation/evidence.py zscope/core/validation/review_checks.py zscope/retrieval/lifecycle_analysis.py zscope/reporting/issue_aggregation.py zscope/rules/validation_obligations.py tests/test_cpp_memory_review.py tests/test_validator_investigation_session.py tests/test_validator_v3_protocol.py tests/test_validation_pipeline.py tests/test_raii_lifecycle.py tests/test_validation_runner.py zscope/core/candidates/adapters.py zscope/rules/implementation.py zscope/semantics/compiler_fingerprint.py zscope/core/candidates/cpp_domains/protocol_ownership_logic.py zscope/core/candidates/cpp_domains/resource_lifecycle.py tests/test_clang_tooling_evidence.py tests/test_regex_candidates.py tests/test_cpp_memory_native.py zscope/orchestration/parallel_analyzer.py zscope/core/candidates/cpp_domains/native_memory.py zscope/core/candidates/cpp_domains/memory_bounds_integer.py zscope/core/candidates/clang_ast_cfg.py zscope/retrieval/svf_runner.py zscope/retrieval/svf_parser.py zscope/retrieval/knowledge_db.py zscope/retrieval/svf_analyzer.py zscope/core/candidates/svf_value_flow.py zscope/core/validation/evidence_completion.py zscope/core/validation/pipeline.py tests/test_cpp_memory_saber.py tests/test_cpp_memory_families.py tests/test_knowledge_db_ir_and_config.py zscope/core/validation/proofs.py zscope/core/validation/dynamic_reproduction.py tests/test_cpp_memory_certificates.py
```

常规 Analyzer 的两个 matcher 入口接线后，又四次执行下面的最终范围命令，依次覆盖入口接线、真实调用图样例、受限语义以及源码位置回放。四轮返回码均为 0。

```bash
python -m compileall -f -q zscope/common/validator_protocol.py zscope/agents/validator_agent/agent.py zscope/agents/validator_agent/investigation.py zscope/core/validation/runner.py zscope/core/validation/condition_tasks.py zscope/core/validation/claims.py zscope/core/validation/evidence.py zscope/core/validation/review_checks.py zscope/retrieval/lifecycle_analysis.py zscope/reporting/issue_aggregation.py zscope/rules/validation_obligations.py tests/test_cpp_memory_review.py tests/test_validator_investigation_session.py tests/test_validator_v3_protocol.py tests/test_validation_pipeline.py tests/test_raii_lifecycle.py tests/test_validation_runner.py zscope/core/candidates/adapters.py zscope/rules/implementation.py zscope/semantics/compiler_fingerprint.py zscope/core/candidates/cpp_domains/protocol_ownership_logic.py zscope/core/candidates/cpp_domains/resource_lifecycle.py tests/test_clang_tooling_evidence.py tests/test_regex_candidates.py tests/test_cpp_memory_native.py zscope/orchestration/parallel_analyzer.py zscope/core/analysis/analyzer.py zscope/core/candidates/cpp_domains/native_memory.py zscope/core/candidates/cpp_domains/memory_bounds_integer.py zscope/core/candidates/clang_ast_cfg.py zscope/retrieval/svf_runner.py zscope/retrieval/svf_parser.py zscope/retrieval/knowledge_db.py zscope/retrieval/svf_analyzer.py zscope/core/candidates/svf_value_flow.py zscope/core/validation/evidence_completion.py zscope/core/validation/pipeline.py tests/test_cpp_memory_saber.py tests/test_cpp_memory_families.py tests/test_knowledge_db_ir_and_config.py zscope/core/validation/proofs.py zscope/core/validation/dynamic_reproduction.py tests/test_cpp_memory_certificates.py
```

在同一环境运行 `python -m mypy zscope` 的逐轮结果如下。

| 次序 | 返回摘要 |
|---|---|
| 1 | `Found 4 errors in 2 files (checked 397 source files)` |
| 2 | `Found 3 errors in 2 files (checked 398 source files)` |
| 3 | `Found 1 error in 1 file (checked 398 source files)` |
| 4 | `Success: no issues found in 398 source files` |
| 5 | `Success: no issues found in 398 source files` |
| 6 | `Success: no issues found in 398 source files` |
| 7 | `Success: no issues found in 398 source files` |
| 8 | `Success: no issues found in 398 source files` |
| 9 | `Success: no issues found in 398 source files` |
| 10 | `Success: no issues found in 398 source files` |

### 中途失败与修复

早期失败涉及环境中旧的索引器、规则修订号、源码事实缺少位置／构建、格式移动导致的语义指纹变化、工具窗口错误的归类、C++ 正常与异常退出边，以及留存槽专项义务被通用提示误填。编译器缓存、错误终态、对象路径和各项事实要求均有针对性修正。V0 用例还纠正了把测试输出目录误加入编译依赖拓扑的布置。综合回归中有一个 V3 正例固定在旧整数规则 revision 9，改成当前 revision 10 后保留了原先的严格确认断言。常规扫描入口的新增用例第一次获取实现时关闭了调用图上下文，因而未枚举被调函数；改为读取实际入口使用的完整实现及调用图后，入口和被调函数均命中相同的源码与构建身份。

## 验证范围与偏离

- **WP1** 的成员、失败分支、配额和所有权反证只撤销明确的原主张。跨函数上界支持同一翻译单元内可精确解析的静态 helper、无符号参数及一到两跳的简单检查。复杂分支、跨链接组证明、依赖运行时的偏移和不清楚的别名仍留待验证。wrapper 折叠用直接调用、相同构建及匹配的流签名；该组验证使用构造的候选记录。
- **WP2/WP3** 的七个 matcher 已接入编译器事实。资源获取/释放数量只产生候选；对象错配、指针偏移、跨函数容量、未检查返回等各按其能追踪的对象和路径工作。跨函数容量样例覆盖固定局部数组、已识别的输入长度、两跳传递和提前截断，对堆容量、间接调用和跨 TU 传播尚无同等覆盖。保留源码候选入口供缺少编译数据库的项目使用。真实 Saber 文件用例只验证了 `fopen`；未核实该版本能为 POSIX `open` 或任意跨函数程序产生完整路径。
- **WP4.1** 的四类证书均有实际签发用例。C 见证来自可独立重算的无分支、单活动块片段。涉及获取成功的签发支持有界正整数字面量 `malloc`、无参 `tmpfile`，以及基础类型的内置标量或小常量数组 `new`。C++ 允许在每个块只有一个正常后继时沿正常路径跟踪原始对象；实际验证了 `new[]/delete` 与 `new/free`。其他资源族可形成候选。证书用例包含数组读、写、固定长度复制、关闭／释放及未知调用转交。多分支泄漏和复杂 C++ 清理没有同等 V0 覆盖。
- **WP4.2** 已提供 `parse_ubsan_diagnostics` 对既有日志的独立解析，包括有符号溢出、空指针、对齐和越界，并保留读写方向不明的情况。自动构建和触发漏洞复现的工作流未实施，包括 ASan／UBSan 两 TU 复现、规划器自动真实链接及 `scan.reproduction: auto` 联动。相应主动执行套件和多 TU 动态正反例没有运行。
- **WP4.3** 已验证同一构建内“输入事实＋本轮源码观察→登记→回放→消解单项假设”。已验证仅含文件和行号的已知输入事实可以回放。工具观察记录区分源码全文摘要、索引给出的源码摘要与结构化观察摘要。假设消解要求本轮实际读到的源码行。无出处的引用、源码行不匹配、剩余假设仍会阻止确认。
- 开发方没有运行 Range、没有调用外部模型，也没有发布指标或签发最终验收。上述定向覆盖不能推导全项目的召回率、精度或性能。
