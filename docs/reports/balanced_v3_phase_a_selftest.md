# balanced / deep V3 Phase A 开发自检

2026-12-07 · WSL 2 Ubuntu · Python 3.13.15

本批覆盖 balanced 和 deep 的 `investigation_synthesis`。本地验收使用脚本化模型回复、真实的只读源码工具和编译测试项目。实际 token 降幅、供应商 KV 命中率和召回率由验收方在隔离 Range trial 中测量。

## WP-A1 · 稳定工具 schema 与消息前缀

- V3 终态工具的 `evidence_refs` 固定使用字符串数组，最多 32 项。每轮仍可新增工具证据和调查事实。裁决由本地处理器逐条校验引用，引用失效的条件提案会返回含具体 ID 的错误。V1/V2 的候选引用枚举沿用原协议。 [终态 schema](../../zscope/agents/validator_agent/agent.py#L725) · [终态验收](../../zscope/agents/validator_agent/investigation.py#L1487)
- balanced 和 deep 使用同一个 48,000 token 高水位。程序先按已有锚点折叠旧工具正文，再测量当前发送副本。超过高水位且已有四个以上 assistant 轮次时，才把锚点推进到倒数第三个 assistant 位置。原始对话、证据目录和读取收据继续供复核。 [消息投影](../../zscope/agents/validator_agent/investigation.py#L973)
- 回归比较同一会话新增 `TOOLFACT` 和 `FACT_V3` 前后的工具 schema 字节，覆盖失效条件引用、低水位追加、高水位折叠、下一轮前缀稳定及折叠后的证据闭合。 [工具 schema](../../tests/test_condition_tasks.py#L95) · [失效条件引用](../../tests/test_condition_tasks.py#L350) · [折叠与复核](../../tests/test_balanced_optimization.py#L833)

## WP-A2 · 终态内联登记事实

- 普通 V3 可在一次 `emit_validator_result_v3` 调用中附带最多 8 条 `recorded_facts`。每条事实复用独立事实工具的参数和证据校验。终态、整批事实、所选条件提案及条件方向都通过后，才登记事实并把 `FACT_V3_*` 合入裁决引用。独立登记工具继续服务于调查中途。 [字段契约](../../zscope/agents/validator_agent/investigation.py#L279) · [终态提交](../../zscope/agents/validator_agent/investigation.py#L1487)
- 回归用有构建绑定的读取收据验证 `assumption_witness`、`rule_witness` 和正证复放。反证用例比较独立与内联登记生成的事实如何通过语义反证复放。无效事实、错误引用、超过 32 项的引用、无效裁决、冲突条件及失败的条件提案均不能留下部分已登记的事实。最终裁决只保存绑定后的引用。 [原子失败](../../tests/test_condition_tasks.py#L437) · [假设与正证](../../tests/test_validator_investigation_session.py#L935) · [规则见证](../../tests/test_balanced_optimization.py#L1289) · [反证复放](../../tests/test_validation_runner.py#L2834)

## WP-A3 · 首轮源码和符号预取

- 查询重放之后，通过现有 `read_code` 入口读取候选函数。能唯一匹配时使用真实 `zs1:` ID，缺少精确符号时使用相对路径和候选行附近的窗口。已有重放结果覆盖相同区间时，直接使用这次重放的证据编号。候选、最多 8 个调用者及 12 个被调用者的可用符号随首轮用户消息发送。完整源码读到后，发送副本中的重复源码改用引用，保留候选函数之外的原有片段。 [入口](../../zscope/agents/validator_agent/agent.py#L755) · [预取](../../zscope/agents/validator_agent/investigation.py#L1168) · [切片副本](../../zscope/agents/validator_agent/investigation.py#L1461)
- 小定义限于候选的项目内直接被调用函数和其源码用到的宏。每个定义最多 25 行，最多发起 6 次小定义读取，合计最多 120 行。直接小函数优先，其次是以调用形态出现的函数式宏，最后是对象式宏。同一类按文件和定义位置排序。预取先于第 1 轮进展计数，读操作进入工具次数统计。常规查询优先进入跨会话查询计划，预取查询在作为当前条件依据时才补入剩余名额。 [计数](../../zscope/agents/validator_agent/agent.py#L838)
- 回归通过真实 `SymbolCatalog`、`ReadCodeTool` 和 `QueryCodeGraphTool` 验证首轮源码、读取收据、依赖摘要、符号定位、两种预取上限、重放去重和连续三轮无进展停止。只读工具缺少符号目录时保留正常调查流程。 [首轮集成](../../tests/test_validator_investigation_session.py#L1305) · [无目录](../../tests/test_validator_investigation_session.py#L1583)

## WSL pytest

指定的 10 个测试模块全部通过，`605 passed in 129.66s`，跳过 0 项。文档检查与最后一轮预取专项复查合计 `8 passed in 12.33s`，其中 6 项文档检查、2 项源码预取。

在 WSL 2 Ubuntu 的 `~/.venvs/zscope-balanced-batch3b1-20261207-03` 中执行。编译测试使用现有 Clang 18 工具链与本地原生索引器，Saber 用例使用本地 Saber。

```bash
export PATH="/tmp/zscope-b3b-precision.drUram/final-build:/usr/lib/llvm-18/bin:/usr/local/bin:/usr/bin:/bin"
source ~/.venvs/zscope-balanced-batch3b1-20261207-03/bin/activate
export Z_SCOPE_TEST_CLANG_INDEXER=/tmp/zscope-b3b-precision.drUram/final-build/zscope-clang-indexer
export Z_SCOPE_TEST_SABER="$HOME/.local/svf/SVF-linux-x86_64/bin/saber"
python -m pytest -q -ra \
  tests/test_validator_investigation_session.py tests/test_balanced_optimization.py \
  tests/test_condition_tasks.py tests/test_validator_v3_protocol.py \
  tests/test_validator_decision_protocol.py tests/test_validator_contract_review.py \
  tests/test_validator_terminal_runtime_review.py tests/test_batch3a_validation.py \
  tests/test_batch3b_validation.py tests/test_validation_runner.py
python -m pytest -q tests/test_agent_docs.py \
  tests/test_validator_investigation_session.py::test_local_prefetch_reads_current_symbols_and_completes_in_one_model_turn
```

## WSL mypy

同一虚拟环境使用 mypy 1.19.1。明确列出的 6 个改动文件共 0 个错误，输出为 `Success: no issues found in 6 source files`。本次使用 `--follow-imports=silent` 限定诊断范围，默认跟踪导入还会报告该虚拟环境中 Wiki 转换器的依赖和类型存根缺失。

```bash
python -m mypy --follow-imports=silent \
  zscope/agents/validator_agent/agent.py zscope/agents/validator_agent/investigation.py \
  tests/test_validator_investigation_session.py tests/test_balanced_optimization.py \
  tests/test_condition_tasks.py tests/test_validation_runner.py
```

## WP-A3 验收前修补

- 项目内的声明路径找不到精确匹配时，先尝试使用可匹配的 Clang USR 消歧，再要求存在唯一的项目内定义。系统头文件路径仍会被拒绝。候选自身按文件和已知行号定位。真实 Clang 测试验证头文件声明能定位并预取另一编译单元中的定义。 [符号解析](../../zscope/agents/validator_agent/investigation.py#L1239) · [跨编译单元测试](../../tests/test_validator_investigation_session.py#L1488)
- 有编译依赖表时，只读取依赖表中的宏。缺少依赖表时，只读取候选文件和 `CMakeFiles` 之外的项目头文件中的宏。测试覆盖无关 C 文件的 `#define const`、当前依赖之外的头文件、只出现名字或字符串的函数式宏，以及直接小函数占满预取名额的情形。首轮 `reads` 只传证据引用、源码和定位等信息，测试通过 `current_read_line` 核验后端仍持有有效的读取收据。 [宏筛选](../../zscope/agents/validator_agent/investigation.py#L1393) · [排序](../../zscope/agents/validator_agent/investigation.py#L1347) · [首轮负载](../../zscope/agents/validator_agent/investigation.py#L1312)

### WSL pytest

沿用上面的 WSL 虚拟环境和 Clang 索引器。调查会话模块 `133 passed in 37.98s`，文档检查 `6 passed in 2.63s`。

```bash
python -m pytest -q -ra tests/test_validator_investigation_session.py
python -m pytest -q tests/test_agent_docs.py
```

### WSL mypy

两个改动的 Python 文件共 0 个错误。

```bash
python -m mypy --follow-imports=silent \
  zscope/agents/validator_agent/investigation.py tests/test_validator_investigation_session.py
```

## Phase A.1 · 构建作用域下的首轮预取

Phase A 的 Range trial 中，355 个 V3 会话全部回退到了候选行附近的窗口。本次用实际编译、链接的多文件 C 工程验证同一条生产工具链：`ScopedCodeIndex` → `build_tool_registry` → `ReadCodeTool` → `InvestigationSession`。三组用例中的符号目录都为空。

| 链接条件 | 首轮实际结果 |
| --- | --- |
| 同一 `helper.c` 有两个编译变体，实际链接其中一个 | 完整读取 `candidate.c` 第 3–34 行。随后依次读取同文件的 `local`、已链接变体的 `helper`、两行函数式宏 `SAFE_FREE`、对象式宏 `VALUE`。共 5 条带构建收据的读取。 |
| 没有链接记录，全项目仅有一个匹配 USR | 跳过跨 TU 的 `helper`。候选源码直接引用本次重放的完整读取，同文件的 `local` 和两个宏各读一次。 |
| 两个真实链接目标分别选择不同的 `helper` 变体 | 跳过跨 TU 的 `helper`。完整读取候选、同文件的 `local` 和两个宏。 |

覆盖完整候选后，首轮发送副本用同一个 `TOOLFACT_*` 替代重复函数正文，并保留片段里位于函数外的 `main`。每条新预取源码的摘要均与收据版本相符，`current_read_line` 可按候选构建核验。首轮消息使用相对路径、行号和文本搜索提示，内部收据保存在后端。宏的定义坐标来自该函数在当前构建中的实际展开记录，测试包含未启用的同名宏、未包含的头文件以及 CMake 的编译器识别源码。[真实编译用例](../../tests/test_validator_investigation_session.py)

源码访问规则已排除 `.zscope-link-targets/` 和 `.zscope_conversations/`。回归逐项检查路径授权、文本搜索和文件读取。[源码搜索用例](../../tests/test_source_search.py)

### WSL pytest 回归

沿用上述 Linux 虚拟环境和原生索引器，编译器为 Ubuntu Clang 18.1.3。下列命令覆盖用户指定的六个模块，以及文本搜索和证据工具模块。

```bash
python -m pytest -q -ra --tb=short \
  tests/test_instance_analysis.py tests/test_validator_investigation_session.py \
  tests/test_balanced_optimization.py tests/test_condition_tasks.py \
  tests/test_candidate_build_identity.py tests/test_validation_runner.py \
  tests/test_source_search.py tests/test_evidence_tools.py
```

最终在同一次 WSL 运行中得到 **433 passed in 375.08s**，8 个模块全部通过，跳过 0 项。覆盖三个真实链接场景、内部目录排除、指定的构建隔离回归，以及缓存复用与全新扫描的比较。

首次回归有 2 项失败。模拟模型现从首条用户消息读取请求，后续轮次提醒可以独立追加。离线分层发现按实际缺口返回 `complete` 或 `complete_with_gaps`。这两项用例均已在上述整批运行中通过。

缓存复用测试的 C 样例固定分配 1 字节，使 `free(p)` 修复的是唯一待验证的泄漏。原样例的 `malloc(n)` 在释放后仍会产生独立的 `resource_allocation_without_limits` 候选。新增断言要求两个编译变体在冷启动及源码变更后均产生 `model_gap` 的泄漏候选。去重时，原生规则的 `memory_leak` 和模拟模型的 `resource_leak` 可指向同一处分配。原有断言继续核对修复后候选撤销、缓存与全新扫描结果一致，以及实际调用次数和 token 开销。[实例分析回归](../../tests/test_instance_analysis.py)

### WSL mypy

纳入 `test_instance_analysis.py` 后，本批改动的 8 个 Python 文件通过类型检查，输出为 `Success: no issues found in 8 source files`。

```bash
python -m mypy --follow-imports=silent \
  zscope/retrieval/instance_index.py zscope/tools/read_code.py zscope/tools/source_access.py \
  zscope/agents/validator_agent/investigation.py zscope/agents/validator_agent/agent.py \
  tests/test_source_search.py tests/test_validator_investigation_session.py tests/test_instance_analysis.py
```
