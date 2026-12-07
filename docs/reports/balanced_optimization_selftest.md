# balanced 优化开发自测

2026-12-05，WSL Ubuntu。范围对应 balanced 优化 v2 的 B1a、B3a、B5a。

## 实现与回归范围

| 工作包 | 实现 | 针对性检查 |
| --- | --- | --- |
| B1a | 精确实例按作用域完成准备与 V0，后续工作共用扫描级 Validator 队列。主线程按原作用域顺序归并，排序只影响任务启动顺序。 | 6 个实例在 4 个 worker 上并发处理，模拟调用每条 150 ms。检查归并顺序、异常终态、两种 BuildContext 的绑定与释放、独立缓存、取消传递和队列排空。 |
| B3a | 规范化冻结候选和后端行的映射字段，缺失的后端记录通过结构化覆盖状态表达。balanced V1 首轮输出预留 12,288 Token 或更高的现有模型配置。完全相同的成功只读查询复用本会话的原 `TOOLFACT`。 | 模拟了旧冻结记录的非映射数据和空后端行。重放截断后的一次结构化重试。重复读返回原引用，并通过 V3 事实入账。历史日志只保留异常类，无法据此归因每次历史异常的具体字段。 |
| B5a | V3 获取当前 BuildContext 内可核验的直接调用和局部 CFG 守卫，并追查调用方契约或描述符可达范围。裁决仍明确请求的事实会保留为缺口。 | 用 Clang 真实编译的 C 样例覆盖全局回调借用、共享指针发布和条件关闭描述符三个机制。用受控模型裁决验证事实入账及晋升，覆盖异构建、证据仍缺失和阻断证据。 |

改动入口为 [扫描编排](../../zscope/orchestration/parallel_analyzer.py)、[Validator runner](../../zscope/core/validation/runner.py)、[初审 Agent](../../zscope/agents/validator_agent/agent.py)、[调查会话](../../zscope/agents/validator_agent/investigation.py)、[静态结果工具](../../zscope/tools/static_findings.py)和[证据补全](../../zscope/core/validation/evidence_completion.py)。专项回归在 [Batch 1 测试](../../tests/test_balanced_optimization.py)。

## 归档证据回放

只读回放 `balanced-trial-deepseek-v4.1-flash-20261205-01/run-01` 的三个原始 V3 裁决，没有重新调用模型。RANGE-022、RANGE-053 仍请求 `caller_contract`，ISSUE44-007 仍请求 `value_range`。三个归档裁决均为 `uncertain`，仍保留复核状态。真实编译样例验证存在当前证据时可走完整晋升链路。

## WSL 检查

- 使用 WSL Ubuntu、Python 3.13，以及真实的 Clang 18.1.3 索引器与 Saber。
- Batch 1 指定回归，加证据工具和真实实例验证入口，共 472 项通过。
- 真实实例入口切换到 balanced 的补充验证通过，统一队列覆盖 3 个构建中的 6 个实例作用域，逐作用域缓存相互独立。
- 扩大回归首次有两个实例用例因测试运行期间格式化被哈希的执行源码，触发依赖当前性检查。改动前对照和源码编辑结束后的工作区复跑均为 2 项通过。
- 6 个改动产品文件按项目默认配置运行 `mypy`，零错误。
- 6 个产品文件与专项测试使用 `mypy --follow-imports=silent`，零错误。`compileall -f -q` 通过。

## 验收边界

开发检查使用 WSL Linux 虚拟环境。实际墙钟、Token、异常与截断次数，以及默认和复核视图的真阳性逐 ID 增减由后续 balanced 冷启动 trial 核验。本轮没有运行完整 Range Benchmark。

## B1 trial 反馈补丁

归档 `balanced-trial-deepseek-v4.1-flash-20261205-b1/run-01` 的扫描用时 2.02 小时。验证队列启动到首批模型请求相隔约 5 分 40 秒。以下为收到这轮反馈后的开发验证。

- 从归档工具会话取出全部 13 组 `query_static_findings` 原始参数，在实际编译的小型 C 工程上，经 `ToolsRuntime` 和真实 `ScopedCodeIndex` 离线重放。5 次有效请求都返回带覆盖信息的 `partial`，8 次无效符号 ID 都返回 `invalid_symbol_id`。独立回归验证冻结候选仅来自固定构建，宏、类型和全局变量的项目级索引均保持隔离。
- 归档中的 3 个 V3 异常发生在第 14 或 15 轮。两份截断应答尝试登记事实，一份尝试读取源码，工具循环在执行这些调用前结束。将三份原始截断应答分别输入修复后的会话，使用受控的 `uncertain` 补答，三次均通过原有裁决校验。报告回归验证成功补答后的协议异常数为 0，引用外部证据、再次截断或补答失败时仍计 1 次异常。
- 无新增证据的停止条件现在优先于重复查询复用。缺少目标函数体时，补证流程返回空结果，保留原证据缺口。
- WSL 针对性回归共 425 项通过，其中 Saber 用例在指定本地 Saber 后单独通过。6 个涉及的产品文件通过 `mypy`，改动的 Python 文件通过 `compileall`。修复后的 DeepSeek 完整 trial 及召回、误报、耗时对照仍待验收方实测。

## Batch 2 与 Batch 1 跨档位放开

2026-12-05，WSL Ubuntu，Python 3.13.15，Clang 18.1.3。归档短名 `01` 和 `b1` 分别表示 `test/range/benchmark-artifacts/balanced-trial-deepseek-v4.1-flash-20261205-01/run-01` 和同目录的 `…-20261205-b1/run-01`。

### 离线回放和预算校准

从 `score.json` 的匹配索引回连解码后的 `report.json`，按 candidate UID 关联候选终态、V1 的 `cheap_validation` 和保存的调查会话。有效 FP 取评分文件的 `false_positive_issue_records`。轮数取各 V3 会话的迭代数。Token 按会话累计，重复出现的候选保留各自独立会话。两份归档分别有 **408 / 381** 次 V3 会话，`llm_usage_events.jsonl` 中相应的 **3,930 / 3,848** 条调用合计 **97,705,941 / 90,300,981** 输入 Token，与会话索引逐档合计一致。下表只列与校准有关的分类，各行可能包含同一会话。

| V3 会话类别 | 01 数量 | 01 轮数 P50/P90/P95/最大 | b1 数量 | b1 轮数 P50/P90/P95/最大 | 01 输入 Token P50/P90 | b1 输入 Token P50/P90 |
| --- | ---: | --- | ---: | --- | ---: | ---: |
| 匹配 TP 的全部会话 | 49 | 12/17/18/19 | 37 | 13/21/23/29 | 315,328/512,159 | 313,380/651,197 |
| 其中 critical | 2 | 13/14/14/14 | 2 | 11/21/21/21 | 316,681/325,972 | 511,764/651,197 |
| 其中 high | 34 | 12/17/18/19 | 22 | 13/18/19/23 | 315,328/528,850 | 305,020/614,581 |
| 其中 medium | 13 | 11/14/18/18 | 13 | 12/21/29/29 | 287,302/477,746 | 308,676/636,181 |
| V1 拒绝后 V3 翻盘，high | 4 | 11/16/16/16 | 2 | 12/15/15/15 | 282,319/628,537 | 402,987/422,985 |
| V1 拒绝后 V3 翻盘，medium | 2 | 9/10/10/10 | 4 | 11/29/29/29 | 183,397/265,126 | 354,811/927,602 |
| 最终被拒 | 267 | 8/13/15/20 | 240 | 8/13/14/23 | 144,552/353,821 | 135,645/298,870 |
| 有效 FP | 53 | 13/17/21/22 | 49 | 14/18/20/23 | 360,226/697,830 | 360,209/521,579 |

分位数使用最近秩。翻盘行逐会话核对了有效终端工具的 `verified` 裁决。两次均没有 critical 的 V1 拒判翻盘会话。以下括号为轮数。

- 01 的 high 为 RANGE-001（16）、RANGE-041（12）、REAL-018（11）、RANGE-007（6），medium 为 ISSUE42-001（9）、ISSUE42-025（10）。
- b1 的 high 为 RANGE-041（12）、REAL-004（15），medium 为 ISSUE42-025（21）、ISSUE42-001（11）、ISSUE42-022（8）、ISSUE44-007（29）。REAL-018 只在 01 的匹配 TP 中出现。
- REAL-018 的 V1 只解释了空分配时的失败出口。调查读到分配包装器和调用方，证实成功路径取得堆对象，输出参数只接收整型值，正常返回前没有释放。空指针守卫只能解释失败出口。RANGE-041、ISSUE42-025 等还依赖回调锁或对象发布证据。这些义务均不在本批直拒范围。
- 两份归档的真拒绝里，`_extract_payload`、`_serialize_task` 有一类把 `if (!*out)` 中读取输出槽本身认作解引用分配结果。新门禁需要本构建内一致的分配、写入位置、对象 USR、同块顺序、守卫和失败出口，且被指控的使用点必须就是该检查。若被指控的是后面的读写，仍需证明该具体路径。归档中的包装器有时需要检查另外的函数，未能证明其语义时继续调查。本轮记录的是匹配的事实条件，历史裁决缺少新增的 `LOCAL_` 引用，不能直接据此计作已节省的 V3。
- 另一类真拒绝需要看函数声明才能区分指针返回与整数转换。当前门禁也保留这类跨函数或 critical 候选。可闭合的常量溢出反例另外用真实 Clang 检查精确表达式、运算宽度和目标宽度。

| balanced 调查情形 | 轮数上限 | 累计输入加输出软提示 |
| --- | ---: | ---: |
| critical | 24 | 700,000 |
| high 或等级未知，基础 / 扩大调查 | 20 / 24 | 600,000 / 700,000 |
| medium、low，基础 / 扩大调查 | 14 / 22 | 350,000 / 600,000 |
| 尚未解决的 V1 拒判或调查前的拒判 | 30 | 900,000 |

至少缺两类事实，或 V1 给出 `uncertain / no_evidence_gain` 且进入调查时没有具体缺口，使用扩大调查档。用户配置的较低上限仍生效。最长翻盘 ISSUE44-007 累计用到 945,282 Token，因此软提示之后仍可补查。

逐条读取 V3 第一轮请求的缺口清单，并回连 V1 停止原因。初版基础预算会提前结束 01 的 ISSUE43-007（18 轮），以及 b1 的 REAL-015（23）、ISSUE44-004（20）、ISSUE42-003（16）。四项的 V1 都未获得新证据，且缺口清单为空。最终通用策略为这一类开放调查留出额外轮数。按归档输入复算，**49/49 和 37/37 个匹配 TP 会话**都容纳在各自上限内，其中包括已核对终端裁决的 12 次拒判翻盘。

把新上限对照全部 408/381 个历史会话的原轮数，超过硬上限的分别有 0/1 个，后者最终被拒。按原始累计总 Token，达到软提示的分别有 6/7 个会话，其中后一次有 3 个匹配 TP。这个回放说明，单靠裁短长尾，对这两份历史扫描能节省的轮次有限。队列并发、镜像共享、局部直拒和旧正文折叠的实际影响要分别看 trial 的记录。

另将两条历史翻盘会话的实际请求副本交给本批折叠函数。计量单位为各轮请求反复携带的工具正文字符，包含重复发送的同一段内容。

| 会话 | 原始工具正文字符 | 折叠后减少的字符 | 折叠条次 / 不同 TOOLFACT |
| --- | ---: | ---: | ---: |
| 01 REAL-018，11 轮 | 307,979 | 98,928（32.1%） | 15 / 3 |
| b1 ISSUE44-007，29 轮 | 1,517,246 | 547,718（36.1%） | 153 / 15 |

这里没有重跑模型。计费 Token 与折叠后的实际裁决由隔离 trial 验证。

### 档位矩阵

| 行为 | fast | balanced | deep |
| --- | --- | --- | --- |
| 跨 scope 队列、原顺序收尾、当前构建校验 | 开 | 开 | 开，含关联候选 |
| C/C++ 唯一白名单镜像共享 | 开 | 开，延后前已分预算 | 逐项验证 |
| V1 输出预留 / 精简指令 | ≥12,288 / 原指令 | ≥12,288 / 开 | ≥12,288 / 开 |
| V3 终结截断重试、已登记成功只读查询复用、定向补证 | 无常规 V3 | 开 | 开 |
| 新规则级 V1 直拒、风险预算、旧工具正文折叠 | 沿用原局部策略 | 开 | 独立调查，默认 50 轮 |
| 结果缓存 | 扫描级，锁与在途合并，键含构建 | 调度实例独立 | 沿用原复用条件 |

两个 FP 规则的正向确认条件覆盖所有档位。`error_probe_can_return_success` 保持 ID，revision 11 → 12。`clang_cfg_external_size_allocation_without_limit` 保持 ID，revision 13 → 14。fast 结果缓存协议更新为 v21，避免把旧条件下的裁决当作新条件的结果。

### 真实编译和协议用例

- 真实 Clang 在独立临时工程中编译 C 文件并生成索引。错误状态正例覆盖失败分支跳过输出写入后继续消费同一输出，以及失败分支跳过持久状态写入、另一次操作读取同一状态、最终错误被成功返回值覆盖。后续仅消费独立输入，或接收该参数却总是返回零时，保留待查。
- 尺寸正例覆盖由套接字输入直接驱动 `malloc`、输入数量乘固定元素宽度驱动 `calloc`。纯包装器的可归属调用移到调用点，常量调用和已证明的小上界不产生该候选。函数取址、来源未知和上界检查后又修改变量的调用保留待查。局部小上界采用 4,096 字节，按实际分配因子换算。两个规则的正反例均经过证据投影和最终裁决。原生证据只证明一半时，模型须为两项条件各登记不同的当前源码完整行。用同一条失败返回重复充当“错误发生”和“错误后果”，会保留待查。ISSUE43-014 的 ground truth 另含逐段打开描述符，其最终匹配仍需独立 trial 核对。
- 主项确认时只共享合格镜像。主项被拒或待复核时，balanced 镜像用自己的预算与调查收据，经真实裁决管线确认。deep 两项独立。并发缓存测试让两个相同构建、一个不同构建同时申请同一 cluster，验证前者只有一个计算者，后者独立。
- 旧轮折叠验证保留 TOOLFACT、源码位置、可复用观测及 V3 事实闭包。软提示、截断、关闭 thinking 后的终端补发均经过离线协议测试。有效补发的异常数为零，错误引用、再次截断或调用失败会留下可审计的异常。

### 本批文件

| 路径 | 修改文件 |
| --- | --- |
| `native/clang-indexer/` | `main.cpp`、`ProgramEvents.h`、`MemoryBoundsFacts.h` |
| `zscope/orchestration/`、`zscope/config/`、`zscope/framework/` | `parallel_analyzer.py`、`config.py`、`llm_client.py` |
| `zscope/agents/validator_agent/` | `agent.py`、`investigation.py` |
| `zscope/core/candidates/` | `decision_facts.py`、`cpp_domains/protocol_ownership_logic.py`、`cpp_domains/memory_bounds_integer.py`、`cpp_domains/native_memory.py` |
| `zscope/core/validation/` | `runner.py`、`pipeline.py`、`claims.py`、`evidence.py`、`evidence_completion.py`、`review_checks.py` |
| `zscope/rules/` | `validation_obligations.py`、`builtin_catalog.yaml` |
| `tests/` | `test_balanced_optimization.py`、`test_validation_runner.py`、`test_validator_v3_protocol.py`、`test_validator_terminal_runtime_review.py`、`test_escalation_observability.py`、`test_clang_ast_cfg_candidates.py` |
| `docs/` | `modules/execution-orchestration.md`、`modules/analysis-pipeline.md`、`modules/agent-runtime.md`、本回执 |

### WSL 命令与回执

| 最终检查 | 结果 |
| --- | --- |
| Clang 18 原生索引器配置及 Ninja 构建 | 成功，测试使用本批编译产物 |
| 指定的 20 个 pytest 模块 | **771 passed**，171.66 秒，零失败、零跳过 |
| 规则目录、验证义务、原生内存事实、复核、调用识别和 deep 编排的补充检查 | **70 passed**，25.28 秒，零失败、零跳过 |
| 产品 mypy / 产品加测试 mypy | 16 / 22 个文件，均为零错误 |
| compileall 与改动差异的空白检查 | 退出码 0 |

以下在仓库根目录的 WSL Bash 中执行。测试使用本次从源码构建的 helper 和已安装的真实 Saber。将本批路径列为数组即可重跑同一组检查。

```bash
source ~/.venvs/zscope-balanced-batch1-20261205-01/bin/activate
export PATH=/usr/lib/llvm-18/bin:$PATH
export Z_SCOPE_TEST_CLANG_INDEXER=/tmp/zscope-b2-native/zscope-clang-indexer
export Z_SCOPE_TEST_SABER=~/.local/svf/SVF-linux-x86_64/bin/saber
cmake -S native/clang-indexer -B /tmp/zscope-b2-native -G Ninja \
  -DCMAKE_CXX_COMPILER=clang++-18 -DCMAKE_C_COMPILER=clang-18 \
  -DLLVM_DIR=/usr/lib/llvm-18/lib/cmake/llvm -DClang_DIR=/usr/lib/llvm-18/lib/cmake/clang
cmake --build /tmp/zscope-b2-native
regression=(
  tests/test_validation_runner.py
  tests/test_validation_context_workers.py
  tests/test_validation_build_scope.py
  tests/test_validation_pipeline.py
  tests/test_validation_claims.py
  tests/test_autonomous_validation.py
  tests/test_depth_scoped_flags.py
  tests/test_escalation_observability.py
  tests/test_evidence_completion.py
  tests/test_promotion_review_reason.py
  tests/test_needs_review_sub_states.py
  tests/test_validator_investigation_session.py
  tests/test_validator_v3_protocol.py
  tests/test_validator_v3_wire.py
  tests/test_validator_terminal_runtime_review.py
  tests/test_core_tool_runtime_review.py
  tests/test_fast_precision_optimization.py
  tests/test_clang_ast_cfg_candidates.py
  tests/test_balanced_optimization.py
  tests/test_agent_docs.py
)
product=(
  zscope/agents/validator_agent/agent.py
  zscope/agents/validator_agent/investigation.py
  zscope/config/config.py
  zscope/core/candidates/cpp_domains/memory_bounds_integer.py
  zscope/core/candidates/cpp_domains/native_memory.py
  zscope/core/candidates/cpp_domains/protocol_ownership_logic.py
  zscope/core/candidates/decision_facts.py
  zscope/core/validation/claims.py
  zscope/core/validation/evidence.py
  zscope/core/validation/pipeline.py
  zscope/core/validation/review_checks.py
  zscope/core/validation/runner.py
  zscope/framework/llm_client.py
  zscope/orchestration/parallel_analyzer.py
  zscope/rules/validation_obligations.py
  zscope/core/validation/evidence_completion.py
)
changed_tests=(
  tests/test_balanced_optimization.py
  tests/test_validation_runner.py
  tests/test_validator_v3_protocol.py
  tests/test_validator_terminal_runtime_review.py
  tests/test_escalation_observability.py
  tests/test_clang_ast_cfg_candidates.py
)

python -m pytest -q -rs --tb=short "${regression[@]}"
python -m pytest -q -rs --tb=short tests/test_rule_catalog.py tests/test_validation_obligations.py \
  tests/test_cpp_memory_native.py tests/test_cpp_memory_review.py tests/test_cfg_declarator_calls.py \
  tests/test_parallel_shared_semantics.py::test_instance_validation_checks_current_inputs_and_discovers_before_freeze
python -m mypy "${product[@]}"
python -m mypy --follow-imports=silent "${product[@]}" "${changed_tests[@]}"
python -m compileall -f -q "${product[@]}" "${changed_tests[@]}"
```

普通规则目录加载验证了两个新 revision 都沿用 `legacy_stable_pending`，外部资格仍为 `pending`。额外尝试全目录正式发布资格检查时，既有 `zscope.c_cpp.cpp_clang_cfg.unsigned_underflow_before_sink` revision 3 缺少资格记录，检查在此停止。该规则和资格注册表均未在本批修改。

扫描耗时、实际截断与协议异常数、有效 FP、逐 ID 召回和 F1 留待隔离的 balanced、fast 各一次 trial 实测。本批只读使用已有 Range 产物。

## Batch 2 事实登记修复（2026-12-06）

复核 `balanced-trial-deepseek-v4.1-flash-20261205-b2/run-01` 归档时，两条规则共 60 个 V3 调查会话，其中 52 个会话累计出现 254 次相同的假设校验报错。原报告中的 16 次协议异常均经过强制收尾和末轮工具拒绝，其中 `error_probe_can_return_success` 占 6 次，`clang_cfg_external_size_allocation_without_limit` 占 10 次。

在 WSL 中用原始参数、当时已取得的证据引用和保留的构建回放了这些登记。重新读取了 187 份源码证据，逐份核对文件、行范围、源码内容、修订及构建身份后更新读取收据。

| 原始登记 | 次数 | 修复后回放 |
|---|---:|---|
| 仅附源码行，未指定规则条件 | 237 | 全部登记成功。132 次支持、92 次反驳、13 次未指定方向 |
| 指定规则条件并反驳 | 16 | 全部登记为反驳事实，无正向证明 |
| 指定规则条件并请求正向证明 | 1 | 源码行未匹配所引证据中的完整行，返回规则条件专用错误 |

另用离线模型响应驱动真实工具循环，连续三轮没有新证据后触发强制收尾，先登记反驳，再引用该事实提交 `rejected`。汇总报告的 `protocol_anomaly_count` 为 0。WSL 定向回归共 309 项通过。其中 `tests/test_validator_terminal_runtime_review.py::test_forced_final_binds_refutation_then_submits_without_protocol_anomaly` 可单独复核这条收尾路径。整轮扫描的调用量、Token 用量和待复核数仍待新的隔离 trial 实测。

## Batch 3A 自测（2026-12-06）

本批交付 B4b、B5b、B6、B7。归档输入是 `test/range/benchmark-artifacts/` 下的 `balanced-trial-deepseek-v4.1-flash-20261205-{01,b1,b2}/run-01` 和 `balanced-b2-fast-check-deepseek-v4.1-flash-20261205/run-01`。报告先经 `decode_storage` 恢复共享记录。SQLite 索引只读，重新提取原生事实时仅写临时目录。所有模型效果相关数字均标明输入是历史裁决还是本地固定响应。未发起 live Range trial。

### B4b　10 条有效误报的归档核对

B2 默认视图中，两条格式串规则各占 4 条有效 FP，实际落在 4 处。这 4 个所在函数都有外部链接，无法证明所有调用者均传入字面量。用 B2 保留的编译命令重新索引了 `utils.c`、`executor.c` 和 `lifecycle.c`。

| 归档位置 | 传给接收函数的操作数 | 可作的决定 |
| --- | --- | --- |
| `utils.c:82` | `vfprintf(stderr, fmt, args)` 的 `fmt` | 真正的可变参转发，有外部入口，保留 |
| `executor.c:80` | `_executor_log_message(command)` 的 `command` | 当前调用传入变量，保留 |
| `executor.c:99` | `_executor_log_message(filepath)` 的 `filepath` | 当前调用传入变量，保留 |
| `lifecycle.c:1310` | 宏 `LOG_ERROR(log_copy)` 的 `log_copy` | 编译后调用日志包装器，仍是变量，保留 |

因此，封闭转发抑制可归因的历史删减为 **0/8**。新生成的 matcher 告警带有实际格式参数；regex、matcher、CFG 按 BuildContext、函数 USR、调用偏移、callee USR、参数槽核对镜像。一个位置只有两个来源时也可共享。若这四处均满足唯一配对且主项确认，最多省 4 次重复验证。归档 matcher 原来把 callee 当作主体，不能把替换主体后的上限计作历史实绩。主项未确认仍独立处理镜像。

摘链 CFG 规则在 B2 默认视图占 **2 条**有效 FP，在 fast 的 `report_views.with_needs_review` 占 **6 条**。重新提取的同一注册表字段有 7 个访问位置。下表按具体被摘节点区分，登记可达的正向 witness 不代表该字段所有可能别名已枚举。

| B2 样本 | 当前索引给出的依据 | 对确认的影响 |
| --- | --- | --- |
| `_runtime_remove_module_record`（REAL-001） | 调用把同一节点形参写入共享表头，随即摘链；另一个外部入口在函数开始即调用读取并返回表中节点的 helper | 图及 CFG 两个来源均有读者 witness，保留确认通道 |
| `_runtime_activate_service_path`（FP） | 能找到读者；条件分支中的摘链无法把这一代节点绑定到该读者 | 图及 CFG 均缺本次确认所需 witness，保留待查 |
| `_runtime_remove_system_node`（FP） | 相邻发布与摘链、同一共享表头、可达读者，和 REAL-001 有相同的正向证据 | 仍可能确认。这条有效 FP 不能靠压掉读者证据消除 |

归档两条 FP 中，**1 条缺确认 witness，1 条仍有**。这里没有重写历史裁决。两来源只有摘链、释放位置和对象都相符才共享，释放不同成员时各自保留。

### B5b　并发误拒与正向确认

表中“命中”指评分器默认视图对该 truth ID 的匹配，括号中的 3 次运行依次为 01、B1、B2。候选的最终处置另外从同函数、同类规则的终态和裁决理由核对。

| 真值 | 01 / B1 / B2 命中 | 归档中实际卡住的位置 |
| --- | --- | --- |
| REAL-016 | 否 / 是 / 否 | B2 以分配初始化和局部发布顺序反驳发布缺陷，缺少同一共享槽的跨函数观察顺序 |
| ISSUE42-016 | 是 / 否 / 否 | B1、B2 认为没有证据表明注册和派发之间有其他线程改写全局模式 |
| ISSUE42-028 | 否 / 否 / 否 | 局部调用链未证明再次获取同一把锁，信号注册及可重入时机也未闭合 |
| RANGE-022 | 否 / 是 / 否 | B2 确认了同函数另一个共享状态问题，借用回调对象候选则被拒；另一条不同类别的确认未匹配此真值 |
| RANGE-053 | 否 / 否 / 否 | 指针和长度的发布可见；B1 保留待查，B2 否决。读者对同一对状态的观察顺序没有闭合 |
| ISSUE41-005 | 是 / 否 / 否 | 后两轮反驳协议不匹配分支的成功语义，属于协议返回契约，不能用并发事实补齐 |
| REAL-018（B6 对照） | 是 / 否 / 是 | B2 命中项为 `error_path_allocation_not_released`，其 V1 已 verified，本批 V2 不会接管 |

新收据按当前编译实例、对象 USR、直接字段接收者及候选位置关联访问点。已知的同锁覆盖、线程创建到共享写之间的顺序、工作函数读及 `signal` 注册分别记录。未知锁集合和搜索空结果不能证明没有读者。测试将实际 C 编译结果送入 `ValidationPipeline`，同一标量的跨函数无锁冲突可成为默认 `confirmed`；局部读取及未核对访问范围的 `corpus_complete` 无法关闭候选；拥有完整同锁访问范围的反证可通过。对字段别名、间接注册、跨 TU 或不能解析的控制流，调查仍可能停在复核。单对象超过 64 个引用时，此提供器也不签发完整范围收据。没有把撤回弱拒判折算为历史 TP 增量。

### B6　历史触发数与可补证上限

按 candidate UID 关联终态的 `cheap_validation.verdict` 和同一 verdict 的初审终结消息，再读取该次实际送出的证据切片。多入口曾为同一 UID 产生不同判断，所以以归档生效的初审为准。两个归档的每个生效 uncertain 均找到了原始消息。在 B1、B2 分别对 8/8 个当前编译上下文核对输入。仅使用归档清单里的编译环境字段恢复编译身份。下表按候选去重，各缺口列可重叠。

| 回放口径 | B1 | B2 |
| --- | ---: | ---: |
| 生效且匹配到初审消息的独立 V1 uncertain | 137 | 149 |
| 原始请求或切片明确指出五类缺口 | 0 | 0 |
| 按历史实际输入可进入本批 V2 | 0 | 0 |
| 若 V1 明确请求，当前规则允许且有新 UID 的候选 | 57 | 76 |
| 上述候选中历史实际进 V3 | 57 | 76 |
| 调用者契约 / 值域 / 可达清理出口 / 支配守卫 / 锁集合 | 0 / 10 / 16 / 37 / 0 | 10 / 13 / 20 / 42 / 0 |
| 条件池以往终态，确认 / 有证据拒判 / 别名 / 待查 | 25 / 20 / 9 / 3 | 41 / 22 / 7 / 6 |

按原样回放，两轮都不能证明已省下 V3。B2 的 **76/400（19.0%）** 是原始索引和历史初审未决池内、放开请求后的候选机会；真实截流还取决于模型有没有请求、补证能否闭合义务。旧索引没有新增的对象访问收据，表中锁集合列为零。可达出口不能证明完整清理，位宽不能证明业务输入范围，一个调用点不能代表全部调用者。旧裁决的 Token 或墙钟不能直接乘这个比例。

按初审终结消息关联最终 TP，B1 有 4 个 V1 拒判后获报的真值（RANGE-041、REAL-004、ISSUE42-025、ISSUE42-001），B2 有 6 个（RANGE-041、ISSUE42-024、REAL-004、REAL-005、ISSUE42-001、RANGE-045）。V2 入口只接收 uncertain；critical、共享对象以及缺少当前确定性阻断前提的模型拒判继续 V3。测试同时核验同样的增量 UID 能原样传给 V3、全部重叠时没有额外调用、fast/deep 的调用边界，以及实际请求在 `validator_pass_history` 和漏斗里的计数。

针对首批 LLM 之前约 5.7 → 9 分钟的变化，代码中可见候选生成、证据准备及同一函数内多处候选重复查询 `get_function_program_facts`。索引按实例和精确查询键最多保存 8 份成功结果。真实索引测试对相同键读取 3 次，底层读取 1 次，修改返回副本不影响后续调用，外来构建仍返回缺口。归档没有逐次数据库读取耗时，无法将约 3.3 分钟的差额归因给这项开销。

### B7　只对 B2 已发布默认视图应用跨退出规则

输入为已发布的 209 个主项，恢复展示顺序供评分器做相同的择优匹配。两侧均重新运行同一个 Range 评分器，基线 8 项指标与归档一致。合并发生在 `src/lifecycle.c` 的 `_runtime_activate_service_path`，同一 `node->children` 的分配源为第 1272 行，成员记录保留第 1272 和 1282 行。

| 指标 | 归档默认视图 | 仅应用 B7 | 变化 |
| --- | ---: | ---: | ---: |
| 报告主项 | 209 | 208 | −1 |
| TP | 116 | 116 | 0 |
| 高危／严重 TP | 97 | 97 | 0 |
| 原始 FP | 90 | 89 | −1 |
| 同真值重复 | 40 | 39 | −1 |
| 有效 FP | 50 | 50 | 0 |
| 可处置精确率 | 56.94% | 57.21% | +0.27 个百分点 |
| 根因精确率 | 69.88% | 69.88% | 0 |

两侧命中真值 ID 的集合完全相等。额外的敏感性检查把旧聚合也重新跑一遍，扩展前后都是 206 个主项，两侧仍为 116 个 TP、97 个高危／严重 TP。这说明再次执行历史聚合本身会重分组；上表只计算新规则在已发布默认视图上的增量。

<details>
<summary>在仓库根目录的 WSL 虚拟环境中复算 B7</summary>

```bash
python - <<'PY'
import json
from pathlib import Path
from zscope.benchmarking.protocol import score_report
from zscope.reporting.issue_aggregation import project_issue_aggregation
from zscope.reporting.shared_objects import decode_storage

run = Path("test/range/benchmark-artifacts/balanced-trial-deepseek-v4.1-flash-20261205-b2/run-01")
truth = json.loads(Path("test/range/benchmark/ground_truth.json").read_bytes())
rows = decode_storage(json.loads((run / "report.json").read_bytes()))["issues"]
projection = project_issue_aggregation(rows, cross_exit_only=True)
primary = {i["candidate_uid"]: i for i in projection.items if i["candidate_disposition"] == "confirmed"}
after = [primary[i["candidate_uid"]] for i in rows if i["candidate_uid"] in primary]
old, new = (score_report({"issues": items}, truth) for items in (rows, after))
keys = ("report_issue_count", "true_positives", "high_critical_true_positives", "false_positives_raw",
        "truth_covered_additional_count", "false_positives_effective", "actionable_precision", "root_cause_precision")
for key in keys:
    print(key, old[key], new[key])
assert set(old["true_positive_truth_ids"]) == set(new["true_positive_truth_ids"])
assert all(old[k] == json.loads((run / "score.json").read_bytes())[k] for k in keys)
PY
```

</details>

### 文件与回归范围

| 部分 | 本批改动 |
| --- | --- |
| 原生索引与检索 | `native/clang-indexer/main.cpp`、`native/clang-indexer/ProgramEvents.h`、`zscope/retrieval/build_context.py`、`zscope/retrieval/instance_index.py` |
| 候选生成 | `zscope/core/analysis/analyzer.py`、`zscope/core/candidates/adapters.py`、`zscope/core/candidates/cpp_domains/protocol_ownership_logic.py` |
| 验证与规则目录 | `zscope/core/validation/{indexed_evidence,evidence_completion,claims,proofs,pipeline,review_checks,runner}.py`、`zscope/agents/validator_agent/investigation.py`、`zscope/rules/builtin_catalog.yaml` |
| 报告与测试 | `zscope/reporting/issue_aggregation.py`、`tests/test_clang_ast_cfg_candidates.py`、`tests/test_batch3a_validation.py` |
| 文档 | `docs/modules/{execution-orchestration,analysis-pipeline,agent-runtime,interfaces-reporting}.md`、本回执和 `docs/reports/README.md` |

五个 canonical ID 保留。格式串 regex、matcher、CFG revision 依次为 9、4、9，摘链图规则和 CFG revision 为 9、10；验证缓存协议为 v22。编译的 C fixture 覆盖全部调用者均为字面量、外部入口、非字面量实参、函数取址、线程创建、信号注册、同锁访问、借用指针逃逸、私有及外部表头。报告反例覆盖 `node->left/right`、父对象与成员、不同局部变量、缺失或泛化主体、不同分配行、构建、重载 USR 与机制类别。

### WSL 执行回执

在 WSL 的 Python 虚拟环境中以 Clang 18.1.3 和 Ninja 重新编译原生索引器。单测直接使用新二进制。下面的 Bash 命令可从仓库根复核。

```bash
source ~/.venvs/zscope-balanced-batch1-20261205-01/bin/activate
export PATH=/usr/lib/llvm-18/bin:$PATH
cmake -S native/clang-indexer -B /tmp/zscope-b3a-native -G Ninja \
  -DCMAKE_C_COMPILER=clang-18 -DCMAKE_CXX_COMPILER=clang++-18 \
  -DLLVM_DIR=/usr/lib/llvm-18/lib/cmake/llvm -DClang_DIR=/usr/lib/llvm-18/lib/cmake/clang
cmake --build /tmp/zscope-b3a-native -j2
export Z_SCOPE_TEST_CLANG_INDEXER=/tmp/zscope-b3a-native/zscope-clang-indexer
export Z_SCOPE_TEST_SABER="$HOME/.local/svf/SVF-linux-x86_64/bin/saber"

modules=(
  test_validation_runner.py
  test_validation_context_workers.py
  test_validation_build_scope.py
  test_validation_pipeline.py
  test_validation_claims.py
  test_autonomous_validation.py
  test_depth_scoped_flags.py
  test_escalation_observability.py
  test_evidence_completion.py
  test_promotion_review_reason.py
  test_needs_review_sub_states.py
  test_validator_investigation_session.py
  test_validator_v3_protocol.py
  test_validator_v3_wire.py
  test_validator_terminal_runtime_review.py
  test_core_tool_runtime_review.py
  test_fast_precision_optimization.py
  test_clang_ast_cfg_candidates.py
  test_balanced_optimization.py
  test_multi_cwe_classification.py
  test_candidate_build_identity.py
  test_cpp_memory_review.py
  test_rule_catalog.py
  test_validation_obligations.py
  test_agent_docs.py
  test_batch3a_validation.py
)
python -m pytest -q -rs --tb=short "${modules[@]/#/tests/}"
product=(
  zscope/agents/validator_agent/investigation.py
  zscope/core/analysis/analyzer.py
  zscope/core/candidates/adapters.py
  zscope/core/candidates/cpp_domains/protocol_ownership_logic.py
  zscope/core/validation/{claims,evidence_completion,indexed_evidence,pipeline,proofs,review_checks,runner}.py
  zscope/reporting/issue_aggregation.py
  zscope/retrieval/{build_context,instance_index}.py
)
changed_tests=(tests/{test_clang_ast_cfg_candidates,test_batch3a_validation}.py)
python -m mypy "${product[@]}"
python -m mypy --follow-imports=silent "${product[@]}" "${changed_tests[@]}"
python -m compileall -f -q "${product[@]}" "${changed_tests[@]}"
```

| 检查 | 实际结果 |
| --- | --- |
| Clang 18 + Ninja | 编译与链接成功 |
| 指定的针对性回归与新 fixture | 26 个测试模块，905 passed，0 failed，0 skipped，217.51 秒。仓库里的聚合覆盖分布于 fast precision、multi-CWE、candidate build identity 和 C++ memory review 模块 |
| 围绕最后调整的补测 | claim、pipeline、补证、聚合、自治调查、benchmark v4 漏斗和新 fixture 共 263 passed；队列、并发 worker 与新 fixture 155 passed，0 skipped。最终编译 fixture 的 31 例再次通过 |
| 静态检查 | 产品 mypy 14 文件，产品与测试 mypy 16 文件，均为 0 错误；16 文件 compileall 退出码 0 |
| 离线协议与记账 | 强制收尾测试汇总 `protocol_anomaly_count=0`。新 V2 队列测试的两个响应均通过严格 v3 解析，队列排空，V2 漏斗计 1，V3 调用 0。固定响应输入／输出用量分别为 11/3、17/5；usage ledger 和队列累计均为 36，V2 计 22，`conservation_passed=true` |

B2 原始 balanced score 中的协议异常计数为 16，fast 为 0，两份归档均为队列排空、Token 守恒。新协议结果来自离线回归，历史 JSON 保持原状。本批没有开启 Active Discovery，没有改动运行时 `AGENT.md`。新版本整轮召回、有效 FP、V3 占比、墙钟、Token 和三项运行不变量留待隔离 trial 验收。

## Batch 3A 验收补丁 · Validator 输入预算与并发反证（2026-12-06）

中止的隔离 trial 日志中有 7 条相同的预算异常栈，6 条来自 V3 定向调查，1 条来自 V2 定向补证。旧实现将同一批跨函数访问明细放进决策事实、补证增量和引用目录。用 64 个函数访问同一对象、多个读者带有 8 处回调注册的编译 fixture，在旧 V2 输入组装处复现了 `ValueError: Validator evidence commitments exceed the input token allowance`。

### 事实负载和引用

`indexed_evidence.py` 用全部访问位点计算冲突、共同锁、借用关系及事实 UID。提交给 Validator 的事实保留对象和接收者身份、完整性、读写与访问函数计数、共享锁和判定结果。最多 8 个位点优先展示锚点、实际冲突双方、借用、注册等见证。每个位点最多展示 4 把锁、3 个回调和 3 项注册；未知锁集合仍为 `null`。完整访问明细可从同构建的编译索引核查。

`evidence_completion.py` 绑定事实，`runner.py` 在 V2/V3 通过 UID 引用，`evidence.py` 将绑定记录投影到唯一的决策事实条目。引用目录只登记事实类型、位置和适用的位点计数。旧式内嵌 `sites` 和早于补证生成的顶层事实列表均有回归覆盖。其他决策事实发生真实截断时仍登记 `decision_critical_omissions`。

### 并发反证

`claims.py` 对“所有访问都受锁保护”的结论继续要求同一对象、当前构建、完整覆盖及共同锁。对于当前候选的局部前提，`indexed_evidence.py` 核验两个可定位的反证：报告的终点在完整 CFG 中不可达，或候选指认的那次解锁在任何路径上都不可能先于该次释放。`investigation.py` 引导调查读取源码并引用局部事实；只凭 `corpus_complete`、单次读取或未找到读者，无法关闭这类候选。正例通过真实源码读取、事实登记和裁决得到 `rejected_with_evidence`。有循环回边、报告终点不匹配或将局部证据改称 `all_accessors` 的反例均不能取得该结论。

### 64 位点压力回归

`tests/test_batch3a_validation.py` 使用 Clang 编译与建索引，生成同一对象的 1 个写者、63 个读者。测试调用真实的 `_invoke_evidence_recheck` 和 `_run_v3_targeted_investigation`，由固定响应的 Validator 接收实际输入。两个 pass 保留冲突写者及对应读者，决策事实的 UID 均通过当前构建的引用检查。另有共同锁为真和借用见证为真的用例，分别验证这两个独立信号在两轮输入中都能被引用。

| 输入阶段 | 切片估算 token | 上限 | 关键遗漏 |
| --- | ---: | ---: | --- |
| V2 `evidence_recheck` | 2,178 | 12,000 | `[]` |
| V3 `investigation_synthesis` | 2,266 | 12,000 | `[]` |

### 7 个历史候选的离线预算核对

从此次中止 trial 的 V1 对话和编译索引恢复候选规则、锚点和实际构建，重新生成对象收据并投影到归档切片，再用产品的 `fit_evidence(max_tokens=12000)` 检查预算。每条都匹配唯一的归档构建，关键遗漏均为空。第 5、6 条共享候选 UID，按 Clang 规则与 YAML 规则分别核算。原调用在组装后续请求时失败，归档重建没有那次调用的完整运行时历史。这些数值仅衡量切片预算。

| 函数与锚点行 | 原候选 | 原失败阶段 | 重建切片估算 token |
| --- | --- | --- | ---: |
| `_runtime_finish_current_event:2816` | Clang 共享状态 | V3 | 6,548 |
| `_runtime_finish_current_event:2800` | YAML 对象发布 | V3 | 6,457 |
| `_lifecycle_dispatch_pipe_tick:686` | Clang 回调死锁 | V3 | 5,661 |
| `_lifecycle_add_entry:131` | Clang 共享状态 | V3 | 6,322 |
| `_lifecycle_add_entry:123` | Clang 对象发布 | V3 | 6,162 |
| `_lifecycle_add_entry:123` | YAML 对象发布 | V3 | 6,155 |
| `_runtime_queue_local_flush:2601` | Graph 丢唤醒 | V2 | 5,825 |

### WSL 验证命令和结果

使用既有 Linux 虚拟环境及 Clang 18 索引器。实际执行的检查范围如下，测试总数有交集，各行单独计数。

```bash
prod=(zscope/core/validation/{indexed_evidence,evidence_completion,evidence,runner,claims}.py
      zscope/agents/validator_agent/investigation.py)
test_file=tests/test_batch3a_validation.py
python -m mypy "${prod[@]}"
python -m mypy --follow-imports=silent "${prod[@]}" "$test_file"
python -m compileall -f -q "${prod[@]}" "$test_file"

modules=(tests/test_{batch3a_validation,validation_runner,validation_context_workers,validation_claims,validation_pipeline,validation_build_scope,evidence_completion,autonomous_validation,validator_investigation_session,validator_v3_protocol,validator_v3_wire,balanced_optimization,agent_docs,parallel_shared_semantics,validator_evidence_slice,validator_project_knowledge}.py)
budget_cases=(tests/test_review_regressions.py::{test_token_first_evidence_keeps_middle_guard,test_token_budget_marks_omissions_and_preserves_relevant_guards,test_upstream_evidence_compaction_cannot_be_labelled_complete})
python -m pytest -q "${modules[@]}" "${budget_cases[@]}" -o junit_family=legacy --junitxml=/tmp/b3h-verified.xml
```

| 检查 | 结果 |
| --- | --- |
| 定向 pytest（16 个完整模块及 3 项相关旧回归） | 596 passed，0 failed，0 skipped，124.70 秒 |
| 产品 mypy / 产品与测试 mypy | 6 / 7 个文件，均 0 错误 |
| compileall | 7 个文件，退出码 0 |
| 额外运行整个 `test_review_regressions.py` 的扩展检查 | 17 个模块共 648 passed、5 failed。将同 5 项在独立的 `fd3e3906` HEAD 副本中复跑，得到相同断言或异常。分别为旧 `confirmed` 裁决预期、Java 测试配置缺 `agents`（3 个参数）和默认规则启用预期 |

本次更新了上述 6 个产品文件、压力测试模块、本报告及 [分析流水线模块文档](../modules/analysis-pipeline.md)。本次验证全程离线，整轮完成率、`needs_review` 数量与模型实际 token 消耗仍需新一轮隔离 trial 观测。

## Batch 3B-1 · 当前构建候选与 V3 终态重试

2026-12-06。在 WSL Linux 虚拟环境中用 Clang 18 编译 C fixture，以本地脚本化 provider 响应检验 Validator。Batch 3A 的 46 条有效误报、其中两条规则的 28 条误报及 18.29M V3 token 用作选题依据。本轮测量候选行为和协议可靠性，线上误报、召回及 token 变化需由独立 live trial 测量。

### 变更文件

| 范围 | 文件 |
| --- | --- |
| Clang 编译收据和构建依赖 | `native/clang-indexer/{CandidateStructure.h,MemoryBoundsFacts.h,ProgramEvents.h,main.cpp}`、`scripts/portable/clang_indexer.py` |
| C/C++ 候选 | `zscope/core/candidates/cpp_domains/{compiled_structure,concurrency_shared_state,shared_access,resource_lifecycle,protocol_ownership_logic,memory_bounds_integer}.py` |
| 规则目录、验证条件与输入 | `zscope/rules/{builtin_catalog.yaml,validation_obligations.py}`、`zscope/core/validation/evidence.py` |
| 终态、账本与报告汇总 | `zscope/framework/llm_client.py`、`zscope/agents/{base.py,validator_agent/agent.py}`、`zscope/core/validation/runner.py`、`zscope/orchestration/parallel_analyzer.py` |
| 测试 | `tests/test_{batch3b_validation,balanced_optimization,regex_candidates,clang_ast_cfg_candidates,cpp_memory_native,fast_precision_optimization,instance_builtin_consumers,validation_runner,validator_terminal_runtime_review}.py` |
| 文档 | `docs/modules/{analysis-pipeline,agent-runtime}.md`、本报告 |

### 规则登记

本批修订 11 个现有规则。同步成员销毁纳入已登记的 Clang 类型化资源泄漏规则，沿用 `resource_leak` 类别和 CWE-772。两条条件等待规则保留既有的显式启用策略。

| canonical ID | 原 revision | 本批 revision | 变动 |
| --- | ---: | ---: | --- |
| `cond_wait_guarded_by_if` | 8 | 9 | Regex 入口消费编译谓词，保留显式启用策略 |
| `clang_cfg_cond_wait_guarded_by_if` | 8 | 9 | 检查 AST 分支和谓词循环，保留显式启用策略 |
| `clang_cfg_global_state_written_with_and_without_lock` | 8 | 9 | 核对共享对象、入口和锁集合，包括双方均无锁 |
| `clang_cfg_macro_guarded_lock_may_compile_to_noop` | 8 | 9 | 识别当前构建中实际为空的宏或内联调用，要求并发访问见证 |
| `unsynchronized_shared_flag_or_counter` | 10 | 11 | 完整编译事实下按同一对象和具体冲突位点筛选 |
| `clang_cfg_unsynchronized_shared_flag_or_counter` | 10 | 11 | 编译路径由上述稳定规则发射具体冲突，避免与旧的可选启发式候选重叠 |
| `clang_cfg_fd_closed_without_owner_invalidation` | 9 | 10 | 关联持久槽位关闭、同槽 I/O 与失效或父对象释放 |
| `clang_cfg_container_unlink_without_release` | 10 | 11 | 核对堆来源、槽位与节点绑定、解链后的释放和所有权移交 |
| `zscope.c_cpp.cpp_clang_cfg.typed_resource_leak` | 12 | 13 | 关联已初始化的成员与释放父对象前的销毁路径 |
| `error_probe_can_return_success` | 12 | 13 | 关联未检查的状态码覆写或有依赖的后续消费，收紧 Validator 成立条件 |
| `clang_cfg_external_size_allocation_without_limit` | 14 | 15 | 识别类型一致的标准分配器多参数转发，保留调用方的上界义务 |

### 正反例与证据

| 项目 | 触发与排除用例 |
| --- | --- |
| V3 最后一次提交 | 同一真实客户端和扫描账本接收两次离线响应。第一次缺少冒号，第二次提交有效引用得到 `verified`、0 次协议异常。第二次再次损坏或引用目录外事实时，结果为 `malformed_output` 和 `needs_review`，计 1 次协议异常。三条路径的两次请求均计入 reserve，每条路径实际用量 30 token、provider 覆盖 100%、余额中在途预留为零、守恒通过。 |
| 等待谓词 | `if` 与等待相隔多条语句仍发射。外层只查一次、内层循环检查另一变量时仍发射。对同一谓词循环重查时跳过。 |
| 并发访问 | 真实线程入口与启动方的访问、外部入口的计数器和控制标志、解锁后重读和两把不同的锁。两次独立编译的宏分别展开为空与真实加解锁。单入口初始化、join 后清理和同一有效锁覆盖的访问作为反例。 |
| 持久 fd | 全局或字段关闭后存在同槽 I/O。置为 `-1`、释放父对象、同一函数中关闭与使用仅位于互斥分支时跳过。 |
| 同步成员与堆节点 | 四种 POSIX 成员的初始化和同类型成员销毁，以及包装函数释放父对象。显式检查初始化失败后的释放、成员已销毁、节点转给返回值或出参、解链后释放均作为反例。独立赋值与声明初始化的节点别名都能追踪。 |
| 状态码 | 首次失败值被另一调用覆盖并返回时保留变量、两个调用和返回点。已处理失败分支时跳过。对裸调用，后续读取实际出参构成候选，无数据依赖的顺序编排跳过。 |
| 分配包装器 | 直接透传 `calloc`、`realloc`、`aligned_alloc` 参数，以及对分配结果做常规空值检查的薄包装跳过。尺寸算术、显式窄化、全局写入、业务开关、经整数窄化再返回的指针，以及丢弃成功分配结果的分支仍产生候选。 |

这里的跨函数收据来自当前编译单元。同步成员在另一函数中经形参初始化时，编译收据可指出同一记录类型的具体成员，实际释放的对象是否经历该次初始化仍由 Validator 核实。无原生收据的离线 smoke 走 Regex 和 Graph，结构规则的增减由上表中的真实编译用例单独检验。

### WSL 执行命令

命令使用既有虚拟环境 `~/.venvs/zscope-balanced-batch1-20261205-01`、LLVM 18 和 WSL 原生文件系统的临时目录。pytest 读取本批重新构建的原生索引器。

```bash
source ~/.venvs/zscope-balanced-batch1-20261205-01/bin/activate
export PATH=/usr/lib/llvm-18/bin:$PATH
build=$(mktemp -d /tmp/zscope-b3b1-clang.XXXXXX)
cmake -G Ninja -S native/clang-indexer -B "$build" -DCMAKE_CXX_COMPILER=/usr/bin/clang++-18 \
      -DClang_DIR=/usr/lib/llvm-18/lib/cmake/clang -DLLVM_DIR=/usr/lib/llvm-18/lib/cmake/llvm
export Z_SCOPE_TEST_CLANG_INDEXER="$build/zscope-clang-indexer"
export Z_SCOPE_TEST_SABER=$HOME/.local/svf/SVF-linux-x86_64/bin/saber
cmake --build "$build" -j2
prod=(zscope/framework/llm_client.py zscope/agents/{base.py,validator_agent/agent.py}
      zscope/core/validation/{runner,evidence}.py zscope/orchestration/parallel_analyzer.py
      zscope/core/candidates/cpp_domains/{shared_access,compiled_structure,concurrency_shared_state,resource_lifecycle,protocol_ownership_logic,memory_bounds_integer}.py
      zscope/rules/validation_obligations.py scripts/portable/clang_indexer.py)
changed_tests=(tests/test_{batch3b_validation,balanced_optimization,regex_candidates,clang_ast_cfg_candidates,cpp_memory_native,fast_precision_optimization,instance_builtin_consumers,validation_runner,validator_terminal_runtime_review}.py)
modules=(tests/test_{clang_ast_cfg_candidates,regex_candidates,rule_catalog,multi_cwe_classification,validation_runner,validation_claims,validator_investigation_session,validator_v3_protocol,validator_v3_wire,batch3a_validation,balanced_optimization,agent_docs,validator_terminal_runtime_review,batch3b_validation,cpp_memory_native,fast_precision_optimization,instance_builtin_consumers,candidate_build_identity,cpp_memory_families,cpp_memory_certificates}.py)
python -m mypy "${prod[@]}"
python -m mypy --follow-imports=silent "${prod[@]}" "${changed_tests[@]}"
python -m compileall -f -q "${prod[@]}" "${changed_tests[@]}"
python -m pytest -q "${modules[@]}" -o junit_family=legacy --junitxml=/tmp/b3b1-all.xml
out=$(mktemp -d /tmp/zscope-b3b1-smoke.XXXXXX)
zscope-benchmark run --language c_cpp --mode smoke --output "$out/results"
```

### 验收结果

| WSL 检查 | 结果 |
| --- | --- |
| Clang 原生索引器 | Linux 原生临时目录重新配置，编译与链接成功 |
| pytest | 20 个完整模块，1121 passed，0 failed，0 errors，0 skipped，404.57 秒 |
| 真实编译用例 | 新模块单独执行 45 passed，14.29 秒，已包含在上述总数内 |
| 产品 mypy | 14 个文件，0 错误 |
| 产品和测试 mypy | 23 个文件，0 错误 |
| compileall | 23 个文件，退出码 0 |
| c_cpp 离线 smoke | `passed=true`，`llm_called=false`，`network_used=false`，`missing_entry_impls=[]` |
| 确定性候选与目录 | 修改前 548 条，修改后 548 条，差值 0。逐条读取本次 smoke 的 548 条 `issue_identity_records`，共 49 个规则 ID，全部可在内置目录解析。 |

本批使用隔离临时目录存放 smoke 和测试产物，未改动历史 benchmark 产物。balanced 的 Active Discovery 配置保持原状，正式模型验收留待隔离 trial。

## Batch 3B-1 隔离验收修补 · 2026-12-07

验收方上轮 balanced trial 观察到终态 JSON 修复成功 1 次，`malformed_output` 为 0，token 守恒通过。状态码规则的有效 FP 从 19 降至 0，默认总有效 FP 为 31，整轮 84.05M token、2.02 小时。这些数字属于修补前的在线验收。本次复验使用离线编译、确定性扫描和脚本化的终态响应。

### 六项修补及验证边界

| 修补 | 正例与反例 |
| --- | --- |
| 并发窗口与独立发布规则 | 同一对象的有锁分支和无锁分支、worker 循环内的普通调用及成对加解锁、外部 API 下的私有访问者、无对端的成对空锁，以及独立指针/长度发布。另测同锁覆盖、join 后访问、成对日志宏和实际加锁的宏配置。真实双 TU 工程有当前链接收据时关联同一外部数据符号，缺收据时只使用本单元事实。 |
| 持久 fd | 分别验证先把形参写入全局再关闭、先从成员读出到局部再关闭，以及同构建 I/O 转发函数和明确授权的读写包装器。别名被改写、槽位置为 -1、释放父对象和 CFG 互斥分支作为反例。旧监视器规则补足编译收据未覆盖的关闭点。 |
| 同步成员 | 初始化函数和释放函数分别使用不同的局部对象指针，以同一记录类型、成员和具体初始化点生成复核线索。覆盖释放宏、单层释放包装、各类 POSIX 同步成员和释放前已配对销毁的反例。跨函数类型匹配仍需验证实际实例经历了初始化。 |
| 游标解链 | 从持久槽位取得二级指针，沿链移动游标，载入节点后写回其后继。堆来源可追溯到当前构建已确认的分配包装器。返回节点、转存出参和移交释放的路径保留为反例。 |
| 分配失败日志 | malloc、calloc、realloc 的直接转发可在仅对空结果可达的分支检查尺寸、调用诊断输出、返回 NULL。覆盖 fprintf、宏和有可读函数体的日志包装器。全局计数、尺寸算术或窄化、丢弃成功结果、业务开关继续保留候选。 |
| 状态码掩盖 | 裸调用确实写入调用方暴露的可写出参，或尾调用清理与前一步相同的描述符或对象字段时发射，收据带具体位置和对象身份。不同接收者的同名字段、不同描述符、无清理效果的同名实参及无数据依赖的顺序编排均设反例。原有显式状态码覆写及已检查错误分支一并回归。 |

### 文件和规则目录

| 范围 | 文件 |
| --- | --- |
| 原生收据 | `native/clang-indexer/{CandidateStructure.h,ProgramEvents.h,MemoryBoundsFacts.h,main.cpp}` |
| 候选及事实 | `zscope/core/candidates/cpp_domains/{compiled_structure,concurrency_shared_state,resource_lifecycle,protocol_ownership_logic}.py`、`zscope/core/candidates/function_facts.py` |
| 链接、契约和规则目录 | `zscope/orchestration/parallel_analyzer.py`、`zscope/semantics/contracts.py`、`zscope/rules/builtin_catalog.yaml` |
| 测试与回执 | `tests/test_batch3b_validation.py`、`tests/test_lock_modes.py`、`docs/modules/analysis-pipeline.md`、本报告 |

分配规则继续从现有的 `pure_allocator` 收据读取判定。项目语义载入时会把 `io_read` 和 `io_write` 映射到现有的 `recv_source` 和 `send_sink`，包装器仍须通过同一套符号身份和适用条件校验。

| 本批规则 | revision |
| --- | --- |
| `clang_cfg_global_pointer_length_pair_published_without_lock` | 7 → 8 |
| `clang_cfg_global_state_written_with_and_without_lock` | 9 → 10 |
| `clang_cfg_macro_guarded_lock_may_compile_to_noop` | 9 → 10 |
| `unsynchronized_shared_flag_or_counter` | 11 → 12 |
| `clang_cfg_fd_closed_without_owner_invalidation` | 10 → 11 |
| `clang_cfg_container_unlink_without_release` | 11 → 12 |
| `zscope.c_cpp.cpp_clang_cfg.typed_resource_leak` | 13 → 14 |
| `error_probe_can_return_success` | 13 → 14 |
| `clang_cfg_external_size_allocation_without_limit` | 15 → 16 |

条件等待的 Clang 和 Regex 规则继续显式启用。Clang 规则 revision 9 的 AST 用例通过；当前资格登记表没有该 revision 的 qualified 记录，仓库的 stable 门槛还要求可复核的外部正反例与变形证据。

### WSL 离线复验

在仓库根目录用本批构建的 Clang 18 索引器运行。下列命令中的临时目录每次单独创建。

```bash
source ~/.venvs/zscope-balanced-batch1-20261205-01/bin/activate
build=$(mktemp -d /tmp/zscope-b3fix-final.XXXXXX)
cmake -G Ninja -S native/clang-indexer -B "$build" -DCMAKE_CXX_COMPILER=/usr/bin/clang++-18 \
      -DClang_DIR=/usr/lib/llvm-18/lib/cmake/clang -DLLVM_DIR=/usr/lib/llvm-18/lib/cmake/llvm
cmake --build "$build" -j2
export PATH="$build:/usr/lib/llvm-18/bin:$PATH"
export Z_SCOPE_TEST_CLANG_INDEXER="$build/zscope-clang-indexer"
export Z_SCOPE_TEST_SABER="$HOME/.local/svf/SVF-linux-x86_64/bin/saber"
test "$(command -v zscope-clang-indexer)" = "$Z_SCOPE_TEST_CLANG_INDEXER"

prod=(zscope/core/candidates/cpp_domains/{compiled_structure,concurrency_shared_state,resource_lifecycle,protocol_ownership_logic}.py zscope/{core/candidates/function_facts,orchestration/parallel_analyzer}.py zscope/semantics/contracts.py)
changed_tests=(tests/test_{batch3b_validation,lock_modes}.py)
modules=(tests/test_{batch3b_validation,clang_ast_cfg_candidates,regex_candidates,rule_catalog,multi_cwe_classification,balanced_optimization,fast_precision_optimization,instance_builtin_consumers,cpp_memory_native,validator_terminal_runtime_review,batch3a_validation,lock_modes}.py tests/test_contract_usr_scope.py)
python -m mypy "${prod[@]}"
python -m mypy --follow-imports=silent "${prod[@]}" "${changed_tests[@]}"
python -m compileall -q "${prod[@]}" "${changed_tests[@]}"
python -m pytest -q "${modules[@]}"
out=$(mktemp -d /tmp/zscope-b3fix-smoke.XXXXXX)
zscope-benchmark run --language c_cpp --mode smoke --output "$out/results"
```

| 离线检查 | 实测结果 |
| --- | --- |
| Native 构建 | Clang++ 18.1.3 编译和链接成功。smoke 启动前确认 PATH 首项命中 `/tmp/zscope-b3fix-final.vsyDxp/zscope-clang-indexer`。 |
| 受影响的 pytest | 最终按模块合计 879 项通过，覆盖 13 个模块。其中 12 个模块的 842 项在同一轮通过；锁模式模块收集时仍使用旧版本断言，按目录分别核对 Regex revision 12 和 Clang revision 11 后，整模块 37 项重跑通过。下列 79 项专项已计入总数。 |
| 真实编译专项 | `test_batch3b_validation.py` 单独执行 79 passed，29.77 秒，含实际链接与未链接的双翻译单元对照。 |
| mypy | 7 个产品文件通过。连同两份改动过的测试共 9 个文件通过，均为 0 错误。 |
| compileall | 上述 9 个文件通过，退出码 0。 |
| c_cpp smoke | `passed=true`，`llm_called=false`，`network_used=false`，`missing_entry_impls=[]`。本轮采用隔离输出目录。 |
| 候选与规则目录 | smoke 内的确定性扫描耗时 23.8658 秒。逐条核对 `issue_identity_records`，548 个候选涉及 49 个规则 ID，未知 ID 为 0，与上轮同口径的 548 个候选持平。 |

### Batch 3B-1 同轮复验与分配器窄化修正 · 2026-12-07

修补前用真实 C 编译复现了两个漏报。第一个包装器截取分配地址的低 8 位再判零，因此可能将有效指针丢弃并返回 NULL。第二个包装器截取请求尺寸的低 8 位再判零，例如请求 256 字节时会提前返回 NULL。修补前两例都没有候选。Clang 索引器现在核对判零表达式是否作用于原值。两个反例均保留候选。普通的 malloc、calloc、realloc 失败分支仍可记录日志并返回 NULL。分配规则 `clang_cfg_external_size_allocation_without_limit` 从 revision 16 升至 17。

本轮沿用上节的 WSL 虚拟环境、13 个 pytest 模块和隔离 smoke 命令，另在 CMake 中显式设置 `-DCMAKE_C_COMPILER=/usr/bin/clang-18`。本次原生构建由 Clang/Clang++ 18.1.3 完成，smoke 启动前核对 `command -v zscope-clang-indexer` 命中 `/tmp/zscope-b3b1-reaccept.3ztYQc/build/zscope-clang-indexer`。

| WSL 检查 | 本轮结果 |
| --- | --- |
| pytest | 13 个模块在同一次执行中通过 881 项，0 失败、0 跳过，耗时 435.52 秒。真实编译专项占 81 项，包含两个新增的窄化反例。终态 JSON 一次重试的有效修复、再次返回坏数据和引用外部事实三种情况也均通过。 |
| 测试报告提示 | pytest 输出 1 条 JUnit 格式警告。64 访问位点测试使用的 `record_property` 与默认 `xunit2` 格式不兼容，该测试的断言通过。 |
| mypy 和 compileall | 7 个产品文件通过 mypy，加入 2 个相关测试文件后共 9 个文件通过 mypy。对这 9 个文件强制执行 compileall，退出码 0。 |
| 隔离 c_cpp smoke | `passed=true`，模型调用与网络使用均为 false，缺失入口实现为 0。确定性候选阶段耗时 23.0405 秒，548 条记录与报告总数一致，49 个规则 ID 均能在本次内置目录中解析。该 smoke 使用 Regex 和图规则，Clang 候选行为由真实编译专项覆盖。 |

## Batch 3B-1 精度收尾 · 2026-12-07

验收方提供的上轮隔离 balanced trial 基线为默认 TP 124/141（87.94%），高危与严重 TP 100/109（91.74%），含复核 TP 127/141（90.07%）。该轮协议异常数和扫描日志报错数均为 0。共享状态规则贡献了 102 组候选、37 条有效误报和 21.40M token。本次按要求使用离线编译与确定性测试。线上召回、有效误报和 token 节省额仍需用同口径 trial 实测。

| 修补 | 离线验收内容 |
| --- | --- |
| 跨 TU 锁与调用方持锁 | 编译两份独立 C 文件并实际链接。检查带文件名、行号参数的互斥锁包装器、两层静态 helper、读写锁模式和无法确认的包装器。保留不同锁集合的分支冲突、裸读写及已有空宏和 worker 正例。另走项目扫描入口，替换包装器实现并重新链接，核对缓存失效后的候选。 |
| 分配失败日志 | 对 malloc、calloc、realloc 的失败分支编译并检查原生判定。日志实现包含读取全局级别、早返回、switch、strrchr、va_start、vfprintf 和 va_end。修改全局、经指针写外部状态或仅声明为格式字符串消费的函数均保留候选。只有声明的日志函数可通过已确认的纯日志契约单独核对。 |
| 同步成员归属 | 同一结构体类型已有初始化函数时，局部 malloc 和经同 TU 工厂 calloc 后直接释放的临时对象均应排除。初始化后返回、间接初始化、从持久槽位重新读取、跨函数入链与卸载和外部参数的未销毁路径仍保留。 |

在 WSL 虚拟环境 `~/.venvs/zscope-balanced-batch1-20261205-01` 中使用 Clang/Clang++ 18.1.3。构建和 smoke 均使用隔离的临时目录。共享状态、空锁宏、Clang/Regex 共享标志、标准分配转发、同步成员资源规则的版本均已递增。

### 相同源码切换索引器的对照

固定本次 Python 候选生成器、契约和 C fixture，分别使用上批与本批索引器。下表按给定函数内的指定规则统计候选，同函数混合分支的两个访问锚点分别计数。

| 真实编译场景 | 上批索引器 | 本批索引器 |
| --- | ---: | ---: |
| 同锁覆盖的读点与持锁调用的私有写 helper | 2 | 0 |
| 同函数一支持锁、另一支裸写 | 0 | 2 |
| 两个独立入口的裸读和裸写 | 2 | 2 |
| malloc、calloc、realloc 的常规可变参数失败日志 | 3 | 0 |
| 写全局计数或经指针写外部状态的日志函数 | 2 | 2 |
| 直接分配或经本地工厂分配、未经初始化即释放 | 2 | 0 |
| 注册时初始化并入链，摘除后未销毁即释放 | 1 | 1 |
| 摘除后先销毁再释放 | 0 | 0 |

### WSL 复验命令与回执

```bash
source ~/.venvs/zscope-balanced-batch1-20261205-01/bin/activate
work=$(mktemp -d /tmp/zscope-b3b-precision.XXXXXX)
cmake -G Ninja -S native/clang-indexer -B "$work/final-build" \
  -DCMAKE_C_COMPILER=/usr/bin/clang-18 -DCMAKE_CXX_COMPILER=/usr/bin/clang++-18 \
  -DClang_DIR=/usr/lib/llvm-18/lib/cmake/clang -DLLVM_DIR=/usr/lib/llvm-18/lib/cmake/llvm
cmake --build "$work/final-build" -j2
export PATH="$work/final-build:/usr/lib/llvm-18/bin:$PATH"
export Z_SCOPE_TEST_CLANG_INDEXER="$work/final-build/zscope-clang-indexer"
export Z_SCOPE_TEST_SABER="$HOME/.local/svf/SVF-linux-x86_64/bin/saber"
test "$(command -v zscope-clang-indexer)" = "$Z_SCOPE_TEST_CLANG_INDEXER"
modules=(tests/test_{batch3b_validation,lock_modes,project_semantics,contract_usr_scope,rule_catalog,clang_ast_cfg_candidates,regex_candidates,fast_precision_optimization,instance_builtin_consumers,cpp_memory_native,link_targets,validator_terminal_runtime_review,batch3a_validation}.py)
prod=(zscope/core/candidates/cpp_domains/{compiled_structure,concurrency_shared_state,shared_access,memory_bounds_integer}.py zscope/{orchestration/parallel_analyzer,semantics/contracts,config/project_semantics}.py)
changed_tests=(tests/test_{batch3b_validation,lock_modes}.py)
python -m pytest -q "${modules[@]}" -o junit_family=legacy --junitxml="$work/current.xml"
python -m mypy "${prod[@]}"
python -m mypy --follow-imports=silent "${prod[@]}" "${changed_tests[@]}"
python -m compileall -f -q "${prod[@]}" "${changed_tests[@]}"
zscope-benchmark run --language c_cpp --mode smoke --output "$work/current-smoke"
```

| 验收项 | 实测结果 |
| --- | --- |
| pytest | 最终构建在同一轮执行 13 个模块，907 passed，0 失败、0 跳过，耗时 437.32 秒。专项模块占 102 项，其中 96 项使用真实编译输入，6 项检查项目契约角色。 |
| 索引器 | Clang/Clang++ 18.1.3 在 WSL 编译、链接通过。PATH 首项及真实编译测试均命中 `/tmp/zscope-b3b-precision.drUram/final-build/zscope-clang-indexer`。 |
| mypy | 7 个产品文件通过。加入两份改动过的测试后共 9 个文件，0 错误。 |
| compileall | 对上述 9 个文件强制执行，退出码 0。 |
| 隔离 c_cpp smoke | `passed=true`，`llm_called=false`，`network_used=false`，`missing_entry_impls=[]`。确定性候选阶段耗时 27.6059 秒，548 个候选、49 个规则 ID，与上轮同口径数量一致。逐条核对后未知 ID 为 0。 |
