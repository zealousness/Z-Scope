# fast 精确率优化 v2 开发自测

2026-12-05，WSL Ubuntu。实施依据为 [v2 计划](../plans/2026-12-05-fast-precision-optimization-plan.md)。范围为 C/C++ fast 扫描、共用的本地规则与报告投影。评审方负责后续 Range 对照扫描；本次自测依据是编译 fixture、验证队列回归和静态检查。

## 改动与回归用例

| 工作包 | 实现与文件 | 新增正反例 |
|---|---|---|
| WP1 报告聚合 | `zscope/reporting/issue_aggregation.py` 将构建、家族、文件和函数用于分桶，再用对象、源点和操作比较。组内逐对相容，首条 sink 固定，保留别名、来源和标签。聚合版本升至 v3。`zscope/common/issue_identity.py` 补齐 race 家族。 | 相同对象的声明、地址与行号写法，同一获取源的锁、分配与打开操作，以及同一 sink 行的 free、printf 和重试循环可归并。近邻不同变量、左右成员、父子对象、共同父资源下不同成员、不同源的独立分配和无主体的不同 sink 单独保留。原有首锚点链和 confirmed 优先用例继续覆盖。 |
| WP3 分配乘积 | `zscope/core/candidates/cpp_domains/memory_bounds_integer.py` 保留源码坐标，屏蔽注释和字面量中的标点，按平衡括号和顶层逗号读取完整调用。当前 calloc 角色使用前两个乘积因子。匹配到具体原生调用时读取指针类型及编译期常量。 | 双动态参数、动态表达式乘 16、成员容量和跨行 sizeof、加一后乘 sizeof、含嵌套下标与逗号的调用均保留。单参三目、字符串标签、指针形参、常量乘 sizeof 分别排除。 |
| WP5 拷贝证据 | `zscope/core/candidates/adapters.py` 读取对应 Clang 调用的目标和长度，写入候选 source、sink 与 evidence pack，继续沿用已有的风险检测逻辑。 | 真实编译的 memcpy 展示目标 dst 和长度 count；历史 matcher 事实缺失实参文本时，两个端点均可回退为调用名。 |
| WP4 返回值 | `zscope/core/candidates/function_facts.py` 按构建和 USR 提供唯一定义及缓存依赖。`zscope/orchestration/parallel_analyzer.py` 接入 fast 调用，`zscope/core/candidates/regex.py` 提供独立 callee 查询。`zscope/core/candidates/cpp_domains/protocol_ownership_logic.py` 交叉核对直接调用、AST 返回值、CFG 返回位点及退出前驱；移除原有命名过滤。 | 真实编译的多出口恒零函数可排除；同块多次调用、名为 delete_item 且可返回负数的函数，以及丢弃状态后返回另一次调用的函数均保留。查回 caller、其他构建、重复定义、空出口、额外退出边、宏出口及不完整返回清单均不能作恒零证明。 |
| WP2 验证共享 | `zscope/core/validation/runner.py` 在独立 V0 和证据准备完成后，为白名单内的两个本地引擎寻找双向唯一的镜像。合并证据、引用、CWE、规则与来源后交给 Validator。确认的主项保留镜像终态；主项未确认时镜像仍可独立确认。`parallel_analyzer.py` 汇总实际共享计数。 | 图规则在同位有独立 V0 证明、或与 Clang 获得不同终态时分别保留。完整验证入口用受控模型响应检验仅一个请求、主项确认及别名结案。另测单引擎、不同对象或构建、已有证明、一对多、图规则、主项待复核和拒绝后的独立判定。 |

新增用例集中在 [专项测试](../../tests/test_fast_precision_optimization.py)。[原有 regex 用例](../../tests/test_regex_candidates.py) 的命名过滤断言已改为检验真实返回类型。规则目录 `zscope/rules/builtin_catalog.yaml` 中，calloc、返回状态和拷贝证据规则的 revision 分别更新为 10、11 和 6。

首批回归发现，两个生成器会把缺少可核实来源的不完整构建 ID 写入候选。`zscope/semantics/build_scope.py` 修正了该绑定；fast 在当前已选择的实例上保留对应 USR 与构建收据。专项用例验证局部事实不完整、源码带条件编译时仍保留已选择的构建；陈旧的收据不能用于绑定。

模块说明见[分析流水线](../modules/analysis-pipeline.md)及[接口与报告](../modules/interfaces-reporting.md)。本回执已登记在[报告索引](README.md)。

## 实测环境和命令

从仓库根目录在 WSL 中执行。Clang 索引器用于编译真实的 C/C++ 正反例；Saber 用于方案测试清单已有的后端用例。

```bash
export PATH=/home/zeal/.venvs/zscope-audit-fixes-20261104/bin:/usr/lib/llvm-18/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export Z_SCOPE_TEST_CLANG_INDEXER=/tmp/zscope-dec4-protocol-clang/zscope-clang-indexer
export Z_SCOPE_TEST_SABER=/home/zeal/.local/svf/SVF-linux-x86_64/bin/saber

python -m pytest -q -rs --tb=short \
  tests/test_multi_cwe_classification.py tests/test_candidate_build_identity.py \
  tests/test_cpp_memory_review.py tests/test_regex_candidates.py tests/test_cpp_candidate_domains.py \
  tests/test_cpp_memory_native.py tests/test_clang_ast_cfg_candidates.py \
  tests/test_instance_builtin_consumers.py tests/test_validation_runner.py \
  tests/test_autonomous_validation.py tests/test_agent_docs.py tests/test_fast_precision_optimization.py

product_files=(
  zscope/common/issue_identity.py zscope/reporting/issue_aggregation.py
  zscope/core/candidates/cpp_domains/memory_bounds_integer.py zscope/core/candidates/adapters.py
  zscope/core/candidates/cpp_domains/protocol_ownership_logic.py zscope/core/candidates/regex.py
  zscope/orchestration/parallel_analyzer.py zscope/core/validation/runner.py
  zscope/semantics/build_scope.py zscope/core/candidates/function_facts.py
)
test_files=(tests/test_regex_candidates.py tests/test_fast_precision_optimization.py)
python -m mypy "${product_files[@]}"
python -m mypy --follow-imports=silent "${product_files[@]}" "${test_files[@]}"
python -m compileall -f -q "${product_files[@]}" "${test_files[@]}"
```

产品 mypy 使用仓库默认配置。覆盖测试文件的第二次检查仍报告所有显式列出文件的类型错误；`--follow-imports=silent` 限定报错范围，避免把测试辅助模块间接导入的其他既有测试算作本次改动。

## 实测结果

| 检查 | 实测结果 |
|---|---|
| 方案第 3 节的 11 个测试文件，加专项回归文件 | **740 passed in 171.39s**，0 失败、0 跳过。使用真实 Clang 索引器及 Saber。 |
| 最后补充 WP2 主行判定后，复跑专项用例及受影响的报告、构建身份和内存复核测试 | **79 passed in 32.97s**，0 失败、0 跳过。新增边界为两个候选具有同一 sink、相距较远的主行，分别验证有无共同来源时的行为。该补测与上一行有重叠。 |
| 产品默认 mypy | 10 个改动产品文件，0 错误。 |
| 包含测试的改动范围 mypy | 12 个显式文件，0 错误。 |
| compileall | 12 个文件，退出码 0。 |
| 模块说明、索引与回执写入后的文档复核 | `python -m pytest -q tests/test_agent_docs.py` 得到 **6 passed in 2.54s**；4 个改动 Markdown 文件均为 UTF-8 无 BOM、LF 且以换行结尾。 |

最后一次补测使用以下命令。

```bash
python -m pytest -q --tb=short tests/test_fast_precision_optimization.py \
  tests/test_multi_cwe_classification.py tests/test_candidate_build_identity.py tests/test_cpp_memory_review.py
```

## 验收范围

本轮覆盖规则与队列行为。全量 Range 默认及含复核视图的真值 ID 集、精确率和实际模型调用成本仍须由对照扫描衡量。可将历史 83 个默认真值与 119 个含复核真值作为逐 ID 对照，分别核对新增与丢失项。
