# C/C++ 扫描耗时与精度诊断开发自测

2026-12-02，在 WSL Ubuntu 的 Linux 虚拟环境执行。[任务书 2](../plans/task2_cpp_latency_accuracy_investigation.md)中的开发改动和定向自测覆盖 WP-T2-1 至 WP-T2-4。最终签发及 Exp-A 至 Exp-D 的真实模型对照由主审核 Agent 负责。

## 改动清单

以下为本任务实际涉及的仓库相对路径。共享工作区另有并行中的 native 内存规则与证据回放改动。

| 工作包 | 路径 | 行为 |
|---|---|---|
| WP-T2-1 | `zscope/common/scan_profile.py`、`zscope/orchestration/scan_session.py`、`zscope/reporting/json_io.py` | 按次启动和停止采样，记录墙钟、阶段缺口、生效并发和外部进程。单入口保留原 JSON 结构，批量报告保留共享对象格式。旁文件记录写盘后的最终计时。 |
| WP-T2-1 | `zscope/orchestration/parallel_analyzer.py`、`zscope/orchestration/scheduler.py`、`zscope/core/analysis/analyzer.py`、`zscope/core/candidates/pipeline.py`、`zscope/core/validation/explanation.py`、`zscope/core/validation/evidence_completion.py` | 在候选、报告和解释的真实调用点计时，将本轮画像传到调度线程。 |
| WP-T2-1 | `zscope/retrieval/clang_backend.py`、`clang_batch.py`、`clang_tooling_evidence.py`、`indexing_runtime.py`、`unified_backend.py`、`svf_analyzer.py`、`build_llvm.py`（均在同目录） | 区分基础索引、派生重建、bitcode 和工具运行，记录次数、命中、累计秒数与最大秒数。 |
| WP-T2-1、2 | `zscope/framework/llm_usage.py`、`zscope/framework/llm_client.py` | 每个物理尝试入账，记录候选、验证组、分析单元、attempt、修复标记、错误类别与 HTTP 状态。分别计量退避、冷却、容量排队和失败估算 token；明确参数错误快速返回，带明确上限的 max_tokens 最多向下钳位一次。 |
| WP-T2-2 | `zscope/config/v3.py`、`config.py`、`support.py`、`runtime_defaults.yaml`（均在同目录）；`zscope.c_cpp.yaml`、`zscope.java.yaml`、`zscope/web/static/index.html` | 接通统一并发预算，保留显式覆盖和 endpoint 约束。C/C++ 可单独设置分层 worker 数；V1 默认 default、V3 默认 all。 |
| WP-T2-2 | `zscope/orchestration/hierarchical_discovery.py`、`zscope/orchestration/parallel_analyzer.py` | 函数和同层 feature 有界并行，module 按序；每批复核输入并按稳定顺序发布。单元超时单列已结算 token 和未完成单元。 |
| WP-T2-2 | `zscope/core/validation/runner.py`、`zscope/agents/validator_agent/agent.py` | 协调线程保留候选顺序及终态写入。证据准备并行，初审支持 low/disabled，修复调用单独标记。按明确策略选择 V3，并保留失败类别和完成轮数。 |
| WP-T2-2 | `zscope/retrieval/validation_facts.py`、`zscope/core/validation/review_checks.py` | 同一 TU 和构建身份只允许一个线程收集事实；复用前核对依赖与编译器环境，缺完整查找证据时回到实际预处理探针。 |
| WP-T2-3 | `scripts/diagnose_scan_profile.py`、`tests/test_diagnose_scan_profile.py` | 读取逻辑报告、账本、计时或 truth。输出耗时瀑布、容量差、延迟分位数、成本排名、验证归因和既有评分器结果。 |
| WP-T2-4 类型检查 | `zscope/core/candidates/cpp_domains/native_memory.py`、`zscope/core/validation/review_checks.py` | 共享工作区新增的三个字典查询允许收到空键。为通过全项目 mypy，在三个局部映射上补了键类型标注，字典内容与查询逻辑沿用原实现。 |
| 文档 | `README.md`、`docs/agent-rules/configuration/AGENTS.md`、`docs/modules/configuration-state.md`、`execution-orchestration.md`、`analysis-pipeline.md`、`benchmarking.md`（后三个均在 modules）、`docs/reports/README.md`、本回执 | 说明配置优先级、并发与统计口径，并提供复核入口。 |

其余测试变更均位于 `tests/`。配置相关包括 `test_config_v3.py`、`test_config_v3_entrypoints.py`、`test_config_v3_preparation.py`、`test_config_stop_at_consumers.py` 和 `test_mcp_saved_config_prepare_r37.py`。运行相关包括 `test_hierarchical_discovery.py`、`test_llm_client_4xx_diag.py`、`test_review_fact_checks.py`、`test_validation_runner.py`、`test_autonomous_validation.py` 和 `test_scan_session_instances.py`。自主验证夹具使用当前协议的 FACT_V3 引用。

## 并发配置的核对口径

显式 `concurrency.*` 优先。测试将 `execution.max_workers` 设为 8，验证 profile 的端点上限设为 3，解析出入口 8、验证 8、证据准备 4、LLM 3。给定端点上限 L 时，任务书的“max(W, L) 且不超过 L”取值就是 L；未声明 L 时采用 W。显式全局 LLM 容量仍受各端点实际容量约束。分层发现省略配置时取验证 worker 数和 8 的较小值。

## 小工程实测

同一个临时 C 工程包含 2 个翻译单元、6 个函数。走正常 ScanSessionRunner、真实 Clang 索引和 Validator 的 HTTP 客户端，本地模拟响应替代对外请求。测试从持久化报告读回四组 metadata，并校验顶层阶段加上缺口等于墙钟。12 条候选有终态，其中 10 条待复核，2 条为去重别名。12 次 V1 请求均带 candidate_uid、validation_cluster_uid、unit_id 和 attempt。模拟提供方报告 720 个 token。

报告内实测样本如下。

```json
{
  "concurrency_profile": {
    "avg_active_validator_workers": 0.04589663783350451,
    "avg_inflight_http_requests": 0.00819012529940794,
    "avg_waiting_on_cooldown_or_backoff": 0.0,
    "effective_llm_parallelism": 0.007324459377686017,
    "max_active_validator_workers": 2,
    "max_inflight_http_requests": 2,
    "max_waiting_on_cooldown_or_backoff": 0,
    "samples": 8
  },
  "effective_concurrency": {
    "base_url_max_concurrent_requests": 4,
    "entry_workers": 2,
    "evidence_completion_workers": 2,
    "execution.max_workers": null,
    "hierarchical_workers": 2,
    "llm_max_inflight": 4,
    "profile_endpoint_limits": {
      "default": 4
    },
    "svf_workers": 4,
    "validator_workers": 2
  },
  "phase_timings_seconds": {
    "backend_signals_s": 0.0023,
    "bitcode_build_s": 0.0,
    "cache_io_s": 0.0,
    "clangd_base_s": 0.0,
    "derived_rebuild_s": 0.0,
    "evidence_pack_s": 0.6405633981339633,
    "feature_compose_s": 0.0,
    "graph_units_s": 0.042300000000000004,
    "hierarchical_discovery_s": 2.857192885130644e-05,
    "indexing_and_clang_s": 1.1735021759523079,
    "leaf_functions_s": 0.0,
    "local_engines_s": 0.5685,
    "module_compose_s": 0.0,
    "native_indexer_s": 0.10234727500937879,
    "report_dedup_and_persist_s": 0.11960125900804996,
    "require_current_checks_s": 0.0,
    "review_fact_store_prepare_s": 0.0,
    "saber_s": 0.0,
    "static_candidate_pass_s": 0.9632826179731637,
    "svf_total_s": 0.0,
    "unaccounted_gap_s": 5.428350895061158,
    "unit_timeout_wasted_s": 0.0,
    "v0_proof_s": 0.0523629110539332,
    "validation_explainer_s": 0.0,
    "validation_prepare_s": 0.6950023109093308,
    "validation_v1_s": 0.0848493204684928,
    "validation_v2_s": 0.00017141574062407017,
    "validation_v3_s": 0.0,
    "wpa_ander_s": 0.0
  },
  "scan_wall_seconds": 8.464788567041978,
  "subprocess_profile": {
    "clang_ast_dump": {
      "cache_hits": 0,
      "calls": 0,
      "max_s": 0.0,
      "total_s": 0.0
    },
    "clang_cfg_dump": {
      "cache_hits": 0,
      "calls": 0,
      "max_s": 0.0,
      "total_s": 0.0
    },
    "clang_preprocessor_probe": {
      "cache_hits": 0,
      "calls": 0,
      "max_s": 0.0,
      "total_s": 0.0
    },
    "llvm_link": {
      "cache_hits": 0,
      "calls": 0,
      "max_s": 0.0,
      "total_s": 0.0
    },
    "saber": {
      "cache_hits": 0,
      "calls": 0,
      "max_s": 0.0,
      "total_s": 0.0
    },
    "wpa": {
      "cache_hits": 0,
      "calls": 0,
      "max_s": 0.0,
      "total_s": 0.0
    },
    "zscope_clang_indexer": {
      "cache_hits": 0,
      "calls": 2,
      "max_s": 0.05132820503786206,
      "total_s": 0.10236782603897154
    }
  }
}
```

同次扫描账本如下。

```json
{
  "conservation_passed": true,
  "estimated_failed_tokens": 0,
  "http_error_breakdown": {},
  "http_status_counts": {},
  "provider_reported_tokens": 720,
  "total_backoff_sleep_ms": 0.0,
  "total_cooldown_wait_ms": 0.0,
  "total_semaphore_wait_ms": 0.0
}
```

主报告采样 8.465 秒，写盘后的旁文件采样 8.539 秒。模型调用的 P50 为 5 毫秒，P95 和最大值均为 6 毫秒。该模拟用时只验证测量链路。

## 2026-11-06 归档实测

```bash
python scripts/diagnose_scan_profile.py --report docs/reports/benchmarks/20261106-three-depth-review --format markdown
```

| 扫描 | 墙钟秒 | 有效 LLM 并行度 | 调用 | 截断 | 未归因秒 |
|---|---:|---:|---:|---:|---:|
| fast | 9931.09 | 1.48 | 607 | 123 | — |
| balanced | 34390.82 | 1.25 | 4160 | 125 | — |
| deep | 85147.75 | 0.99 | 7456 | 216 | — |

fast 评分｜TP 65 · raw FP 19 · 同真值额外报告 17 · effective FP 2

balanced 评分｜TP 79 · raw FP 34 · 同真值额外报告 24 · effective FP 10

deep 评分｜TP 82 · raw FP 38 · 同真值额外报告 26 · effective FP 12

## 验证命令和结果

以下命令从仓库根运行。小工程报告和账本路径为这次运行的实际 WSL 临时路径，重新生成时使用新路径。

```bash
source ~/.venvs/zscope-audit-fixes-20261104/bin/activate
```

并发、账本、策略、配置和调度回归。

```bash
Z_SCOPE_TEST_CLANG_INDEXER=/tmp/zscope-task1-build/zscope-clang-indexer python -m pytest -q -s tests/test_config_v3.py tests/test_config_v3_entrypoints.py tests/test_config_v3_preparation.py tests/test_config_stop_at_consumers.py tests/test_mcp_saved_config_prepare_r37.py tests/test_hierarchical_discovery.py tests/test_llm_client_4xx_diag.py tests/test_llm_client_base_url_balancing.py tests/test_scan_token_budget.py tests/test_validation_runner.py tests/test_autonomous_validation.py tests/test_review_fact_checks.py tests/test_evidence_completion.py tests/test_diagnose_scan_profile.py tests/test_scan_scheduler.py tests/test_scan_session_jobs.py tests/test_agent_docs.py --tb=short
```

单入口、报告和原生实例回归。

```bash
Z_SCOPE_TEST_CLANG_INDEXER=/tmp/zscope-task1-build/zscope-clang-indexer python -m pytest -q tests/test_candidate_pipeline.py tests/test_report_assembler.py tests/test_report_json_io.py tests/test_single_entry_active_discovery.py tests/test_scan_session_instances.py -k "not multifile_scan_profile_smoke" --tb=short
```

补齐流式报告读取的六个用例。

```bash
PYTHONPATH=/tmp/zscope-task2-receipt-ijson python -m pytest -q tests/test_report_json_io.py -k streaming_reader --tb=short
```

极小工程正式样本。

```bash
Z_SCOPE_TEST_CLANG_INDEXER=/tmp/zscope-task1-build/zscope-clang-indexer python -m pytest -q -s tests/test_scan_session_instances.py::test_multifile_scan_profile_smoke --tb=short --basetemp=/tmp/zscope-task2-receipt-20261202-final
```

以该样本复核逐行账本。

```bash
python scripts/diagnose_scan_profile.py --report /tmp/zscope-task2-receipt-20261202-final/test_multifile_scan_profile_sm0/zscope_batch_report.json --usage /tmp/zscope-task2-receipt-20261202-final/test_multifile_scan_profile_sm0/.zscope_snapshots/llm_usage_events_79c50f95c3614e2db47c54e1ebb8d722.jsonl --metrics /tmp/zscope-task2-receipt-20261202-final/test_multifile_scan_profile_sm0/zscope_batch_report.timings.json --format json
```

定向强制编译。

```bash
python -m compileall -f -q zscope/common/scan_profile.py zscope/orchestration/scan_session.py zscope/orchestration/parallel_analyzer.py zscope/orchestration/scheduler.py zscope/core/validation/explanation.py zscope/core/validation/evidence_completion.py zscope/retrieval/clang_backend.py zscope/retrieval/clang_batch.py zscope/retrieval/clang_tooling_evidence.py zscope/retrieval/indexing_runtime.py zscope/retrieval/unified_backend.py zscope/retrieval/svf_analyzer.py zscope/retrieval/build_llvm.py zscope/reporting/json_io.py zscope/core/analysis/analyzer.py zscope/core/candidates/pipeline.py zscope/config/config.py zscope/config/support.py zscope/config/v3.py zscope/framework/llm_client.py zscope/framework/llm_usage.py zscope/orchestration/hierarchical_discovery.py zscope/core/validation/runner.py zscope/core/validation/review_checks.py zscope/retrieval/validation_facts.py zscope/agents/validator_agent/agent.py scripts/diagnose_scan_profile.py tests/test_config_stop_at_consumers.py tests/test_config_v3.py tests/test_config_v3_entrypoints.py tests/test_config_v3_preparation.py tests/test_mcp_saved_config_prepare_r37.py tests/test_llm_client_4xx_diag.py tests/test_validation_runner.py tests/test_hierarchical_discovery.py tests/test_review_fact_checks.py tests/test_diagnose_scan_profile.py tests/test_autonomous_validation.py tests/test_scan_session_instances.py
```

产品全量类型检查。

```bash
python -m mypy zscope
```


### 原始计数与复核

| 项目 | WSL 原始结果 |
|---|---|
| 17 个定向测试文件 | 4 failed, 490 passed in 529.65s。四个作业检查点用例在运行时检测到语义依赖或 native 工具发生变化。 |
| 八个模拟叶子，串行与 4 worker | 定向轮 0.5380 / 0.1695 秒，3.17 倍；上述 17 文件轮 0.5505 / 0.1888 秒，2.92 倍。两轮的峰值均为 4，去除 elapsed_seconds 的序列化产物逐字节相同。 |
| 同输入恢复与输入变更撤销检查点 | 使用稳定输入复核，2 passed in 132.26s。 |
| 外来检查点与字节篡改检查点 | 使用同一稳定副本复核，2 passed in 101.32s。主回归的 494 个用例均有通过记录。 |
| 单入口、报告和实例 | 28 passed, 6 skipped, 1 deselected in 65.09s。冒烟用例另行计数。6 个跳过项需要 benchmark extra 的 ijson，在临时目录补齐后，原 6 项全部通过，6 passed, 3 deselected in 2.12s。 |
| 小工程 | 1 passed in 18.73s。逐行诊断以状态 0 退出。 |
| 定向 compileall | 退出码 0，无输出。 |
| 全项目 mypy | 最后一次输出 `Success: no issues found in 398 source files`。共享工作区中途曾报告 2 个文件的 3 处字典键类型错误。 |
| V3 零轮和部分成功后失败 | 补充复核 1 passed in 3.43s。一个用例同时检查 0 轮和 2 轮成功后抛错的分支。 |

流式读取测试使用项目声明的可选依赖且只安装在 WSL 临时目录。

```bash
python -m pip --disable-pip-version-check install --retries 1 --timeout 10 --target /tmp/zscope-task2-receipt-ijson "ijson>=3.4,<4"
```

类型修正和轮数回归的补充命令如下。

```bash
python -m compileall -f -q zscope/core/candidates/cpp_domains/native_memory.py zscope/core/validation/review_checks.py zscope/agents/validator_agent/agent.py
python -m pytest -q tests/test_validation_runner.py::test_failed_investigation_retains_completed_rounds --tb=short
python -m mypy zscope
```

四个检查点用例使用同一份临时本地副本重试，其中包含当前 zscope、native/clang-indexer、对应测试、pyproject.toml 和同一构建的索引器。这样可以复核稳定输入，保留产品的依赖变化检查。

```bash
cd /tmp/zscope-task2-job-check.yZTXe0 && Z_SCOPE_TEST_CLANG_INDEXER=/tmp/zscope-task2-job-check.yZTXe0/zscope-clang-indexer python -m pytest -q tests/test_scan_session_jobs.py::test_same_input_restart_reuses_the_checkpoint tests/test_scan_session_jobs.py::test_changed_input_revokes_the_old_checkpoint --tb=short
cd /tmp/zscope-task2-job-check.yZTXe0 && Z_SCOPE_TEST_CLANG_INDEXER=/tmp/zscope-task2-job-check.yZTXe0/zscope-clang-indexer python -m pytest -q tests/test_scan_session_jobs.py::test_foreign_checkpoint_json_is_rejected tests/test_scan_session_jobs.py::test_checkpoint_whose_bytes_do_not_match_its_receipt_is_rejected --tb=short
```

开发过程中，以下核心组首次输出 `2 failed, 240 passed in 29.65s`。两条失败是跨构建复用的请求内容包含了运行期单元 ID，改为只向调用跟踪传递该 ID 后，两条断言均在 17 文件回归中通过。实际 Clang 事实、端点和证据补全组另有 `140 passed in 12.96s`。最初的 WSL 环境缺 httpx，未登录 shell 也未找到 Clang；有效结果使用上述登录环境与虚拟环境。

```bash
Z_SCOPE_TEST_CLANG_INDEXER=/tmp/zscope-task1-build/zscope-clang-indexer python -m pytest -q -s tests/test_config_v3.py tests/test_hierarchical_discovery.py tests/test_llm_client_4xx_diag.py tests/test_validation_runner.py tests/test_autonomous_validation.py tests/test_diagnose_scan_profile.py tests/test_review_fact_checks.py --tb=short
python -m pytest -q tests/test_review_fact_checks.py tests/test_llm_client_base_url_balancing.py tests/test_evidence_completion.py --tb=short
```

小工程调试时，第一版每个函数都带同一资源模式，产生了 36 条终态。将同一模式只留在两个函数后得到 12 条。一次模拟 SSE 使用了文字转义符，触发客户端等待；现有夹具发送真实换行，并断言提供方 token 大于零、失败估算为零、错误分布为空。以上调试运行均未对外请求模型。

## 统计边界与交接

- 顶层墙钟只计一次。并发阶段重叠时按活跃 worker 数分摊，嵌套 SVF 单列；细项、外部进程及等待均可重叠。每秒采样之外，还在 worker 和请求进出时积分，保留短任务的峰值。
- 冷缓存首次提取包含版本、依赖、预处理、AST、CFG 及一次预处理复核。四线程同时请求同一 TU 的测试验证八个请求共享第一次提取，改写源码后旧事实失效。签发收据时仍核对证据绑定与依赖。相同 TU 或相同事实 ID 的工作会互等，不同 TU 可并行；不能证明负向 include 查找完整或涉及时间宏时仍需执行编译器探针。
- 真实项目的头文件布局、工具链、网关抖动和重复运行缓存命中率会影响结果。分层发现使用批次屏障，慢单元可使同一批的其余 worker 暂时空闲。
- 小工程采用 fast 路径，SVF 和深层模块在样本里为零。报告保留动作间的未归因时间。本轮没有真实模型的精度或召回新成绩；历史 Deep 未计量的 6.28 小时也不能从历史总数拆回各个原因。
- 完整 Range、四组真实模型 A/B 和最终结论留在独立验收阶段。历史报告、ground truth 和评分实现保持原有内容。

## 第 1 轮整改回执（2026-12-02，供第 2 轮复验）

[第 1 轮独立验收意见](task2_cpp_latency_accuracy_acceptance.md)中的 4 项 P1 和 3 项 P2 已完成开发整改。上文记录首轮实现和当时的实测数据，下表记录整改后的行为、测试和复现命令。

| 验收项 | 整改与回归证据 |
|---|---|
| P1-1 · V3 停止原因 | 验证器将调查结果的停止原因写入候选，报告将其投影到候选终态。离线诊断优先读终态字段，旧报告读最后一次 `investigation_synthesis`。端到端用例从实际调查路径生成四种结果，在仅含终态的新、旧两种报告上都精确得到 `decision_complete`、`investigation_exhausted`、`malformed_output`、`investigation_error` 各 1 条。 |
| P1-2 · HTTP 400 与备选模型 | 每个模型从调用方指定的输出上限开始，遇到明确且更小的上限最多调低一次。每个失败请求都记录错误分类，无法调低或再次失败时切换模型。回归覆盖备选模型直接成功、备选模型独立调低后成功，以及没有可用上限的 400；检查请求顺序、上限、失败轨迹、账本和零退避。 |
| P1-3 · 两个复跑失败用例 | 小工程仍有两个 C 文件、6 个函数，在两个函数中各放入 3 组独立的资源操作。保留 10–15 条终态的验收区间、四组元数据及账本守恒断言。并发测试使用 8 个各等待 0.20 秒的叶子，4 个 worker 的加速断言提高到大于 3 倍。 |
| P1-4 · 慢叶子占用并发槽位 | 函数层和特性层改为有界滑动窗口，一个单元完成就可以补交下一个单元。提交和完成时检查取消及输入版本，层末强制复核后按单元 ID 稳定归并、写盘。反例中 7 个快叶子均先于首个慢叶子完成。取消时停止补交。如果已有模型请求阻塞，调用方仍能收到取消异常。另有回归验证层末输入失效时本层没有缓存文件。 |
| P2-1 · 墙钟归属 | 批量索引构造走现有索引计时入口，另记录工程语义就绪检查、实例输入检查、入口实例编排。编排阶段只取没有其他已知顶层阶段在执行的那部分墙钟。确定性时钟用例将 10 秒分别还原为 2 秒编排、3 秒输入检查、4 秒静态候选和 1 秒未归类。 |
| P2-2 · 瞬态调查错误 | `investigation_error` 纳入瞬态结果，初始验证和 V2b 裁决的缓存测试均覆盖该值，避免在后续扫描中重放这次错误。 |
| P2-3 · 三项补口 | Balanced 策略回归覆盖中等风险候选在 V1 给出有效补证请求后以 `v1_missing_fact_request` 升级并实际调用 V3。跨构建摘要复用成功后刷新写盘失败单计 `cache_refresh_unavailable`，新摘要首次写盘失败仍产生缺口。网关给出 `exceeds maximum allowed value N` 或 `valid range of max_tokens is [1, N]` 时均能读出上限。 |

### WSL 实测

| 样本 | 本轮结果 |
|---|---|
| 8 个等时叶子，串行 / 4 worker | 定向回归为 1.6457 / 0.4406 秒，3.74 倍。补齐阻塞请求的取消处理后，最终复核为 1.6490 / 0.4495 秒，3.67 倍。去掉 `elapsed_seconds` 后，两个报告序列化结果逐字节一致。 |
| 1 个 0.30 秒慢叶子加 7 个 0.04 秒快叶子，串行 / 4 worker | 定向回归为 0.6136 / 0.3305 秒，最终复核为 0.6170 / 0.3353 秒。逐个检查快叶子的完成顺序，去掉运行时间后的产物也逐字节一致。 |
| 多文件离线扫描，真实原生索引器、本地模拟模型响应 | 12 条候选终态，索引器调用 2 次。模拟响应上报 720 token，失败估算为 0，账本守恒通过。HTTP 错误分布为空，退避、冷却和信号量等待均为 0。 |
| 同一次扫描的墙钟 | 总计 9.1200 秒，其中索引 1.2329 秒，语义就绪检查 0.4065 秒，实例输入检查 2.2019 秒，入口实例编排 3.1214 秒；剩余未归类 0.1204 秒，占 1.32%。验收记录里的旧样本为 5.133 / 7.493 秒未归类（68.5%）。本轮增加了夹具中的资源操作，两次扫描耗时不宜直接用于计算加速比。 |

### 验证命令与结果

在仓库根目录的 WSL Ubuntu 虚拟环境 `~/.venvs/zscope-audit-fixes-20261104` 运行。

```bash
python -m pytest -q -s tests/test_validation_runner.py tests/test_validator_investigation_session.py tests/test_hierarchical_discovery.py tests/test_llm_client_4xx_diag.py tests/test_llm_client_base_url_balancing.py tests/test_diagnose_scan_profile.py tests/test_report_assembler.py tests/test_scan_session_resume_svf.py --tb=short
python -m pytest -q -s tests/test_validation_runner.py tests/test_hierarchical_discovery.py tests/test_llm_client_4xx_diag.py tests/test_diagnose_scan_profile.py tests/test_scan_session_resume_svf.py::test_empty_diff_path_result_stops_before_single_entry_fallback --tb=short
python -m pytest -q -s tests/test_hierarchical_discovery.py --tb=short
Z_SCOPE_TEST_CLANG_INDEXER=/tmp/zscope-task1-build/zscope-clang-indexer python -m pytest -q -s tests/test_scan_session_instances.py::test_multifile_scan_profile_smoke --tb=short
python -m compileall -f -q zscope/framework/llm_client.py zscope/core/validation/runner.py zscope/reporting/assembler.py zscope/orchestration/hierarchical_discovery.py zscope/orchestration/scan_session.py zscope/orchestration/parallel_analyzer.py zscope/common/scan_profile.py scripts/diagnose_scan_profile.py tests/test_validation_runner.py tests/test_llm_client_4xx_diag.py tests/test_hierarchical_discovery.py tests/test_scan_session_instances.py tests/test_diagnose_scan_profile.py tests/test_scan_session_resume_svf.py
python -m mypy zscope
python -m pytest -q tests/test_agent_docs.py
```

- 八文件回归首次为 `2 failed, 331 passed in 55.60s`。新调查测试的成功样本同时给出了不确定判定和已完成决策的停止原因，现已改为符合协议的成功判定。另一处空 diff 测试的替身缺少当前计划对象的 `function_coverage` 字段，已为替身补齐空列表。
- 修正两处夹具并补充反例后，定向复核为 `144 passed in 17.21s`，包含上述两条失败用例。多文件离线扫描单独运行，结果为 `1 passed in 20.09s`。随后用阻塞请求验证取消可以提前返回，最终分层发现测试为 `38 passed in 7.38s`。各次回归有重叠，计数分列。
- 定向强制编译退出码为 0。全项目类型检查通过（398 个源码文件），文档测试为 `6 passed in 2.54s`。

本轮开发自测使用本地模拟模型。真实模型 Exp-A 至 Exp-D、精度与召回的对照结果以及最终签发，按验收清单第 4 节在独立复验后进行。
