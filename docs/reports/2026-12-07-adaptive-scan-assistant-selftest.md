# 副驾驶与自适应静态扫描开发回执

2026-12-07 · [定稿 v4](../plans/2026-12-05-zero-friction-adaptive-scan-and-agent-integration-design.md)

## 交付结论

四批九个工作包（Batch 1–3 核心闭环 + 9 项验收修复 + Batch 4 增量/告警闭环）已实现并通过 WSL Linux 定向回归验证。Windows Coding Agent 到实际业务服务器的端到端验收由验收方执行。

## 按工作包核对改动

以下路径按职责列出，同一文件可承载多个工作包。测试目录内原有的其他修改继续保留。

### WP-1A

同端口 WebUI 与 Assistant MCP、工程选择和懒绑定、模型配置、env 加载、测活与预约入口。

- [pyproject.toml](../../pyproject.toml)
- [zscope/cli/cli.py](../../zscope/cli/cli.py)
- [zscope/cli/serve.py](../../zscope/cli/serve.py)
- [zscope/mcp/__init__.py](../../zscope/mcp/__init__.py)
- [zscope/mcp/server.py](../../zscope/mcp/server.py)
- [zscope/mcp/http_server.py](../../zscope/mcp/http_server.py)
- [zscope/mcp/assistant.py](../../zscope/mcp/assistant.py)
- [zscope/web/projects.py](../../zscope/web/projects.py)
- [zscope/web/server.py](../../zscope/web/server.py)
- [zscope/config/project_env.py](../../zscope/config/project_env.py)
- [zscope/config/editor.py](../../zscope/config/editor.py)
- [zscope/config/v3.py](../../zscope/config/v3.py)
- [zscope/config/support.py](../../zscope/config/support.py)
- [tests/test_assistant_server.py](../../tests/test_assistant_server.py)
- [README.md](../../README.md)
- [docs/modules/interfaces-reporting.md](../../docs/modules/interfaces-reporting.md)
- [docs/modules/configuration-state.md](../../docs/modules/configuration-state.md)

### WP-1B

项目原语查询、发现、人工审阅、显式跳过及报告披露。

- [zscope/web/semantics_service.py](../../zscope/web/semantics_service.py)
- [zscope/config/semantics_workflow.py](../../zscope/config/semantics_workflow.py)
- [zscope/config/project_semantics.py](../../zscope/config/project_semantics.py)
- [zscope/orchestration/instance_semantics_context.py](../../zscope/orchestration/instance_semantics_context.py)
- [zscope/orchestration/scan_session.py](../../zscope/orchestration/scan_session.py)
- [zscope/mcp/assistant.py](../../zscope/mcp/assistant.py)
- [tests/test_assistant_server.py](../../tests/test_assistant_server.py)
- [docs/modules/configuration-state.md](../../docs/modules/configuration-state.md)

### WP-2A

C/C++ 编译参数适配、v3 同源 schema、原始库派生、收据和单 TU 缓存。

- [zscope/config/config.py](../../zscope/config/config.py)
- [zscope/config/support.py](../../zscope/config/support.py)
- [zscope/config/v3.py](../../zscope/config/v3.py)
- [zscope/retrieval/compile_commands_prepare.py](../../zscope/retrieval/compile_commands_prepare.py)
- [zscope/retrieval/code_index.py](../../zscope/retrieval/code_index.py)
- [zscope/retrieval/clang_backend.py](../../zscope/retrieval/clang_backend.py)
- [zscope/retrieval/unified_backend.py](../../zscope/retrieval/unified_backend.py)
- [zscope/retrieval/svf_analyzer.py](../../zscope/retrieval/svf_analyzer.py)
- [zscope/retrieval/build_llvm.py](../../zscope/retrieval/build_llvm.py)
- [tests/test_assistant_build.py](../../tests/test_assistant_build.py)
- [docs/agent-rules/configuration/AGENTS.md](../../docs/agent-rules/configuration/AGENTS.md)
- [docs/modules/retrieval-backends.md](../../docs/modules/retrieval-backends.md)
- [README.md](../../README.md)

### WP-2B

根据当前真实链接记录拆分可执行目标，保留未归属输入及冲突证据。

- [zscope/cli/link_record.py](../../zscope/cli/link_record.py)
- [zscope/retrieval/build_llvm.py](../../zscope/retrieval/build_llvm.py)
- [tests/test_assistant_build.py](../../tests/test_assistant_build.py)
- [docs/modules/retrieval-backends.md](../../docs/modules/retrieval-backends.md)

### WP-2C

生成编译库、两级预检、预约三态、结构化诊断和随包六步引导。

- [zscope/orchestration/build_preflight.py](../../zscope/orchestration/build_preflight.py)
- [zscope/orchestration/jobs/schedules.py](../../zscope/orchestration/jobs/schedules.py)
- [zscope/orchestration/jobs/fingerprint.py](../../zscope/orchestration/jobs/fingerprint.py)
- [zscope/mcp/assistant.py](../../zscope/mcp/assistant.py)
- [zscope/mcp/skills/zscope-assistant/SKILL.md](../../zscope/mcp/skills/zscope-assistant/SKILL.md)
- [pyproject.toml](../../pyproject.toml)
- [tests/test_assistant_build.py](../../tests/test_assistant_build.py)
- [docs/modules/execution-orchestration.md](../../docs/modules/execution-orchestration.md)

### WP-3A

按资源和目标规模规划后端、范围与本地并发，预览和静态扫描报告共用规格。

- [zscope/orchestration/adaptive_spec.py](../../zscope/orchestration/adaptive_spec.py)
- [zscope/orchestration/scan_session.py](../../zscope/orchestration/scan_session.py)
- [zscope/config/config.py](../../zscope/config/config.py)
- [zscope/config/v3.py](../../zscope/config/v3.py)
- [zscope/retrieval/indexing_runtime.py](../../zscope/retrieval/indexing_runtime.py)
- [zscope/retrieval/code_index.py](../../zscope/retrieval/code_index.py)
- [zscope/retrieval/clang_backend.py](../../zscope/retrieval/clang_backend.py)
- [zscope/retrieval/clang_extractor_pool.py](../../zscope/retrieval/clang_extractor_pool.py)
- [zscope/retrieval/clang_input_watch.py](../../zscope/retrieval/clang_input_watch.py)
- [zscope/retrieval/compile_commands_prepare.py](../../zscope/retrieval/compile_commands_prepare.py)
- [zscope/retrieval/build_llvm.py](../../zscope/retrieval/build_llvm.py)
- [zscope/retrieval/unified_backend.py](../../zscope/retrieval/unified_backend.py)
- [zscope/retrieval/svf_analyzer.py](../../zscope/retrieval/svf_analyzer.py)
- [zscope/orchestration/scheduler.py](../../zscope/orchestration/scheduler.py)
- [zscope/orchestration/primitive_discovery.py](../../zscope/orchestration/primitive_discovery.py)
- [zscope/orchestration/primitive_contract_proposals.py](../../zscope/orchestration/primitive_contract_proposals.py)
- [zscope/orchestration/user_config_inference.py](../../zscope/orchestration/user_config_inference.py)
- [zscope/orchestration/global_modeler.py](../../zscope/orchestration/global_modeler.py)
- [zscope/orchestration/hierarchical_discovery.py](../../zscope/orchestration/hierarchical_discovery.py)
- [zscope/orchestration/subagents.py](../../zscope/orchestration/subagents.py)
- [zscope/core/validation/evidence_completion.py](../../zscope/core/validation/evidence_completion.py)
- [tests/test_assistant_adaptive.py](../../tests/test_assistant_adaptive.py)
- [tests/test_clang_extractor_pool.py](../../tests/test_clang_extractor_pool.py)
- [docs/modules/execution-orchestration.md](../../docs/modules/execution-orchestration.md)

### WP-3B

模型窗口慢启动、过载减半与恢复、带 TTL 的容量学习、子进程内存背压和 Validator 队列。

- [zscope/framework/llm_client.py](../../zscope/framework/llm_client.py)
- [zscope/framework/llm_capacity.py](../../zscope/framework/llm_capacity.py)
- [zscope/core/analysis/analyzer.py](../../zscope/core/analysis/analyzer.py)
- [zscope/rules/analyzer.py](../../zscope/rules/analyzer.py)
- [zscope/orchestration/parallel_analyzer.py](../../zscope/orchestration/parallel_analyzer.py)
- [zscope/core/validation/runner.py](../../zscope/core/validation/runner.py)
- [zscope/retrieval/indexing_runtime.py](../../zscope/retrieval/indexing_runtime.py)
- [tests/test_assistant_adaptive.py](../../tests/test_assistant_adaptive.py)
- [docs/modules/agent-runtime.md](../../docs/modules/agent-runtime.md)
- [docs/modules/analysis-pipeline.md](../../docs/modules/analysis-pipeline.md)

### WP-4A

持久化作业、预约、单项目 MCP 与 Assistant MCP 的 `diff_base`/`diff_head`/`diff_paths`/`maintain` 增量与维护扫描支持，兼容旧作业库平滑迁移。

- [zscope/orchestration/jobs/runner.py](../../zscope/orchestration/jobs/runner.py)
- [zscope/orchestration/jobs/store.py](../../zscope/orchestration/jobs/store.py)
- [zscope/orchestration/jobs/owner.py](../../zscope/orchestration/jobs/owner.py)
- [zscope/orchestration/jobs/service.py](../../zscope/orchestration/jobs/service.py)
- [zscope/orchestration/jobs/schedules.py](../../zscope/orchestration/jobs/schedules.py)
- [zscope/mcp/jobs_adapter.py](../../zscope/mcp/jobs_adapter.py)
- [zscope/mcp/provider.py](../../zscope/mcp/provider.py)
- [zscope/mcp/assistant.py](../../zscope/mcp/assistant.py)
- [tests/test_assistant_batch4.py](../../tests/test_assistant_batch4.py)
- [tests/test_mcp_jobs.py](../../tests/test_mcp_jobs.py)
- [tests/test_scan_schedules.py](../../tests/test_scan_schedules.py)

### WP-4B

告警分页筛选、单条详情（含历史 `job_id` 快照）、批量确认/误报回填、处置与业务假设审阅 MCP 工具及随包 Skill 更新，复用既有 Web 评审与反馈服务。

- [zscope/mcp/assistant_findings.py](../../zscope/mcp/assistant_findings.py)
- [zscope/mcp/assistant.py](../../zscope/mcp/assistant.py)
- [zscope/mcp/skills/zscope-assistant/SKILL.md](../../zscope/mcp/skills/zscope-assistant/SKILL.md)
- [zscope/reporting/job_result_projection.py](../../zscope/reporting/job_result_projection.py)
- [zscope/web/review_reports.py](../../zscope/web/review_reports.py)
- [zscope/web/acceptance_service.py](../../zscope/web/acceptance_service.py)
- [zscope/web/services.py](../../zscope/web/services.py)
- [tests/test_assistant_batch4.py](../../tests/test_assistant_batch4.py)

## 外部接口

在 Linux 上运行 `zscope-serve` 或 `zscope --serve`，两者均接受 `--host`、`--port`、`--mcp-endpoint`、`--mcp-auth-token-env`、`--mcp-client-allowlist`。同端口提供 WebUI 和默认 `/mcp`。单工程服务仍可通过 `zscope --mcp-stdio --config …` 和 `zscope --mcp-http --config …` 启动。

C/C++ v3 增加 `indexing.compile_flags`，可填 `strip_flags`、`strip_flag_pairs`、`replace_flags`、`extra_flags`。Java 的 parser 和 JSON Schema 均拒绝该段。原语显式跳过存于语义文件的 `discovery_receipt.declaration`。项目 env 由 Linux 服务用户持有，文件权限为 `0600`。隔离测试可设置 `ZSCOPE_DISABLE_PROJECT_ENV=1`。

Assistant 工具的完整名称由左列前缀和右列动作以点号连接。工程操作以返回的 `project_id` 为上下文。

| 前缀 | 动作 |
| --- | --- |
| `zscope.projects` | `list`、`browse`、`open`、`create` |
| `zscope.workspace` | `read_files` |
| `zscope.onboard` | `inspect` |
| `zscope.llm` | `configure` |
| `zscope.config` | `apply`、`prepare`、`probe_llm` |
| `zscope.entries` | `preview_patterns` |
| `zscope.semantics` | `status`、`initialize`、`search_symbols`、`declare_primitive`、`declare_none`、`skip`、`run_task`、`task_status`、`entries`、`entry_detail`、`review`、`complete` |
| `zscope.build` | `run_compile_db`、`preflight`、`diagnostics`、`record_links` |
| `zscope.scan` | `plan`、`run`、`status`、`events`、`result`、`cancel`、`resume` |
| `zscope.schedules` | `create`、`list`、`cancel` |
| `zscope.findings` | `list`、`detail`、`feedback`、`disposition`、`business_review` |

Prompt 为 `zscope.guided_setup_and_scan`。`zscope.config.probe_llm` 的 `timeout_seconds` 默认 60 秒、允许范围 3–600 秒。实测 `zscope --serve --host 0.0.0.0` 可无需 allowlist 自动生成临时 Bearer token 并输出可复制的 `mcpServers` JSON，读取全部 42 个工具及最新 Prompt 正文。

## WSL 验证

Python 3.13.15。首选环境缺少 `httpx` 和 `regex`，初次收集报 5 个错误，随后切换到下列完整虚拟环境。各行是独立命令，含重复用例，不能相加作为独立用例数。

| 检查 | 通过 | 失败 | 跳过 | 耗时（秒） |
| --- | ---: | ---: | ---: | ---: |
| Batch 1 | 149 | 0 | 27 | 58.71 |
| Batch 2 | 177 | 0 | 18 | 66.60 |
| 构建与预约补测 | 6 | 0 | 0 | 24.35 |
| Batch 3 | 88 | 0 | 26 | 43.85 |
| 原生索引器 | 140 | 0 | 0 | 169.06 |
| 真实 LLVM/SVF | 17 | 0 | 0 | 13.29 |
| 扩大回归，修正分片前 | 340 | 1 | 0 | 61.66 |
| 修正后跨模块回归 | 245 | 0 | 0 | 143.90 |
| bitcode 工作线程上限与缓存 | 84 | 0 | 0 | 63.73 |
| 编译工具缺失与深检补测 | 9 | 0 | 0 | 23.15 |
| 文档约束 | 6 | 0 | 0 | 2.54 |
| 第二轮验收总回归（Batch 1–4 + 9 项修复，17 个测试文件） | 288 | 0 | 21 | 164.26 |
| `static_only` 收口补测（5 个核心测试文件） | 79 | 0 | 0 | 75.21 |

最初 Batch 2 运行得到 143 通过、6 失败、18 跳过。修正配置 schema、准备结果的读取层级、Skill 打包位置和真实 ELF 对缓存测试的影响后，Batch 2 定向回归通过。补充报告测试还修正了读取对象表格式报告的方法。扩大回归发现旧分片断言允许 8 个线程预算启动 9 个线程。现有测试固定资源条件，断言三个分片分到 3、3、2 个线程。

```bash
PY=/home/zeal/.venvs/zscope-balanced-batch3b1-20261207-02/bin/python
export PATH=/usr/lib/llvm-18/bin:/home/zeal/go/bin:/usr/local/bin:/usr/bin:/bin
```

前三批按顺序运行。原生索引器补测使用当前工作区源码在 WSL 编译的 `/tmp/zscope-assistant-native-1207/zscope-clang-indexer`。下面的命令对应上表各行。

```bash
# Batch 1
"$PY" -m pytest -q tests/test_assistant_server.py \
  tests/test_semantics_workflow.py \
  tests/test_project_semantics.py \
  tests/test_automatic_semantics.py \
  tests/test_web_projects.py \
  tests/test_mcp_http_server.py \
  tests/test_scan_schedules.py \
  tests/test_config_editor_http.py

# Batch 2
"$PY" -m pytest -q tests/test_assistant_build.py \
  tests/test_compile_commands_prepare.py \
  tests/test_link_targets.py \
  tests/test_bitcode_scope.py \
  tests/test_config_v3.py \
  tests/test_config_v3_preparation.py \
  tests/test_scan_schedules.py

# 构建与预约补测
"$PY" -m pytest -q tests/test_assistant_build.py \
  tests/test_link_targets.py::test_cli_records_sanitized_cmake_link_file \
  tests/test_assistant_server.py

# Batch 3
"$PY" -m pytest -q tests/test_assistant_adaptive.py \
  tests/test_llm_client_base_url_balancing.py \
  tests/test_build_llvm_lazy_plan.py \
  tests/test_indexing_pipeline.py \
  tests/test_svf_memory_budget.py \
  tests/test_batch3a_validation.py \
  tests/test_assistant_build.py \
  tests/test_cli_output.py

export Z_SCOPE_TEST_CLANG_INDEXER=/tmp/zscope-assistant-native-1207/zscope-clang-indexer
export PATH=/tmp/zscope-assistant-native-1207:$PATH

# 原生索引器
"$PY" -m pytest -q -rs tests/test_automatic_semantics.py \
  tests/test_semantics_workflow.py \
  tests/test_link_targets.py \
  tests/test_batch3a_validation.py \
  tests/test_compile_commands_prepare.py

export Z_SCOPE_TEST_LLVM=1
export PATH=/home/zeal/.local/svf/SVF-linux-x86_64/bin:$PATH

# 真实 LLVM/SVF
"$PY" -m pytest -q -rs tests/test_indexing_pipeline.py \
  tests/test_svf_memory_budget.py

# 扩大回归，修正分片前
"$PY" -m pytest -q -rs tests/test_assistant_server.py \
  tests/test_assistant_build.py \
  tests/test_assistant_adaptive.py \
  tests/test_clang_extractor_pool.py \
  tests/test_evidence_completion.py \
  tests/test_validation_runner.py \
  tests/test_user_config_inference_new_roles.py \
  tests/test_primitive_contract_proposals.py \
  tests/test_llm_client_base_url_balancing.py \
  tests/test_scan_schedules.py \
  tests/test_config_editor_http.py

# 修正后跨模块回归
"$PY" -m pytest -q -rs tests/test_assistant_adaptive.py \
  tests/test_assistant_build.py \
  tests/test_assistant_server.py \
  tests/test_clang_extractor_pool.py \
  tests/test_llm_client_base_url_balancing.py \
  tests/test_scan_scheduler.py \
  tests/test_job_session_scheduler.py \
  tests/test_scan_schedules.py \
  tests/test_global_modeler.py \
  tests/test_hierarchical_discovery.py \
  tests/test_subagents_parallel.py \
  tests/test_incremental_semantic_modeling.py \
  tests/test_build_llvm_lazy_plan.py \
  tests/test_bitcode_scope.py \
  tests/test_indexing_pipeline.py

# bitcode 工作线程上限与缓存
"$PY" -m pytest -q -rs tests/test_build_llvm.py \
  tests/test_build_llvm_lazy_plan.py \
  tests/test_assistant_build.py \
  tests/test_indexing_pipeline.py \
  tests/test_compile_commands_prepare.py

# 编译工具缺失与深检补测
"$PY" -m pytest -q tests/test_assistant_adaptive.py tests/test_assistant_build.py

# 交付检查
"$PY" -m pytest -q tests/test_agent_docs.py
"$PY" -m mypy zscope
"$PY" -m compileall -f -q zscope tests
```

最终 mypy 检查 399 个源码文件，0 个问题。compileall 退出码为 0。第二轮实测 `zscope --serve --host 0.0.0.0 --port 0`（无 allowlist/token 环境变量）自动生成临时 Bearer token 并输出可复制的 `mcpServers` JSON，`initialize` 返回 200，`tools/list` 返回 42 个工具（含 5 个 `zscope.findings.*`），`zscope.config.probe_llm` 的 `timeout_seconds` 为默认 60 秒、最大 600 秒。

用临时构建目录生成 wheel 并安装到 Linux 临时目录，分别从空目录启动两个真实控制台入口。计时从启动进程到收到 `initialize` 成功响应。两次实测中，`zscope-serve` 为 82.0 和 64.5 毫秒，`zscope --serve` 为 76.0 和 55.8 毫秒。两种入口都完成 Web 根页面、工具发现和引导 Prompt 检查。远端绑定模式下，无认证 Web 请求返回 401，带密码的 Web 请求和带 Bearer token 的 MCP 握手均返回 200。构建 wheel 使用临时目录和已有的 setuptools 环境 `/home/zeal/.venvs/zscope-range-deep-20261029-02`。

旧单工程 CLI 入口亦在独立进程实测。默认 Java unified 工程在该环境缺少 Joern，未能启动索引。选用已安装的 Java source 后端后，带同一份真实配置的 stdio 和 HTTP 入口都返回了成功的 MCP 握手响应。

## 实现取舍与验收关注点

- 通过本机 HTTP 测试端点测了流式首 token、总延迟、结构化响应和普通响应回退。整包 JSON 响应的 `ttft_ms` 为 `null`。实际供应商的并发配额、连接质量和限流策略需在其端点实测。
- quick 最多抽取四类不同的编译参数与工作目录组合。单独的参数探针和源文件预处理有各自的结果。deep 使用正式 bitcode builder，按扫描档位保存状态。两个真实含 `main` 的目标在记录链接后都保有自己的 bitcode，局部参数修改仅使相应 TU 重编。
- Assistant 启动、恢复及预约默认以 `static_only` 执行（向子进程注入 `ZSCOPE_STATIC_JOB=1`），允许项目配置保留 `scan.reproduction: auto` 而不报错；普通非 Assistant 入口发起的 diff/maintain 作业不强加 `static_only`。显式跳过原语时保留草稿，以内置目录与自动推导运行。测试从保存的报告中读回 `semantics_mode`、`formal_qualified` 和实际 `adaptive_spec`。
- 150 TU 和 8 GiB 是可调整的实验值。建议验收在业务工程记录首条结果耗时、总耗时、峰值内存和分析覆盖，同时对照 YAML 显式指定后端的情形。
- 用户已有修改保留在工作区。本轮执行定向开发验证，完整 Range Benchmark、Git 提交和推送均未执行。
