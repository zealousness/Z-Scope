---
doc_contract: zscope-module-v1
covers:
  - zscope/cli
  - zscope/orchestration
  - zscope/workflows
sources:
  - zscope/orchestration/adaptive_spec.py
  - zscope/orchestration/build_preflight.py
  - zscope/orchestration/primitive_preparation.py
  - zscope/orchestration/api_directory.py
  - zscope/orchestration/api_inventory.py
  - zscope/orchestration/api_explanations.py
  - zscope/orchestration/api_vocabulary.py
  - zscope/orchestration/primitive_tasks.py
  - scripts/balanced_rollout_operator.py
  - zscope/cli/cli.py
  - zscope/cli/link_record.py
  - zscope/orchestration/scan_session.py
  - zscope/orchestration/entry_discovery.py
  - zscope/orchestration/callback_discovery.py
  - zscope/orchestration/parallel_analyzer.py
  - zscope/orchestration/fast_static_build.py
  - zscope/orchestration/fast_static_routes.py
  - zscope/orchestration/fast_static_worker.py
  - zscope/orchestration/hierarchical_discovery.py
  - zscope/orchestration/hierarchical_reuse.py
  - zscope/orchestration/entry_instances.py
  - zscope/orchestration/jobs/session_scheduler.py
  - zscope/orchestration/jobs/scan_work.py
  - zscope/orchestration/jobs/instance_results.py
  - zscope/orchestration/jobs/prevalidation_plan.py
  - zscope/orchestration/validation_store.py
  - zscope/orchestration/validation_payloads.py
  - zscope/orchestration/validation_diagnostics.py
  - zscope/orchestration/validation_memory.py
  - zscope/orchestration/jobs/schedules.py
  - zscope/orchestration/jobs/schedule_runner.py
  - scripts/night_watchman.py
  - zscope/orchestration/semantic_modeling.py
  - zscope/orchestration/snapshot_candidates.py
  - zscope/orchestration/snapshot_observations.py
  - zscope/orchestration/semantic_demand.py
  - zscope/orchestration/external_findings.py
  - zscope/orchestration/rollout.py
  - zscope/orchestration/workflow_runner.py
  - zscope/orchestration/workflow_executor.py
  - zscope/workflows/default.yaml
tests:
  - tests/test_assistant_adaptive.py
  - tests/test_assistant_build.py
  - tests/test_semantics_workflow.py
  - tests/test_job_queue_receipts.py
  - tests/test_balanced_rollout_operator.py
  - tests/test_cli_output.py
  - tests/test_link_targets.py
  - tests/test_workflow_runner.py
  - tests/test_workflow_specs.py
  - tests/test_scan_session_resume_svf.py
  - tests/test_instance_analysis.py
  - tests/test_instance_result_recovery.py
  - tests/test_job_session_scheduler.py
  - tests/test_scan_session_instances.py
  - tests/test_scan_session_jobs.py
  - tests/test_scan_schedules.py
  - tests/test_scan_checkpoint_resume.py
  - tests/test_validation_resume_and_live_results.py
  - tests/test_validation_progress_accounting.py
  - tests/test_validation_payloads.py
  - tests/test_validation_diagnostics.py
  - tests/test_validation_memory.py
  - tests/test_validation_batch2_memory_streaming.py
  - tests/test_validation_batch3_fast_resume.py
  - tests/test_job_bound_completion.py
  - tests/test_signal_callback_entries.py
  - tests/test_incremental_semantic_modeling.py
  - tests/test_wiki_workflow.py
  - tests/test_hierarchical_discovery.py
  - tests/test_parallel_shared_semantics.py
  - tests/test_mode_static_foundation.py
  - tests/test_fast_static_parallel.py
  - tests/test_investigation_runtime.py
  - tests/test_external_findings_import.py
  - tests/test_snapshot_observation_shadow.py
  - tests/test_semantic_demand.py
  - tests/test_balanced_rollout.py
---

# 执行与编排

## 项目原语准备任务

`primitive_discovery` 在原有契约、推荐和争议分流完成后构建独立的 `api_directory`。`api_inventory` 从每个编译实例读取函数、类型、调用、宏定义和宏引用。`api_vocabulary` 提供分类词汇。`api_directory` 按符号、定义与有效构建归并，给既有资源组补充公开入口，保留独立宏与协作关系。头文件的调用只汇总给可唯一对应的实现，宏生成的辅助调用另计。

`api_explanations` 按关系组织说明任务，复用项目模型并发和停止信号。请求仅使用包内的源码引用编号，展示的引用片段由程序回填。`directory-cache` 按模型、提示、构建与当前资料增量复用。缓存命中不再计作请求，说明失败保留静态资料。该阶段没有正式契约输出。

CLI 的 `review-semantics --catalog recommended` 和 `--catalog all` 同时展示目录登记状态。JSON 中 `catalog` 保留机器证据，`pair_reviews` 与 `review_counts` 单列人工说明和数量，与 Web、MCP 使用相同投影。读取目录不会改变就绪状态。

一个原语声明可以匹配多个编译变体。每个匹配变体都参与覆盖检查，任一变体缺少完整事实都会阻断审阅完成。只指定某个构建的声明仅检查该构建。

深度构建预检使用扫描配置的入口搜索目录，发现的回调关系仅供当次预检使用。

`primitive_preparation.py` 是 CLI `--discover-primitives` 与 Web 的公共执行入口，复用 `primitive_discovery.py` 的推导算法。inventory 模式只准备 native 接口目录，不调用模型；discovery 模式绑定根原语、发现包装/宏/指针/dispatcher、进行建议性模型初审，最后在输入与文档版本不变时原子合并。TU/设施级 native 不完整或全仓零完整函数时拒绝发布；单个函数的 `program_facts`（缺体/重复体/CFG 不完整）或源码缺失跳过该函数并细化记入非阻断覆盖缺口（`coverage_gaps` 及 `skipped_*` 计数，在 Web/MCP 显式透出），若命中已声明原语根则继续通过 `blocking_coverage_gaps` 阻断就绪；模型失败保留确定性核验结果，无法核实的线索仅供查看。

`primitive_resources.py` 为每个完整实例记录行为摘要。`primitive_catalog.py` 结合关键字、类型、共享对象身份、回调字段和有序传参样例，在请求模型前配对。只在已有构建或链接关系中解析调用。头文件实现按源码和编译事实折叠，保留各自 BuildContext 和 USR。目录按独立调用者、成对调用者、文件和模块覆盖排序，透明转发保留入口名称和来源。

`primitive_catalog_model.py` 按组提供候选 ID、两端源码引用、使用样例和证据缺口。超长上下文按完整关系拆分。模型只可选择已给出的配对与对应引用，格式修复独立进行。结果保存在机器证据的 `recommended_groups` 或 `optional_clues` 中，不能生成执行契约。其余对外资源效果继续走单目标提案。单纯拷贝和格式化不进入这两条模型路径。`selection_reason` 和任务记录解释入选依据与请求去向。

CLI 和 Web 共用契约提取队列。所有符合条件的目标都进入队列，调度器按模型并发限制逐个补位。多个编译单元中同一函数的等价请求可合并，程序按各自的 BuildContext 与 USR 重新校验。任务按完成顺序保存，按计划顺序合并。

每组成功的模型回复（包括有效的空结果）原子写入 `.zscope_snapshots/semantics/proposal-cache/`。再次发现时核对模型配置、提案版本、请求内容、构建身份、源码和依赖事实。命中后重放回复并重新校验，失败、部分完成和缓存损坏的目标重新请求。缓存只用于恢复提取进度，人工确认仍由语义文件管理。`contract_proposals.cache_hits` 按复用任务计数，计入 `reviewed`。组内接口数、队列任务数与实际请求数分别统计。

目标的返回类型与可观察返回值分开校验：void 目标不得引用返回值或借用被调者状态；可变参数的省略号不抹去固定参数类型。效果对象范围不限制守卫读取源码中的 global.NAME。返回结构的独立分配成员属于额外所有权输出，不能在删除初始化 copy 时一并丢弃。直接调用形式的宏若不能替换输入守卫，可在既有三次上限内请求有源码依据的等价返回守卫；不猜 sizeof 或具体返回常量，无法闭合的宏映射单独记录为 macro_guard_gaps。

`primitive_contract_proposals.py` 在 native 包装器路径之外补充函数级源码契约提案。计划由当前精确调用和真实链接组构建，模型只描述指定目标函数，被调者仅提供证据；没有候选、含 may 或复杂边界不再被旧 advisory 流程遗漏。每个单位有源代码容量/调用深度边界及明确覆盖诊断。v14 每次只裁决一个函数，压缩重复源码/根契约和派生元数据；先低成本生成，有正向结果或结构错误时进行第二次源码反证复核。简单完整证据使用普通复核；调用图不完整、多节点/多分支组合、成员对象、多条款、依赖返回/全局状态的 no_effect 及 native 偏移冲突启用推理，不因 may 降低复杂证据的复核；仍有结构错误时允许第三次低成本修正。首轮合法空结果不作否定证明。纯字符串读取、普通赋值和转发不产生泛化 standard_operation；锁初始化/销毁与获取/释放分开。完全相同的规范化契约在程序侧去重，原始响应仍完整保留；不同守卫或强度不得被此去重合并。回调类型错误反馈明确区分被保存的函数指针与接收它的容器，并列出当前 native 签名中的函数指针参数。修正请求携带原始输出和逐条错误，按当前 native callable 签名校验对象类型。守卫内的 may/must 与守卫外的 no_effect/unknown 独立判断；数据 sink 跟踪复制后的内容，不仅看目的变量名。一条失败不丢弃同函数其他可独立校验的提案；部分结果保存为 partial，拒绝项仍使模型评测不完整。替换 native 待审项只限相同对象效果及精确构建实例，不丢弃其他效果或编译变体。新提案仅作线索，有具体争议时进入 pending，不能自动确认、不能成为自动释放配对或 dispatcher 的证明根；不同构建的不同命题不能合并成共享 variants。源码与证据变化仍由既有发布前当前性检查拒绝。原 advisory 只处理未经过提案阶段的候选，避免对新提案重复调用同一点评流程。模型输入明确列出该目标的参数/返回根，并带入当前构建收据绑定的宏调用形式；内置根条件仅作无损紧凑展示，完整契约留在程序侧核对。宏候选不会因为同一函数还有一条绑定到内部常量的不可映射效果而丢弃唯一可映射效果；仍有多条不同可映射命题时保持未闭合。跨 TU 宏委托只沿真实链接组内唯一实现及实际调用的精确 USR 传播，派生宏保留调用方的 BuildContext。

`primitive_object_evidence.py` 为提案提供 native 偏移反证：参数/局部变量 USR、赋值链和真实根调用实参共同识别内部释放地址与可能向对象之前写入的地址；不能把这些对象抹为参数根，即使强度是 may。它不是完整路径证明或 Validator。copy 与 recv_source 分别枚举，局部缓冲传递不会消除调用者对象的数据来源；描述符经过局部成员仍保留 io_release。copy/receive 的 must 要求实际写入而非零字节调用。原始响应、复核模式和 provider usage 保留供全量质量与成本比较。

`primitive_tasks.py` 在工程 `.zscope_snapshots/semantics/` 保存独立 SQLite 任务、事件游标和登记结果；`discovery` 任务结果文件只保留精简摘要，不重复复制已落盘机器证据中的全量逐函数事实与行为摘要。任务有 request_id 幂等、PID/启动时钟/boot ID 核验、取消及有界终止，关闭页面不停止后台进程。重开可检测进程丢失；不保证主机重启后自动继续任务。任务只接受 inventory/discovery，不接受客户端命令或输出路径。

扫描会话、原语执行、配置和语义发布共用 `project_activity` Linux 进程锁；准备任务与扫描不能同时执行。作业创建/恢复、计划创建及实际启动均检查共享语义就绪；失效计划显示阻塞原因，不能借用旧完成状态。普通只读准备通过只读任务快照识别活动进程，不生成或修改任务数据库。

## 职责与非职责

本子系统负责把 CLI 选项和配置转换为一次可执行扫描：选择运行模式、发现或加载入口、规划 diff impact、恢复/维护批量任务、调度并发分析、执行声明式 Workflow，并汇总运行进度。

它不负责生成底层代码事实、实现具体候选规则、决定最终报告结构或直接维护运行时 Agent prompt。

## 主入口和数据流

- `zscope/cli/cli.py` 解析 `--resume`、`--maintain`、`--diff-*`、`--scan-depth`、WebUI、MCP、SARIF 和索引预热等入口参数。
- `zscope/cli/link_record.py` 是显式的 Linux C 链接记录准备入口：按已有编译数据库重建所列对象并执行真实链接。扫描阶段只读取产物记录和当前构建实例，不自动触发重建；有效范围和拒绝原因见代码检索模块。
- `ScanSessionRunner` 把显式入口、自动发现入口或 diff impact 入口统一成扫描会话。
- `WorkflowRunner` 创建单入口运行态并调用 `WorkflowExecutor`。
- `zscope/workflows/*.yaml` 只声明阶段顺序；具体 handler 由 Python 编排层提供。内置扫描 workflow 在入口发现后先执行一次 session 级 `wiki_compile`，该阶段完整结束后才允许进入任何 entry 分析或 Validator 验证。
- C/C++ 既有非实例分析路径在入口与索引/Wiki 就绪后，先对可达并集进行增量语义建模、合并并重读 user_config，再启动规则；直接 Analyzer、单入口、批量、diff、resume、maintain 共用此阶段。独立建模池以 `llm_max_inflight` 为上限，复用 modeling profile 和全局/endpoint 限流，不受 entry_workers 限制。依赖完成即调度父函数，递归组件冻结上一轮契约并最多迭代 RuntimeSpec 的 `semantic_model_max_rounds`（默认 3）轮，失败或未收敛标为 partial；取消仍传播中断。
- 建模任务先尝试由已验证 callee 或人工契约静态生成透明封装快照；无法确定的底层资源协议仍进入 LLM 发现和实现校验。静态快照与模型快照共用依赖调度、发布屏障和缓存；释放端提议可驱动不可达对应接口的补建。普通重扫输入不变时不调用模型也不改写工作簿。
- 模型请求归因包含稳定符号 `audit_unit_uid` 和 `semantic_modeling_attempt_N`，可与发布快照及 `.attempts.json` 中成功/失败的尝试记录关联；位置移动不改变符号 UID。旧用量事件缺少符号身份时，只能按阶段汇总，不能把线程活动次数当成逐符号 token 成本。
- 批量任务经 scheduler/parallel analyzer 分发。C/C++ 三档共用精确 BuildContext/USR 静态清单：fast 静态验证，balanced 增加自主 Validator，deep 在全局验证队列冻结前核对实例当前性并执行分层契约发现；所有候选通过 CandidateRegistrar 登记，最后按 validation cluster 验证和装配报告。非实例批量路径缺少精确静态清单时保留发现不可用缺口；该路径的内部快照观察 shadow 仍在冻结前登记，不能补成已完成的发现覆盖。默认快照怀疑点只作为已有候选的验证背景。
- `semantic_snapshot_candidate_mode` 仅为 RuntimeSpec 的 `off|shadow` 实验项。shadow schema 单独收集具有对象或 source/sink、源码位置、违反性质、成立条件和缺失事实的条件观察；当前发布会话绑定及源码校验通过后才生成未确认义务。旧 JSON、模糊说明、过期版本或无入口路径不能获得登记资格。观察独立归因为建模来源，走统一裁决但不晋升默认结果；不得进入 candidate-blind 初始提示。
- `semantic_model_demand_mode` 同样默认 `off`，shadow planner 在候选生成前读取调用图和建模上下文，记录选择、推迟、未知以及依赖闭包。规划器按源码事实、带源码身份的提示和 SCC 依赖计算需求。shadow 不跳过原调度、不改变 SCC、单任务所有权或发布屏障；计划与实际执行分开进入报告，未知和推迟不缓存为安全，也不声称节省调用或 tokens。

## 必须保持的不变量

项目静态扫描按翻译单元发布候选。一个编译单元失效时，扫描记录它的构建身份和原因，继续验证健康单元的发现。深度扫描也只接收健康单元的函数清单，覆盖报告保留失败单元。多个入口都能到达、暂时无法确定验证归属的线索会进入观察结果。

C/C++ 单 TU 流式阶段达到 8 个未链接翻译单元且资源充足时，`fast_static_worker.py` 用独立的 `spawn` 进程执行本地规则、TU 图规则和后端信号收集，通过只读 KnowledgeDB 查询精确编译事实。主进程按 BuildContext 顺序提供入口归属，worker 据此完成候选标注和去重。管道收发与按序登记独立推进，失败重试时丢弃尚未登记的入口归属。主进程也负责链接组、deep、项目级 USR 回退和未链接 C++ 工厂清理。内存紧张时缩小派发窗口，进程异常退出时降低并发并重试，取消时回收子进程。

deep 分层契约发现的模型投影由 `hierarchical_context.py` 管理。完整 native facts、BuildContext、依赖和 include 查询收据仍保存在 admitted inventory、候选 evidence pack 与完整缓存依赖中；模型先接收源码、精确 USR/构建身份、事实完整性及覆盖缺口，大字段以带 SHA-256 的 JSON pointer 引用展示，通过 `read_semantic_evidence` 分页读取。引用不代表已经读过，也不授予证明权限；每次读取前后以及发布前仍检查当前性。相同事件不在顶层与函数体中双份发送，初始调用边限于当前组合的相关边；子摘要责任在继承表中只发送一次。工具参数枚举当前组合允许读取的精确单位；源码已经给齐的叶函数不再展示只能重复读取自身的工具。范围外调用边仍保留，但被调者实现依赖明确保持未知，交由有对应成员的上层组合调查，不能将拒绝读取解释为安全。投影版本参与缓存身份，原始记录变化仍失效，不能用压缩后的内容替代证据摘要。

单个调查单位达到 RuntimeSpec 期限时记录 `unit_deadline_exceeded`，不缓存部分摘要、不提交未完成候选，继续其他单位；父级取消仍向上传播。父组合收到缺失子摘要的明确诊断。中断调用成本继续保存在扫描 usage ledger，分层摘要的 `tokens_complete=false` 表示其局部求和不完整，完整成本与 provider 覆盖率必须读取总账。

- `ExternalFindingsImporter` 仅被动解析有界 JSON/SARIF，要求显式项目、源码、构建/规则身份及获准工具版本；注册前重验源码摘要和语料权限。输出经 CandidateRegistrar 成为未确认的 `external_offline` 信号，保留外部来源、证据和来源自报覆盖。同源重复与跨工具重叠分别计数；外部 verdict、任意 metadata 或内容摘要均不授予 proof，主 Ledger 冻结规则保持。

- Review 关联发现使用独立冻结的追加 Ledger，不能重新打开主 Ledger 的发现阶段。主 Ledger 的最终 lifecycle snapshot 和 summary 合并追加区；子候选走正常验证，最多一代，中断时保留未完成义务。追加区参与报告去重和计数，不应仅停留在入口报告的原始 observations 中。

- `--resume`、`--maintain` 和 diff impact 的互斥规则必须在真正开始扫描前验证。
- `analysis.workflow_name` 是运行时字段，不允许作为用户 YAML 配置项。
- 没有匹配入口的 diff path 应明确停止，不能静默回退到 `main`。
- diff 的纯删除 hunk 用当前文件中删除位置两侧的存活行保守选根；纯重命名检查新路径中的全部函数。删除整文件及其他不能映射到当前函数的源码变更保留为 `analysis_obligations` 中的 unresolved 项，`coverage_summary.unmapped_change_count` 单独计数，不因当前索引已没有旧函数而省略。
- 入口发现、断点续扫、历史报告备份和取消状态必须保持可审计。
- 自动入口发现区分头文件 API、函数体信号和候选选择阶段，打印阶段耗时及数量。头文件遍历及函数体发现有独立的 30 秒心跳，不依赖单个文件或函数完成后才能报告进度；这些优化不改变入口选择范围。
- 批量完整性检查必须以实际物化并调度的入口身份对齐结果，不能用签名不完整的原始入口把已完成任务误判为中断。
- Workflow 必需步骤缺少处理器时，校验与执行都报错。标为 `required: false` 的步骤缺少处理器时记录 `skipped`，继续执行后续步骤。已注册处理器自身抛出的错误仍向上传递。
- 调度器关闭时，已取消的排队任务会通知 `wait` 和 `as_completed` 的等待者，不需要工作线程再次取到该任务。
- 作业恢复在同一写事务内核对请求、版本、可恢复状态和工程占用，核对通过后才清理该次旧运行的残留进程。预约到点后遇到活动作业或临时工程锁占用时继续等待，重试时重新核对时间窗口。原语配置确实未就绪时计划仍进入 `blocked`。
- 启用 Wiki 时，每个 scan session 只能编译并固定一次 `ProjectKnowledgeService`；所有入口和 scan-level Validator 共享该只读实例，入口 Analyzer 不得再次编译或提前关闭它，session 结束后统一释放。
- 单入口报告以 `coordinator_owned` 标明分层发现由扫描协调器负责。deep 分层发现留下覆盖缺口时，汇总报告标为 `partial`。
- scan-wide token manager 必须在配置生效边界创建一次并注入所有入口、Agent 和 LLM profile，不能为并行入口各建一份预算。

## 持久扫描时间计划

`ScanScheduleService` 在所选 YAML 父目录的 `.zscope_jobs/schedules-<配置路径摘要>.db` 保存计划，`schedule_runner` 是独立于 Web 页面的 Linux 后台协调进程。计划始终绑定创建时的 YAML；切换 Web 工程不会停止原工程后台，切换回同一配置即可管理。协调进程用文件锁保证同一配置只有一个持有者，用 PID、Linux start ticks 与 boot ID 核对存活身份。关闭浏览器或 Web 服务后，已启动协调进程和扫描 owner 继续；主机休眠期间不能计算，重启后需重新打开工具，由 list/create 恢复后台。它不是操作系统开机自启动任务。

Web 请求由 `ScanJobsHttpService` 提供 `/api/schedules` GET/POST 与 `/api/schedules/cancel` POST。创建参数是 `request_id`、`scan_depth: fast|balanced|deep`、可空带时区绝对 `start_at`、`end_mode: complete|deadline`、可空绝对 `stop_at`、可空 `daily_window: {timezone,start,end}`（每日边界为 `HH:MM`，时区为 IANA 名称）。空开始时间表示现在；每日窗口若尚未开始则等待下一窗口。`complete` 明确不继承配置的旧停止时间；`deadline` 是整个计划的绝对截止，单次实际窗口取每日结束与总截止的较早者。跨午夜窗口受支持，结束边界不包含在窗口内；夏令时缺失时刻按时区规则前移到有效时刻，重复边界采用第一次出现，不制造两次相同窗口。这里的时间由用户指定，不核验任何模型提供方的计费或优惠政策。

计划状态 `waiting/running/completed/expired/cancelled/blocked` 与真实作业的 `job_status` 分开。只有作业真实 `completed` 才把计划标完成；到总截止但扫描未完成用 `expired`，覆盖和剩余工作仍以作业为准。每日窗口结束由既有 owner 和调度 stop token 停止新工作并有界收尾，不承诺截止瞬间进程已退出。只有前一尝试终止才在下一窗口重设未来绝对截止，并用同一 job、新 run、新 owner token 续作；不携带过期窗口，不在同一窗口立即反复失败重试。续作复用已验证的可恢复状态，不等同于保证只执行剩余项。

创建与每次开始/续作都重新核对已有输入 fingerprint，源码、配置、编译或工具输入变化则 `blocked`，要求检查并创建新计划；外部手动 rearm 的 run 也不能被计划接管。工程根目录的标准单入口和批量报告及其计时文件，以及在自动入口发现开启且未显式配置 `project.entry_functions_list` 时自动生成的 `entry_functions_list.json`，均从输入指纹排除，因此首个窗口写出报告或入口清单后，下一窗口仍可恢复同一输入的结果。带任务名的报告仅在普通或共享 JSON 的顶层 `task_slug` 与文件名一致时连同配套 Markdown 和计时文件一起排除。实际源码和业务输入变化仍撤回旧结果。执行兼容性沿用正式 ConfigLoader（多目标、Java 档位等约束），不在计划层偷偷降级。`expected_input_revision` 与 `ignore_config_window` 是内部服务参数，不是公共 YAML 或普通 `/api/jobs` 接收字段。

协调动作先持久保存，再使用 ScanJobService 请求幂等键启动/续作；进程若在收到响应前退出，下次只重放同一保留动作。已过期且未获作业保留的动作不启动。取消需要计划 ID、版本与请求标识；默认 `stop_running=true` 同时请求停止仍匹配 job/run/input 的本轮，显式 false 只撤未来窗口。并发取消优先，不能停止被其他调用方重启或重新绑定的尝试；无法安全停止时保留说明。空闲 tick 不递增可见版本，避免正常轮询引起无意义取消冲突。

`scripts/night_watchman.py` 复用这一服务，而不是自行拉起命令并杀进程。`--config`、`--start`、`--end`、`--timezone`、`--scan-depth` 选择同一日历策略；默认稳定请求标识允许关闭重开观察同一计划，需要新计划时显式换 `--request-id`。Ctrl+C 只退出观察，取消在同工程 WebUI 执行。测试包括合成控制面日历、崩溃重放与取消竞争，以及真实 SQLite/launch/owner 身份和独立协调进程；子扫描器是明确的无模型收据 fixture，不把它作为实际分析效果或付费模型验收。

## Balanced 持久灰度决策

`BalancedRolloutController` 以严格版本化 JSON 原子保存 `telemetry_only → validator_opt_in → semantic_shadow → 10 → 50 → 100 → balanced_default` 的观察和决策。每次晋级至少要求当前阶段持续 7 天并覆盖 20 个不同项目，`100` 阶段还要求两个稳定窗口；token 守恒、归因完整或无 proof 静默拒绝任一硬不变量失败时立即回退 fast，用户阈值连续两个窗口越界时同样回退。状态记录 decision/observation 的 owner、reason 和 UTC timestamp。

`scripts/balanced_rollout_operator.py` 是该状态机唯一的离线 operator 入口。先在受保护控制面通过进程环境注入至少 32 bytes 的 `Z_SCOPE_BALANCED_ROLLOUT_HMAC_KEY`，再用 `initialize --state-file ... --owner ... --reason ...` 建立 telemetry 观察期；密钥没有 CLI/YAML 参数，也不会进入 stdout、报告或错误正文。`record` 还必须同时传入控制面读取到的 `--expected-state-sha256` 和一个严格的 `zscope.rollout-observation-window.v1` 文件。controller 在跨进程文件锁内完成验签、SHA 比较、决策、重新签名和原子替换；竞争更新只有一个能提交，成功结果同时返回 previous/state/window-file SHA。签名信封使用 HMAC-SHA256，绑定 schema、policy、C/C++ 语言、release identity、与 decision 历史一致的单调 sequence、签发时间和最长 90 天有效期。可选 `Z_SCOPE_BALANCED_ROLLOUT_RELEASE_ID` 必须由 operator 和 scanner 使用相同值；省略时绑定当前 Z-SCOPE 版本。operator 不执行用户命令、不连接遥测，也不根据窗口内容之外的信息自证 precision、token 守恒或其他指标。Observation Window 必须由中央受保护控制面从独立审计数据生成、审核并签发；控制面随后按输出 hash 校验完整状态文件，并把同一文件分发为各项目 `${snapshot_dir}/balanced_rollout_state.json`。项目扫描器只消费该只读快照，不能运行 operator 来为自己的指标背书。

安装了 `${snapshot_dir}/balanced_rollout_state.json` 后，所有入口在创建 scan-wide token manager 之前统一应用该决策。只有 scanner 进程持有相同管理密钥且信封验签、release identity、有效期与内部状态全部通过时，状态才是 managed：telemetry 强制 fast；validator opt-in 只允许显式 balanced/deep 且不运行语义/发现；semantic shadow 运行但把主动发现终态保存为 `shadow_observation`；10/50/100 使用 `project.id` 的稳定 SHA-256 bucket 做确定性 enrollment；`balanced_default` 才把 C/C++ 省略档位解析为 balanced。缺少密钥、裸状态、篡改、过期或 identity 不匹配均把文件视为 unmanaged：省略档位保持 fast，但用户显式 `--scan-depth balanced|deep` 不被项目本地文件阻断。未安装状态文件同样表示尚未启用受管灰度。Java 始终服从独立语言门禁。

## 常见变更应落到哪里

- 新 CLI 选项或模式分流：`zscope/cli/cli.py`，并检查配置、服务入口和退出码。
- 入口发现或 diff 选根：`entry_discovery.py`、`diff_impact.py`、`scan_session.py`。
- 扫描调度、并发、取消和预算：`scheduler.py`、`parallel_analyzer.py`、`budget.py`。
- 新 Workflow 阶段：添加/调整 `zscope/workflows/*.yaml`，同时实现并注册 handler。
- 单入口运行态和阶段装配：`workflow_runner.py`、`workflow_executor.py`。

## 对应测试与验证命令

```bash
python -m pytest -q tests/test_cli_output.py tests/test_workflow_runner.py tests/test_workflow_specs.py
python -m pytest -q tests/test_entry_discovery.py tests/test_diff_impact.py tests/test_scan_scheduler.py
python -m pytest -q tests/test_hierarchical_discovery.py
python -m pytest -q tests/test_balanced_rollout.py tests/test_balanced_rollout_operator.py
```

## 权威源码和关联文档

- 稳定入口见本文 frontmatter 的 `sources`。
- 完整运行流程见 `docs/architecture.md` 的“运行时主流程”和“控制平面”。
- 用户可见命令和模式见 `README.md` 的端到端使用指南。

## 关闭与共享资源

`ScanSessionRunner` 持有本轮 `SessionReproductionPlanner` 并传给批量、单入口 Analyzer 及 ValidationRunner。独立 Analyzer 创建自己的服务；入口 worker 共用本轮服务及索引，不能重新绑定到其他项目的索引。计划和结果写入 `snapshot_dir/reproductions/<session>/<candidate>/`，初始策略串行执行，防止并行入口覆盖复现产物。业务源码保持原状，生成的程序入口仍来自真实 TU。默认 RuntimeSpec 为 off；自动多 TU 链接、通用输入生成及跨候选共享构建仍未完成。复现证据的当前性与裁决要求见分析流水线模块。

ParallelAnalyzer 关闭后拒绝接收新批次，先停止并等待调度器，再清理拥有的项目知识服务和 LLM 客户端。外部传入的客户端由调用方关闭，多重引用不会造成重复关闭。共享额度注销与已在途请求排空由 LLMClient 自身协调。

## 建模任务所有权

Deep 分层摘要在当前 native 清单上构建稳定的模型任务视图，以编译命令身份和 USR 定位函数；功能、模块按边界和成员集合定位。初始输入与两个只读分页工具消费同一视图，缓存比较覆盖全部允许读取的内容、子摘要、相关关系、覆盖缺口及任务契约。原始构建收据由程序层保持当前性，不通过旧摘要恢复授权。

构建身份改变但任务视图未变时，可以复用摘要；结构化引用重新绑定当前函数实例，再生成本轮候选并进入统一验证。说明、示例代码和对象描述中的已知逻辑别名保持原文，由本轮 `reference_bindings` 映射到当前实例、构建和源码位置；不对自由文本做字符串替换。候选、语义补充和规则提案只附实际使用的别名子表，绑定表仅用于解释引用，不授予证据或 Proof 权限，也不进入父层模型输入或跨构建缓存键。未知别名不写入复用缓存。源码位置、实际事实、成员或关系集合变化会重算相关任务，父层继续按自己的完整输入判断；不迁移行号或重命名。缺少稳定命令身份时保留原精确缓存行为；旧格式自然失效，不需要用户迁移。

`ParallelAnalyzer` 的内部 `artifact_reuse_enabled` 可关闭新增跨版本复用用于开发对照，不增加公共 YAML 或 CLI 选项。当前全项目静态发现和候选枚举保持执行，不能用历史摘要清单代替本轮发现。

`modeling_coordinator.py` 跨入口、Analyzer 和按需快照合并相同命名空间、符号及输入版本的任务。Future 保存原子提交后的结果或同一失败；所有者负责最多三次格式/契约修复尝试，等待者不能另起重试。局部等待取消不传播到共享任务；独立扫描根共享活动任务，只有所有参与扫描均取消时才取消该任务。完成后的失败按参与扫描保存，下一轮可重试。新扫描可以重试缺失或失败缓存。独立符号继续并发，SCC 使用冻结契约和统一发布；指标分别记录请求、唯一任务、合并等待、内部尝试、物理 LLM 调用、等待时间和峰值并发。

扫描级中断先取消根令牌，再等待建模任务池退出，避免线程退出等待阻止取消传播。没有外部取消作用域的直接调用也建立本轮令牌；单个请求的局部超时仍不能取消其他请求依赖的共享任务。

线程入口发现从标准线程调用及实际源码参数转发推导外层封装的回调位置，支持嵌套与参数换位；不预置项目接口名称。项目同名定义和不确定的重赋值不能继承标准回调位置。这些发现只是入口线索，不授予生命周期证明。

回调注册同样产生自动入口：`signal` 的处理函数、`sigaction` 新 action 中的 `sa_handler` / `sa_sigaction`，以及 `atexit`、`at_quick_exit`、`on_exit` 的退出回调使用 `callback` exposure，参与现有去重、入口预算、批量调度和入口持久化。源代码参数转发支持嵌套函数封装、参数换位、局部别名和 action 成员映射；不根据项目接口名称猜测注册角色。已知 `sa_flags` 选择对应成员，只读取新 action，不把旧 action 输出查询或 `SIG_DFL` / `SIG_IGN` / `SIG_ERR` 当作回调。项目同名实现、重赋值和不确定对象写入不能继承过期绑定。

信号回调保留 `callback_context:signal` 和异步信号审计提示，沿调用链检查信号安全、重入和共享状态；退出回调使用 `callback_context:exit`。入口仅表示可能执行，不证明注册成功，也不授予资源生命周期证明。无法解析的动态函数指针、复杂控制流下的别名及递归增长的成员路径不猜测目标；该入口发现扩展不等于完整的间接调用图或新增系统 API 生命周期模型。

建模任务的物理尝试数直接来自全局账本已结算的同一调用事件，包含网络失败；成功响应数、提供方报告 tokens 与失败保守计量分列。等待者不重复归集所有者的用量，单个任务失败或取消也保留已发生的调用。

工作簿发布屏障完成后，`semantic_modeling` 使用同一有效 Registry 生成资源接口覆盖诊断，写入快照目录的 `.semantic-modeling/publication.json`；摘要经 `GlobalModelStats.resource_inference_coverage` 进入既有报告 metadata。接口行区分未见、提案、schema-only、源码核验、人工假设、不支持和失效/冲突；调用行保留条件和未知原因，能定位的未知调用保留源码 token 站点，不能定位时显式标记。统计分母为已调度图，入口外 cleanup 未测量，不代表全项目已覆盖。消费者能力说明与 engine coverage / rule catalog 的实际启用、执行记录分别保留，不把“已知契约”计为“检测器已执行”。诊断没有裁决权限，不另建调度器或持久化库。

注册关系在 CodeIndex 中单独保存目标身份、注册位置及异步上下文，并按源码摘要失效；调用查询以 `callback_registration` 类型返回这些边。Graph 不将注册边作为同步调用传播持锁状态。线程创建端在没有其他已覆盖上层入口时同时纳入入口，worker 入口保留，避免只检查线程体而遗漏创建端的参数与所有权义务。

## 2026-10-14 当前持久作业与只读准备切片

`jobs` 持有项目侧 SQLite、独立 owner、每次 attempt 的输入和报告绑定；控制面复用同一 service，不依赖旧内存 scan 状态。取消/崩溃/重试按精确启动身份核验，PID 重用或 zombie 不授权重复扫描。每次新 attempt 重算真实源/构建输入，配置 stat 缓存只定位 store；持久报告通过正式 shared-json reader 读取，不恢复确认资格。owner 发布终态时，job 与对应 attempt 在同一事务提交；attempt 写入失败则回滚，读取终态后无需等待另一次写入。

扫描进程启动后，owner 按作业、run 和 owner token 写心跳。遇到瞬态 SQLite 锁或 I/O 错误，从首次失败起最多重试 600 秒。轮询只读控制字段，单次心跳等待写锁最多 500 毫秒。恢复读取或略过一次心跳都不会重置计时，必须成功提交心跳。窗口内仍处理终止信号、取消和截止时间。超过宽限期、作业已终止、归属变化或 owner 异常退出时，先清理本次扫描进程组，再尝试记录失败。数据库持续不可写时保留 owner 日志，后续服务核对进程身份并将失去 owner 的活动作业标为 `lost`。已失败的作业可回收经核实的遗留进程，原失败原因保留。

`entry_instances` 在索引后枚举精确 BuildContext+USR 并拒绝外来身份/错误文件；metadata 分开 planned_instances 和 scheduled_instances（未接入时 null）。`ParallelAnalyzer.analyze_entry_instances` 已提供逐实例实际 Analyzer/候选/共享验证入口；验证按唯一精确实例选择 scoped index，不允许无身份或多个身份的候选借用全局语义，无法绑定的义务保持 needs_review。批次仍沿用一次冻结及集中裁决。普通 C/C++ `ScanSessionRunner` 在当前 native 计划可核验时实际进入逐实例 Analyzer，单入口、批量和恢复共用这条路径；无法核验的实例保留缺口，不回退名称报告。计划枚举、实际分析和全扫描覆盖分别报告，当前全扫描覆盖仍为 false。

fast、balanced、deep 的精确实例都按作用域准备证据并执行 V0。待验证项共用扫描级 `ScanScheduler` 队列，预计需要较长 V3 调查的项优先启动。worker 绑定该项的 BuildContext 和入口 USR。fast 沿用带锁的扫描级结果缓存，相同构建与验证键的在途请求可以合并。balanced 的实例缓存按作用域隔离。绑定索引在实例内保留最近插入的最多 8 个完整函数事实结果。同一构建、USR 和文件的查询可复用只读数据，调用方取得独立副本，发布结果仍检查输入当前性。流式调度在各作用域内独立推进首轮验证、未确认主项的镜像验证与收尾，最终结果按原作用域顺序归并。调度和归并都核验输入当前性，取消会传给在途任务。

逐实例入口不运行旧全局建模、确定性事实建模或主动发现。当前实例的 native call/reference 收据已供给受限 callee/caller、函数枚举和类型/宏/全局引用，查询按当前构建、native USR、文件和位置消歧，发布与复用前复核依赖；真实头文件变化撤回旧缓存。完整定义、其他图查询、导航缓存与无成员收据的契约仍为显式缺口。函数正文只在导航文件及起始行与当前 native owner 对应时提供；不能核验的条件定义返回缺口。共享 callee/声明注释不随正文返回，未知消费者不回退裸名或第一变体。因此该入口的身份隔离通过不等于消费者齐备、全变体建模、真实链接或完整 S01 完成。

owner 截止先触发当前扫描令牌的合作停止，调度器停止领取新工作并保存真实剩余，在途 Analyzer/验证有界收尾；watchdog 处理未退出进程。resume 启动新 attempt。当前保存的是扫描范围的整体完成，逐实例部分恢复、公平持续批次和完整 JOB04/JOB06、INC05 仍未完成。

### 持久队列与精确实例扫描

`jobs.session_scheduler.SessionWorkScheduler` 提供当前进程登记的工作回调，实际消费持久 `WorkQueue`。工作身份包含 kind、稳定 scope 和精确 build；恢复只保留工作数据，重新核对 job/run/owner/input 并登记当前回调，不从 JSON 恢复命令或证明权限。每次入队、领取与结算按 store→queue 顺序持锁；`JobStore.bound_attempt` 在 job 写锁内核对绑定，直到队列事务提交才释放，事件和进度在锁外写入。逐实例产物发布前先在锁外完成 native/语义当前性校验（逐实例 receipt、依赖摘要），再进入写栅栏；发布后仍在栅栏内复核一次，因此在窗口内发生的 owner 交接会被拒收，而长时间的摘要计算不再占用 job 写锁把 owner 心跳饿死。状态读取走已初始化快路径，不在每次读取时重放建表 DDL。

`WorkQueue.settle` 在同一事务内核对当前 claim/input、提交父项 verdict 与子发现；结果内及已有身份的重复项去重，入队失败回滚父项。批次或容量上限留下有原因的持久未决父项；该驻留状态进入真实 remaining，同输入恢复不将它误作 attempts 耗尽，也不忙循环。输入变化仍通过 recovery 撤销旧完成与驻留前提，重新核验；普通 handler 失败与延期保持原尝试上限。

owner 向 scanner 传递当前作业的五项绑定环境以及 owner 的 PID 和启动时刻。会话从启动时监测 owner，原生路径校验期间通过非阻塞本地套接字将进度交给 owner，避免扫描进程提前打开 SQLite 并创建边文件。取得作业库访问资格后，会话持续检查作业终态、run、owner 和已绑定的输入版本。确认失效就取消共享令牌并停止领取工作，瞬态读取失败保留上次观测。普通截止或取消仍给队列有界合作收尾窗口，再由 watchdog 终止未退出的进程。session 已保存的真实 pending 不被 owner 空占位覆盖；未测进度分母保留 unknown。生产 ScanSession 已通过 `scan_work` 登记实际实例分析、扫描范围集中验证和整体检查点三个阶段，消费该持久调度接口；同一扫描复用 CandidateLedger、验证缓存与一次集中裁决。取消与截止的在途停止已接入该路径，完整持续调度、公平续跑及逐实例 durable 恢复仍单独保留。

owner 收尾时通过只读 SQL 核对当前 job/input 对应队列的实际计数，`pending_count` 只包括 pending、active、deferred；业务问题单独由 questions 提供。缺失、损坏或绑定不同的队列保持未知，不把问题数或截断的 pending JSON 样本作为剩余总数。实际队列尚有剩余或 failed 工作时，即使 scanner 退出 0，也保留 partial 和可恢复状态。该计数不授予 checkpoint 或验证完成权限。

### 本轮队列收据与 remaining

owner 按当前 job/run 的 `session_scheduler_started` SQL 事件选择实际队列，核对事件的 input revision、队列在该 job/当前 run 目录内的解析路径，以及数据库的 job/input 元数据，再只读统计全部状态。它不按文件 glob、业务问题数或 pending JSON 样本推算 remaining；无 scheduler 收据的既有 canonical 队列仍按原 job/input 绑定读取。损坏、跨目录、跨输入、跨 job 或缺失队列保持未测量，不回退另一队列。该接线支持 attempt 队列，不能据此宣称 ScanSession 的完整 checkpoint、在途停止和逐实例恢复已验收。

### 绑定完成收据与跨运行复用

`JobStore.append_bound_event` 在同一事务复核 job、run、owner、输入后发布绑定事件；普通日志和手写 JSON 不会形成完成收据。`trusted_completion` 只返回同 job、输入、计划的真实生产坐标，文件和语义资格由扫描消费者继续核验。完成文件位于 producer 的 run 目录，先原子发布并计算摘要，再提交收据；缺少收据时保持未完成。

会话只为仍在处理、认领令牌匹配且尚未过期的工作项续租。续租先在 job 锁内核对本轮绑定和停止状态，再更新队列表。工作取消令牌使用真实的 `stop_at` 和有界收尾时间，主动取消会通知在途工作。进程退出后租约自然到期，剩余工作可重新领取。

新 attempt 先实际构建当前 native 索引和精确计划，再核对实例集合、输入、编译器与默认契约内容版本、可核验语义/回答依赖及文件摘要。包含确认或 proof 权限的序列化结果保持 miss，重新执行当前分析与裁决。最终报告发布与当前 job/run/owner/input 检查共用事务围栏，避免检查后交接仍覆盖当前报告。缓存实例、本轮实际执行实例和生产 run 分开计量。

每次 attempt 使用独立队列，owner 从该 run 的真实 scheduler 收据读取全部状态；canonical 队列及 sidecar 保留。生产实例路径不再通过旧整体检查点跳过当前集中验证；`trusted_completion` 等兼容接口不授予新 attempt 的验证完成权限。

### 有界逐实例结果与结算

逐实例结果在进入写入事务前完成整份校验、大小限制检查、规范编码和摘要计算。运行时用同一份不可变字节确定文件名并发布，保留临时文件、无覆盖链接、读回校验和目录同步。写入前后各自核对[运行目录与输入](retrieval-backends.md#原生热复用的观测范围)。只有后续结算成功才能产生可恢复的收据。

持久队列按 `concurrency.entry_workers` 和计划入口数限制在途工作。已有项目级结果的构建可并发准备入口归因和产物，仍需单独执行的回退路径串行运行。首次恢复查询按本轮计划批量读取收据，逐条使用时仍验证产物，结算时重新核对当前收据。调度器在单一写入线程中根据已提交的回执判断哪个入口是最后一个，并将集中验证任务与该入口一起提交。并发完成、重试或拒收都不能提前放行集中验证。

实例分析必须闭合实际收集、合并、持久化与登记阶段，并复核当前精确语义，才可准备逐实例结果。结果只保存无终态裁决、无 proof 权限的 pending 记录和完整成员诊断；codec 的 UID 计数与 Ledger 的 role/build/cluster/完整 occurrence 行清单分别核对，不能互相替代。

单入口结算复核入口所在构建、相关生产者构建和共享语义输入，冻结清单的摘要在同一批次内复用。逐实例产物、队列结算和绑定回执的写入边界仍重新复核。集中验证与最终检查点执行全量当前性检查，检查点按流写出并计算文件摘要；原始 JSON 超过压缩阈值（64 MiB）时自动切换为流式 gzip 压缩产物 `instance-checkpoint.json.gz`，`verify_bound_checkpoint` 按流校验文件摘要并透明兼容明文 `.json` 与 `.json.gz`。

恢复报告的 `total_duration_seconds` 汇总本轮入口、主动发现和集中验证耗时。项目级静态发现耗时保留在 `fast_static_scan.timings_seconds.static_total`，扫描实际经过时间看 `scan_wall_seconds`。

收集操作或当前性复核失败时，先记录 `cancelled`/`error` 和实际原因，再传播同一原始异常，不能把阶段留在 `running`。关闭后的恢复摘要返回独立 JSON 映射；调用方改动嵌套容器不会回写内部计量，非映射根对象被拒绝。

`JobStore` 以 store→queue 锁序核对当前 job/run/owner/input、实际 claim 和实例资格。实例文件解码、摘要和输入校验在写事务外执行。队列结算前持有短暂的 Store 写锁并复核绑定和产物身份。队列接受后释放写锁，重新检查输入，再在新的 Store 事务内复核同一 attempt 和产物，原子发布 `instance_result_persisted` 事件及绑定收据。普通事件接口不能伪造该种绑定。恢复 reader 联合核对事件、receipt、attempt 和 producer 文件坐标，最新坏关联不能回退旧好收据。队列已提交而收据事务失败时不产生可复用结果；下一 attempt 重新分析，不宣称两个数据库之间存在分布式原子提交。

提交后观察者才计量恢复集合 R、本轮执行集合 E 与计划集合 P，要求 R∩E 为空、已结算集合 R∪E 是 P 的子集；全部计划实例成功结算时才有 R∪E=P。即使全部实例恢复，本轮也必须重新登记当前义务并进入集中验证。集中验证完成且待验数为零后，才能写新检查点和正式报告。

### 集中验证断点

走精确编译实例队列的 C/C++ 持久作业，把已通过当前性检查的验证窗口及同一时点的进度一起写入 `.zscope_jobs/<job_id>/validation-state.sqlite3`。取消、时窗截止或异常发生时，已提交的窗口可继续读取。中断窗口中的未提交结果在续跑时重新处理。

`validation_store` 通过 `validation_payloads` 读写完整的 `resolved_issue_json` 和 `stats_json`。普通字段保持行内存储，JSON 达到 4 KiB 且压缩有效时使用带 `ZSJ1` 标记的 zlib BLOB。兼容同库的旧 JSON 文本，打开旧库不会重写历史结果。

对于 `resolved_issue_json`，顶层 `semantic_contracts`、`evidence_pack.semantic_contracts` 和 `evidence_pack.ast_cfg` 分别按原顺序编码。单字段达到 16 KiB 且在本窗口或近期窗口重复时，按内容摘要把数据写入同库的 `validation_payloads` 表。`ZSJ2` 记录包含字段引用、校验和与剩余正文。跨窗口首次写入的行内副本保持不变。字段、记录和进度在同一事务提交，完成或正常中断时仅清理所有输入版本均未引用的字段。备份应保留整库，单独复制结果行可能缺少共享数据。读取新记录需要支持 `ZSJ2` 的版本。

读取时先核对行与引用内容，再使用展示缓存。缺少字段、摘要错误和损坏的压缩数据均不能用于恢复或发布实时结果。单次读取按 32 MiB 预算缓存已核验的字段模板，单个原始字段和首次解码的估算各限 8 MiB。超过预算的字段逐条解码。多次复用的嵌套结构按需展开，行间编辑相互独立。原样重新绑定时可保留已核验的字段字节，修改过的字段和移到其他位置的子节点重新编码。预算不含已返回的结果。存储复用不改变构建身份、恢复键或原有判定。

实时列表从同一 SQLite 读事务取得进度和当前可见结果，逐行生成显示字段。按运行身份、输入版本、视图、投影和行内容摘要复用最多 16 MiB 的投影数据。该缓存只服务展示，恢复和正式报告仍读取完整结果。单条详情按问题键读取，保留关联项和折叠项的处理，再按构建身份确认目标。活动作业查询与历史列表摘要不展开历史作业的大字段。

写入结果后，协调器在同一事务内按本轮 `visible_run_id` 和 `input_revision` 聚合唯一结果行。重复提交相同八字段键不会叠加完成数，复用来源按本轮首次采用记录。作业库的进度副本可以滞后，读取时以验证库的一致快照为准。旧库保留只读兼容，在下一轮初始化时追加列。

定位续跑问题时先看作业事件。目标工程输入变更见 `input_revoked`，绑定输入的计划遇到变化会拒绝跨版本继续。验证层日志 `[validation-queue] resume_summary` 只比较当前输入版本下可读取的历史记录。`previous_results` 含同一义务的不同历史版本，`previous_uids` 按义务去重。`planned_members` 等于本轮精确分组的 `matched_results` 加上 `skip_reasons` 之和，`missing_members` 已包含在后者内。分组缺少成员、同组其他成员失配和反馈变化分别标记。多版本未命中时选择键差异最少的一行解释主要差异，旧记录缺少分项摘要时标记 `legacy_digest_unavailable`。分项哈希仅供解释，不参与复用判定。

窗口日志 `[validation-queue] window_timing` 按单调时钟记录准备、两次任务收集、持久化、GC 和其余协调耗时。`worker_utilization` 由活跃 worker 累计秒除以配置 worker 数与窗口耗时的乘积估算，缺少观测时为 null。它包含 worker 内部等待，不能直接换算成可节省的时间。`io_task_seconds` 是本窗的并发任务累计量，口径见[Agent 运行时](agent-runtime.md)。

窗口的 `gc_generation` 记录主动回收的代次。正常窗口只回收第 0 代。主机与 cgroup 的有效可用内存低于 5 GiB 时收紧准入，低于 2.5 GiB 时进一步收紧。只有取不到余量时才用进程 RSS 估计压力。压力下首次提交可触发全量回收，之后同一队列至少间隔 300 秒。Python 自动 GC 保持开启。

`[validation-memory]` 在静态阶段和入口结算结束、验证队列启动及窗末 GC 后记录字节数、内存余量、缓存规模和已登记辅助对象的弱引用存活数。图缓存受字节上限约束，调用关系缓存受条目上限约束。验证期默认使用有界流式调度：单 scope 内 Wave 1→Wave 2 独立推进、后台低水位预热、按 Linux/cgroup 剩余内存余量与 LLM 端点有效并发双上限动态准入，结算后立即关闭 `Analyzer`/`ValidationRunner`/`ScopedCodeIndex` 并打破循环引用，按每 32 个已完 scope 或 30s 微批 WAL 提交，结果仍按计划 `scope_index` 顺序确定性合并。Linux scanner 默认注入 `MALLOC_ARENA_MAX=4`，并在内存阈值/GC 边界按需执行 glibc `malloc_trim(0)`（可通过 `ZSCOPE_DISABLE_MALLOC_TRIM=1` 关闭）。

流式验证的两轮任务共用已提交但未收回的额度，大组按余量分批入队。单工作线程同时接收 1 组、最多提交 4 项。内存压力只会降低或维持上限，已准备的组内条目和实际模型请求另行计数。无需异步工作的组也会触发保存检查。中断后未提交的尾批可能重算。Web 作业详情与 MCP `zscope.scan.status` 在 `validation_progress.streaming_limits` 中提供最近一次更新时的上限和提交间隔，CLI 日志与报告 `global_validation_queue.streaming_limits` 也记录这些信息。

作业与预约的输入清单按相对路径、大小和修改时间累计摘要，遍历全部未排除的文件（位于工程根的当前配置文件本身仅由 `config_file.sha256` 追踪，不重复计入 `source_manifest`，避免纯配置改动被误判为源码变化）。文件内容变化但大小和修改时间都未变化时，单靠此清单无法发现。旧版已截断清单与当前完整清单的摘要不同，需要重新核对输入。

验证前快速恢复计划按流式编码累计字节。原始 JSON 上限 4 GiB，gzip 上限 1 GiB。超限停止发布，写入本轮 `prevalidation_plan_skipped` 事件。Web 作业详情和 MCP `zscope.scan.status` 返回 `prevalidation_plan`，包含原因、已观察到的字节数、对应上限和常规恢复提示。流式中止时的字节数只表示到达的大小。语义缓存遇到损坏或事实不匹配时重建并原子替换同名缓存，重新读取仍须通过原有校验。

跨 Attempt 快速恢复严格以完整的 8 字段 `RecoveryIdentity` 为唯一锚点（不降级为仅看 `job_id + input_revision`）：
- SVF 阶段在核对编译库/配置指纹、工具身份、物化标记、回放产物摘要与全部参与 TU 的 `.bc`、源码、头文件和 include 目录后，可跳过重复聚类链接直接复用已物化数据；
- 冻结语义阶段通过 `instance_semantics.py` 内的可验证重签发协议 `reissue_instance_semantics_snapshot`（核对当前进程实时 `_InstanceInputAdmission`、原生上下文/事实摘要、工作簿、内置契约与磁盘系统头文件摘要）重新登记 `_ISSUED_SNAPSHOTS`，绝不绕过进程内签发注册表；
- `fast`/`balanced` 模式在全部计划实例结算完成、进入集中验证前，以零 `deepcopy` 只读视图配合流式 JSON→SHA-256→gzip 编码（不将数 GB 原始 JSON 缓存在内存）把严格中性的开台账记录、入口结果与 `InstanceScope` 路由原子发布为 `<run_dir>/prevalidation-plan/plan.<sha256>.json.gz` 并写入 `JobStore` 绑定事件 `prevalidation_plan_persisted`；同 `RecoveryIdentity` 续跑核验绑定收据、字节摘要、中性不变量与零确认权限后直接恢复进入集中验证并 100% 复用 `validation-state.sqlite3`，任一输入、配置、语义、规则注册表或产物变化立即 fail-closed 回退完整执行。

继续作业会创建新的 `run_id`，先依照本轮冻结输入重建候选台账。对已有 `clang_fact_frontend=batch` 知识库（或显式 `frontend=batch`）且未切换至 `lsp` 的工程，`resume` 在生成新 attempt 前先通过 `probe_indexer` 校验批量索引工具，缺失或不兼容直接以 `batch_indexer_unavailable`（409）拒绝。在发出新的 Validator 请求前，按义务、精确编译构建、证据及判定证据摘要、上下文、冻结语义和生效模型与协议核对历史结果；跨 `input_revision` 仅在双方 `diagnostics_json.validation_input_sha256`（绑定源码清单、编译数据库、语义、工具、扫描深度与语义性索引参数，不含原始配置字节）完全一致时允许复用并写入当前 `input_revision` 新行，旧行原样保留，`resume_summary.cross_revision_matched` 单列计数。纯 `rules.enabled_ids`/`rules.disabled_ids` 启停选择仍改变 `input_revision` 与 `plan_fingerprint`，不进入 `effective_policy_sha256`。同一验证 scope 中可能共享证据或预算的成员一起核对。全部匹配时恢复裁决和 Validator 统计。其余候选按窗口继续验证。实际模型请求用量仍按本轮发生的请求统计。

恢复结果保留生产 run 的原始 duration/context/token 指标与绑定收据，另列历史成本来源；本轮报告总计只包含本轮实际执行结果和本轮集中验证、建模及去重成本。全部实例恢复仍执行当前集中验证，其实际成本照常计入。响应 token 三元组来自同一份当前成功响应统计，合法的零值不回落到旧累计量；同一共享客户端只计一次。历史结果对象被当前新结果替换后，旧恢复成本标记不随结果键继承。

共享客户端的累计统计按本轮起点计算增量；重复批次重新取起点，不清空客户端的全生命周期账本。由本轮工厂创建并交接的客户端映射只领取一次原始起点，因此 Session 的 Wiki 前置建模与后续逐实例分析共属本轮；外部已使用的普通映射从 Analyzer 接收时计起。实例构造同时接收同一项目知识服务，避免重复构造；项目级 semantic_result 仍不能进入精确实例语义链。无法从累计统计相减得到的分位数等指标保留未知，不能伪造本轮值。

### 配置停止窗口与真实预算

v3 execution.stop_at 的时区与本轮绝对边界只解析一次。CLI 把剩余窗口收紧到 ScanSessionRunner 已共享的同一个 CancellationToken，供 HTTP 等消费者读取真实剩余预算；已有更早期限、父取消及其原因保留，自身窗口先到才转为该窗口取消。release 停止 watcher，预算不因释放而延长。新建持久作业在未显式传入非空 stop_at 时保存配置窗口，显式请求优先；同 request_id 返回原作业及原窗口。已解析的绝对窗口到期后不滚到明天；初次解析 HH:MM 配置仍按配置时区选择下一次该时刻。新建持久作业（Web `/api/jobs`、MCP `zscope.scan.run`）在配置窗口解析后若该时刻已过，直接以 `stop_window_closed`（400）拒绝创建，不产生开局即停的作业；显式请求窗口不经过该检查。resume 仍开新 attempt 且不重新套用配置窗口。owner 启动的 CLI 核对当前作业、run、owner、输入版本和运行目录后，从持久窗口收紧同一共享令牌；SQL 空窗口不回退配置，部分环境或失效绑定拒绝启动。独立 CLI 保留配置窗口。逐实例部分恢复、完整扫描调度、其余 U01 字段及真实项目效果仍未完成。

共享 CancellationToken 在任何公开观察首次确认期限已生效时记录原因，不依赖 watcher 调度。原生父链的期限与显式取消按已知单调发生时刻选择，原因一旦记录便不被后来事件改写；后注册的过去期限只在注册时生效。自定义父令牌通过公开接口观察，未知发生时刻保留原有父公开原因优先，不能以观察时刻伪造取消顺序，已记录的子原因仍保持不变。父链剩余预算取最小值，期限只可收紧。

### 扫描耗时与调度

fast 先准备各 TU 的函数摘要、规划缺口和图视图，再运行各构建的本地引擎、图规则和后端；逐构建 `fast-static` 缓存以分片 gzip 包（`builds/<shard>/<build_context_id>.json.gz`）落盘，避免大仓海量小文件放大。LLM 自适应并发窗口对短时间窗（5s）内同时到达的过载波次合并为单次降档，避免并发瞬间塌陷。丢弃状态的调用按精确 USR 共享被调函数摘要。调用方的函数缓存键记录被调方的构建与事实摘要，跨 TU 时还记录强符号和全部相关链接目标 ID。没有这类调用的函数可继续复用自身缓存。

发布前，冷算与缓存命中的调用方都复核本轮用到的链接收据。若收据清单发生变化，还会核对每个调用方的目标集合。调用方所属目标增减、收据失效或成员构建失败时，依赖它的调用方记为 `stale_status_callee_link_target`，该构建的结果撤回，其他健康构建可单独发布。各构建的本地和总耗时只累计本身的准备与执行时间。

扫描启动时记录生效的并发配置。报告的 `metadata.phase_timings_seconds` 用单调时钟分配顶层墙钟。重叠的验证阶段按当时活跃的 worker 数分摊，嵌套的 SVF 时间单列。顶层加上 `unaccounted_gap_s` 等于采样时的墙钟。子阶段和外部命令可同时运行，只用于定位热点。`project_semantics_ready_s` 和 `instance_input_checks_s` 分别计量项目语义就绪和实例输入核验。`entry_instance_orchestration_s` 仅计实例协调器内尚未归给其他顶层阶段的墙钟。报告旁的 `.timings.json` 另含写完 JSON、落盘后的采样值。

Deep 分层发现先处理函数，再处理同层 feature，最后按序处理 module，受 `RuntimeSpec` 的有界单元上限、叶子/组合轮数上限、物理软 Token 预算与单单元/全局候选上限约束（触及预算后停止派发新单元并保留显式覆盖缺口；程序侧登记前抑制与已有确定性候选同构建同函数同机制重复的假设，不向 LLM prompt 注入静态候选）。函数层和 feature 层最多同时运行配置数量的单元，任一单元完成就补交下一个。提交和接收结果时检查取消及输入变化。等待模型响应期间也监听取消，取消后调度器可以先行返回，在途单元无法发布本层结果。整层汇合后强制复核输入，再按稳定单元 ID 写缓存并发布结果。候选准备复用 `evidence_completion_workers`，按原候选顺序记入终态。子进程耗时、缓存命中和每秒并发采样随本次扫描结束。

### 增量入口与报告归因

差异规划器从 Git hunk 的增删行识别变更意图。只涉及注释或可确认无副作用日志的函数记入 `triage_only`。全部改动均已映射且均为此类时，扫描会保存零入口报告。含校验、读取或加锁的近距外部调用方可作为入口，高扇出内部 helper 则保留上游调用者列表。入口来源随编译实例、候选和批量验证传递。

合并报告在取得台账的最终结果后，对确认项和待复核项分别计算 `diff_relevance_granularity`。直接命中改动行、同函数未改动行和调用链上的其他位置仍共享兼容标签 `incremental`。判断缺陷是否由这次提交引入，还需比较前后版本。

## Assistant 预检与实际执行规格

[BuildPreflightService](../../zscope/orchestration/build_preflight.py) 在快检里分别报告 driver 选项探针和样本源文件预处理结果。深检委托 Linux 后台进程，保存每个工程的状态和日志，按当前目标生成正式扫描可复用的 bitcode。预约收到快检结果后即可排队，查询时区分深检中、已就绪和需要处理。clang 后端跳过 SVF 深检。

`build.run_compile_db` 的 `append=true` 从原始编译命令合并，在目标库的锁内捕获并发布。构建直接改写目标库后失败时，恢复本轮开始前的库。Bear 留下的部分捕获会标出文件路径，增量重试前可据此恢复已编译条目。

[AdaptiveSpecPlanner](../../zscope/orchestration/adaptive_spec.py) 读取 cgroup、可用内存、TU 数、工具与模型测活记录，保留 YAML 中显式选择的后端和配置上限。规格预览与实际扫描复用规划器。默认以 150 个 TU 为入口范围实验阈值，以 8 GiB 为低内存实验阈值，可通过 `Z_SCOPE_ADAPTIVE_ENTRY_TUS` 和 `Z_SCOPE_ADAPTIVE_LOW_MEMORY_GIB` 调整。资源不足以容纳一个 worker 时，预演返回 `needs_attention`。

### 增量和维护作业

持久作业把 `diff_base`、`diff_head`（传 `WORKTREE` 时对比 `diff_base` 与当前工作区，覆盖已暂存、未暂存及未跟踪源码/头文件）和 `diff_paths` 或 `maintain` 同时绑定到幂等请求、作业记录和扫描器命令行。恢复作业沿用原扫描模式。状态中的 `scan_mode` 为 full、diff 或 maintain。配置每日窗口的维护预约在上次作业完成后，下一窗口启动新的维护作业。未来预约会预先深检；深检失败后，工程指纹变化会触发复检。
