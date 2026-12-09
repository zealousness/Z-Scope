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
  - zscope/orchestration/primitive_tasks.py
  - scripts/balanced_rollout_operator.py
  - zscope/cli/cli.py
  - zscope/cli/link_record.py
  - zscope/orchestration/scan_session.py
  - zscope/orchestration/entry_discovery.py
  - zscope/orchestration/callback_discovery.py
  - zscope/orchestration/parallel_analyzer.py
  - zscope/orchestration/hierarchical_discovery.py
  - zscope/orchestration/hierarchical_reuse.py
  - zscope/orchestration/entry_instances.py
  - zscope/orchestration/jobs/session_scheduler.py
  - zscope/orchestration/jobs/scan_work.py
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
  - tests/test_job_session_scheduler.py
  - tests/test_scan_session_instances.py
  - tests/test_scan_session_jobs.py
  - tests/test_scan_schedules.py
  - tests/test_scan_checkpoint_resume.py
  - tests/test_job_bound_completion.py
  - tests/test_signal_callback_entries.py
  - tests/test_incremental_semantic_modeling.py
  - tests/test_wiki_workflow.py
  - tests/test_hierarchical_discovery.py
  - tests/test_parallel_shared_semantics.py
  - tests/test_mode_static_foundation.py
  - tests/test_investigation_runtime.py
  - tests/test_external_findings_import.py
  - tests/test_snapshot_observation_shadow.py
  - tests/test_semantic_demand.py
  - tests/test_balanced_rollout.py
---

# 执行与编排

## 项目原语准备任务

`primitive_preparation.py` 是 CLI `--discover-primitives` 与 Web 的公共执行入口，复用 `primitive_discovery.py` 的推导算法。inventory 模式只准备 native 接口目录，不调用模型；discovery 模式绑定根原语、发现包装/宏/指针/dispatcher、进行建议性模型初审，最后在输入与文档版本不变时原子合并。native 不完整不发布；模型失败保留确定性待审项。

目标的返回类型与可观察返回值分开校验：void 目标不得引用返回值或借用被调者状态；可变参数的省略号不抹去固定参数类型。效果对象范围不限制守卫读取源码中的 global.NAME。返回结构的独立分配成员属于额外所有权输出，不能在删除初始化 copy 时一并丢弃。直接调用形式的宏若不能替换输入守卫，可在既有三次上限内请求有源码依据的等价返回守卫；不猜 sizeof 或具体返回常量，无法闭合的宏映射单独记录为 macro_guard_gaps。

`primitive_contract_proposals.py` 在 native 包装器路径之外补充函数级源码契约提案。计划由当前精确调用和真实链接组构建，模型只描述指定目标函数，被调者仅提供证据；没有候选、含 may 或复杂边界不再被旧 advisory 流程遗漏。每个单位有源代码容量/调用深度边界及明确覆盖诊断。v14 每次只裁决一个函数，压缩重复源码/根契约和派生元数据；先低成本生成，有正向结果或结构错误时进行第二次源码反证复核。简单完整证据使用普通复核；调用图不完整、多节点/多分支组合、成员对象、多条款、依赖返回/全局状态的 no_effect 及 native 偏移冲突启用推理，不因 may 降低复杂证据的复核；仍有结构错误时允许第三次低成本修正。首轮合法空结果不作否定证明。纯字符串读取、普通赋值和转发不产生泛化 standard_operation；锁初始化/销毁与获取/释放分开。完全相同的规范化契约在程序侧去重，原始响应仍完整保留；不同守卫或强度不得被此去重合并。回调类型错误反馈明确区分被保存的函数指针与接收它的容器，并列出当前 native 签名中的函数指针参数。修正请求携带原始输出和逐条错误，按当前 native callable 签名校验对象类型。守卫内的 may/must 与守卫外的 no_effect/unknown 独立判断；数据 sink 跟踪复制后的内容，不仅看目的变量名。一条失败不丢弃同函数其他可独立校验的提案；部分结果保存为 partial，拒绝项仍使模型评测不完整。替换 native 待审项只限相同对象效果及精确构建实例，不丢弃其他效果或编译变体。新提案始终 pending，不能自动确认、不能成为自动释放配对或 dispatcher 的证明根；不同构建的不同命题不能合并成共享 variants。源码与证据变化仍由既有发布前当前性检查拒绝。原 advisory 只处理未经过提案阶段的候选，避免对新提案重复调用同一点评流程。模型输入明确列出该目标的参数/返回根，并带入当前构建收据绑定的宏调用形式；内置根条件仅作无损紧凑展示，完整契约留在程序侧核对。宏候选不会因为同一函数还有一条绑定到内部常量的不可映射效果而丢弃唯一可映射效果；仍有多条不同可映射命题时保持未闭合。跨 TU 宏委托只沿真实链接组内唯一实现及实际调用的精确 USR 传播，派生宏保留调用方的 BuildContext。

`primitive_object_evidence.py` 为提案提供 native 偏移反证：参数/局部变量 USR、赋值链和真实根调用实参共同识别内部释放地址与可能向对象之前写入的地址；不能把这些对象抹为参数根，即使强度是 may。它不是完整路径证明或 Validator。copy 与 recv_source 分别枚举，局部缓冲传递不会消除调用者对象的数据来源；描述符经过局部成员仍保留 io_release。copy/receive 的 must 要求实际写入而非零字节调用。原始响应、复核模式和 provider usage 保留供全量质量与成本比较。

`primitive_tasks.py` 在工程 `.zscope_snapshots/semantics/` 保存独立 SQLite 任务、事件游标和登记结果。任务有 request_id 幂等、PID/启动时钟/boot ID 核验、取消及有界终止，关闭页面不停止后台进程。重开可检测进程丢失；不保证主机重启后自动继续任务。任务只接受 inventory/discovery，不接受客户端命令或输出路径。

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
- Workflow 文件和 handler 名称必须一一对应，未知 step 应明确失败。
- 启用 Wiki 时，每个 scan session 只能编译并固定一次 `ProjectKnowledgeService`；所有入口和 scan-level Validator 共享该只读实例，入口 Analyzer 不得再次编译或提前关闭它，session 结束后统一释放。
- 单入口报告以 `coordinator_owned` 标明分层发现由扫描协调器负责。deep 分层发现留下覆盖缺口时，汇总报告标为 `partial`。
- scan-wide token manager 必须在配置生效边界创建一次并注入所有入口、Agent 和 LLM profile，不能为并行入口各建一份预算。

## 持久扫描时间计划

`ScanScheduleService` 在所选 YAML 父目录的 `.zscope_jobs/schedules-<配置路径摘要>.db` 保存计划，`schedule_runner` 是独立于 Web 页面的 Linux 后台协调进程。计划始终绑定创建时的 YAML；切换 Web 工程不会停止原工程后台，切换回同一配置即可管理。协调进程用文件锁保证同一配置只有一个持有者，用 PID、Linux start ticks 与 boot ID 核对存活身份。关闭浏览器或 Web 服务后，已启动协调进程和扫描 owner 继续；主机休眠期间不能计算，重启后需重新打开工具，由 list/create 恢复后台。它不是操作系统开机自启动任务。

Web 请求由 `ScanJobsHttpService` 提供 `/api/schedules` GET/POST 与 `/api/schedules/cancel` POST。创建参数是 `request_id`、`scan_depth: fast|balanced|deep`、可空带时区绝对 `start_at`、`end_mode: complete|deadline`、可空绝对 `stop_at`、可空 `daily_window: {timezone,start,end}`（每日边界为 `HH:MM`，时区为 IANA 名称）。空开始时间表示现在；每日窗口若尚未开始则等待下一窗口。`complete` 明确不继承配置的旧停止时间；`deadline` 是整个计划的绝对截止，单次实际窗口取每日结束与总截止的较早者。跨午夜窗口受支持，结束边界不包含在窗口内；夏令时缺失时刻按时区规则前移到有效时刻，重复边界采用第一次出现，不制造两次相同窗口。这里的时间由用户指定，不核验任何模型提供方的计费或优惠政策。

计划状态 `waiting/running/completed/expired/cancelled/blocked` 与真实作业的 `job_status` 分开。只有作业真实 `completed` 才把计划标完成；到总截止但扫描未完成用 `expired`，覆盖和剩余工作仍以作业为准。每日窗口结束由既有 owner 和调度 stop token 停止新工作并有界收尾，不承诺截止瞬间进程已退出。只有前一尝试终止才在下一窗口重设未来绝对截止，并用同一 job、新 run、新 owner token 续作；不携带过期窗口，不在同一窗口立即反复失败重试。续作复用已验证的可恢复状态，不等同于保证只执行剩余项。

创建与每次开始/续作都重新核对已有输入 fingerprint，源码、配置、编译或工具输入变化则 `blocked`，要求检查并创建新计划；外部手动 rearm 的 run 也不能被计划接管。标准根报告产物不是源码输入，不因首个窗口生成报告而撤销下一窗口；实际源码和业务输入变化仍撤回。执行兼容性沿用正式 ConfigLoader（多目标、Java 档位等约束），不在计划层偷偷降级。`expected_input_revision` 与 `ignore_config_window` 是内部服务参数，不是公共 YAML 或普通 `/api/jobs` 接收字段。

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

`entry_instances` 在索引后枚举精确 BuildContext+USR 并拒绝外来身份/错误文件；metadata 分开 planned_instances 和 scheduled_instances（未接入时 null）。`ParallelAnalyzer.analyze_entry_instances` 已提供逐实例实际 Analyzer/候选/共享验证入口；验证按唯一精确实例选择 scoped index，不允许无身份或多个身份的候选借用全局语义，无法绑定的义务保持 needs_review。批次仍沿用一次冻结及集中裁决。普通 C/C++ `ScanSessionRunner` 在当前 native 计划可核验时实际进入逐实例 Analyzer，单入口、批量和恢复共用这条路径；无法核验的实例保留缺口，不回退名称报告。计划枚举、实际分析和全扫描覆盖分别报告，当前全扫描覆盖仍为 false。

fast、balanced、deep 的精确实例都按作用域准备证据并执行 V0。待验证项共用扫描级 `ScanScheduler` 队列，预计需要较长 V3 调查的项优先启动。worker 绑定该项的 BuildContext 和入口 USR。fast 沿用带锁的扫描级结果缓存，相同构建与验证键的在途请求可以合并。balanced 的实例缓存按作用域隔离。绑定索引在实例内保留最近插入的最多 8 个完整函数事实结果。同一构建、USR 和文件的查询可复用只读数据，调用方取得独立副本，发布结果仍检查输入当前性。主线程按原作用域顺序归并首轮结果，再统一调度未确认主项的镜像，最后依次完成各作用域的收尾和 deep 关联候选验证。调度和归并都核验输入当前性，取消会传给在途任务。

逐实例入口不运行旧全局建模、确定性事实建模或主动发现。当前实例的 native call/reference 收据已供给受限 callee/caller、函数枚举和类型/宏/全局引用，查询按当前构建、native USR、文件和位置消歧，发布与复用前复核依赖；真实头文件变化撤回旧缓存。完整定义、其他图查询、导航缓存与无成员收据的契约仍为显式缺口。函数正文只在导航文件及起始行与当前 native owner 对应时提供；不能核验的条件定义返回缺口。共享 callee/声明注释不随正文返回，未知消费者不回退裸名或第一变体。因此该入口的身份隔离通过不等于消费者齐备、全变体建模、真实链接或完整 S01 完成。

owner 截止先触发当前扫描令牌的合作停止，调度器停止领取新工作并保存真实剩余，在途 Analyzer/验证有界收尾；watchdog 处理未退出进程。resume 启动新 attempt。当前保存的是扫描范围的整体完成，逐实例部分恢复、公平持续批次和完整 JOB04/JOB06、INC05 仍未完成。

### 持久队列与精确实例扫描

`jobs.session_scheduler.SessionWorkScheduler` 提供当前进程登记的工作回调，实际消费持久 `WorkQueue`。工作身份包含 kind、稳定 scope 和精确 build；恢复只保留工作数据，重新核对 job/run/owner/input 并登记当前回调，不从 JSON 恢复命令或证明权限。每次入队、领取与结算按 store→queue 顺序持锁；`JobStore.bound_attempt` 在 job 写锁内核对绑定，直到队列事务提交才释放，事件和进度在锁外写入。逐实例产物发布前先在锁外完成 native/语义当前性校验（逐实例 receipt、依赖摘要），再进入写栅栏；发布后仍在栅栏内复核一次，因此在窗口内发生的 owner 交接会被拒收，而长时间的摘要计算不再占用 job 写锁把 owner 心跳饿死。状态读取走已初始化快路径，不在每次读取时重放建表 DDL。

`WorkQueue.settle` 在同一事务内核对当前 claim/input、提交父项 verdict 与子发现；结果内及已有身份的重复项去重，入队失败回滚父项。批次或容量上限留下有原因的持久未决父项；该驻留状态进入真实 remaining，同输入恢复不将它误作 attempts 耗尽，也不忙循环。输入变化仍通过 recovery 撤销旧完成与驻留前提，重新核验；普通 handler 失败与延期保持原尝试上限。

owner 向 scanner 传递当前作业的五项绑定环境，截止或取消时先给有界合作收尾窗口，再由 watchdog 终止未退出的进程。session 已保存的真实 pending 不被 owner 空占位覆盖；未测进度分母保留 unknown。生产 ScanSession 已通过 `scan_work` 登记实际实例分析、扫描范围集中验证和整体检查点三个阶段，消费该持久调度接口；同一扫描复用 CandidateLedger、验证缓存与一次集中裁决。取消与截止的在途停止已接入该路径，完整持续调度、公平续跑及逐实例 durable 恢复仍单独保留。

owner 收尾时通过只读 SQL 核对当前 job/input 对应队列的实际计数，`pending_count` 只包括 pending、active、deferred；业务问题单独由 questions 提供。缺失、损坏或绑定不同的队列保持未知，不把问题数或截断的 pending JSON 样本作为剩余总数。实际队列尚有剩余或 failed 工作时，即使 scanner 退出 0，也保留 partial 和可恢复状态。该计数不授予 checkpoint 或验证完成权限。

### 本轮队列收据与 remaining

owner 按当前 job/run 的 `session_scheduler_started` SQL 事件选择实际队列，核对事件的 input revision、队列在该 job/当前 run 目录内的解析路径，以及数据库的 job/input 元数据，再只读统计全部状态。它不按文件 glob、业务问题数或 pending JSON 样本推算 remaining；无 scheduler 收据的既有 canonical 队列仍按原 job/input 绑定读取。损坏、跨目录、跨输入、跨 job 或缺失队列保持未测量，不回退另一队列。该接线支持 attempt 队列，不能据此宣称 ScanSession 的完整 checkpoint、在途停止和逐实例恢复已验收。

### 绑定完成收据与跨运行复用

`JobStore.append_bound_event` 在同一事务复核 job、run、owner、输入后发布绑定事件；普通日志和手写 JSON 不会形成完成收据。`trusted_completion` 只返回同 job、输入、计划的真实生产坐标，文件和语义资格由扫描消费者继续核验。完成文件位于 producer 的 run 目录，先原子发布并计算摘要，再提交收据；缺少收据时保持未完成。

新 attempt 先实际构建当前 native 索引和精确计划，再核对实例集合、输入、编译器与默认契约内容版本、可核验语义/回答依赖及文件摘要。包含确认或 proof 权限的序列化结果保持 miss，重新执行当前分析与裁决。最终报告发布与当前 job/run/owner/input 检查共用事务围栏，避免检查后交接仍覆盖当前报告。缓存实例、本轮实际执行实例和生产 run 分开计量。

每次 attempt 使用独立队列，owner 从该 run 的真实 scheduler 收据读取全部状态；canonical 队列及 sidecar 保留。生产实例路径不再通过旧整体检查点跳过当前集中验证；`trusted_completion` 等兼容接口不授予新 attempt 的验证完成权限。

### 有界逐实例结果与结算

实例分析必须闭合实际收集、合并、持久化与登记阶段，并复核当前精确语义，才可准备逐实例结果。结果只保存无终态裁决、无 proof 权限的 pending 记录和完整成员诊断；codec 的 UID 计数与 Ledger 的 role/build/cluster/完整 occurrence 行清单分别核对，不能互相替代。

收集操作或当前性复核失败时，先记录 `cancelled`/`error` 和实际原因，再传播同一原始异常，不能把阶段留在 `running`。关闭后的恢复摘要返回独立 JSON 映射；调用方改动嵌套容器不会回写内部计量，非映射根对象被拒绝。

`JobStore` 以 store→queue 锁序核对当前 job/run/owner/input、实际 claim 和实例资格。只有队列接受本次结算后，才在同一 Store 事务发布 `instance_result_persisted` 事件及绑定收据；普通事件接口不能伪造该种绑定。恢复 reader 联合核对事件、receipt、attempt 和 producer 文件坐标，最新坏关联不能回退旧好收据。队列已提交而收据事务失败时不产生可复用结果；下一 attempt 重新分析，不宣称两个数据库之间存在分布式原子提交。

提交后观察者才计量恢复集合 R、本轮执行集合 E 与计划集合 P，要求 R∩E 为空、已结算集合 R∪E 是 P 的子集；全部计划实例成功结算时才有 R∪E=P。即使全部实例恢复，本轮也必须使用新验证缓存、重新登记当前义务并执行一次集中 Validator；达到 DONE 后才允许写新检查点和报告。文件存在、旧报告、实例 verdict 或 queue 样本不能替代该屏障。此范围仍不表示完整公平调度、所有语义域、真实项目效果或 S08 工作包验收。

恢复结果保留生产 run 的原始 duration/context/token 指标与绑定收据，另列历史成本来源；本轮报告总计只包含本轮实际执行结果和本轮集中验证、建模及去重成本。全部实例恢复仍执行当前集中验证，其实际成本照常计入。响应 token 三元组来自同一份当前成功响应统计，合法的零值不回落到旧累计量；同一共享客户端只计一次。历史结果对象被当前新结果替换后，旧恢复成本标记不随结果键继承。

共享客户端的累计统计按本轮起点计算增量；重复批次重新取起点，不清空客户端的全生命周期账本。由本轮工厂创建并交接的客户端映射只领取一次原始起点，因此 Session 的 Wiki 前置建模与后续逐实例分析共属本轮；外部已使用的普通映射从 Analyzer 接收时计起。实例构造同时接收同一项目知识服务，避免重复构造；项目级 semantic_result 仍不能进入精确实例语义链。无法从累计统计相减得到的分位数等指标保留未知，不能伪造本轮值。

### 配置停止窗口与真实预算

v3 execution.stop_at 的时区与本轮绝对边界只解析一次。CLI 把剩余窗口收紧到 ScanSessionRunner 已共享的同一个 CancellationToken，供 HTTP 等消费者读取真实剩余预算；已有更早期限、父取消及其原因保留，自身窗口先到才转为该窗口取消。release 停止 watcher，预算不因释放而延长。新建持久作业在未显式传入非空 stop_at 时保存配置窗口，显式请求优先；同 request_id 返回原作业及原窗口。已解析的绝对窗口到期后不滚到明天；初次解析 HH:MM 配置仍按配置时区选择下一次该时刻。新建持久作业（Web `/api/jobs`、MCP `zscope.scan.run`）在配置窗口解析后若该时刻已过，直接以 `stop_window_closed`（400）拒绝创建，不产生开局即停的作业；显式请求窗口不经过该检查。resume 仍开新 attempt 且不重新套用配置窗口。owner 启动的 CLI 核对当前作业、run、owner、输入版本和运行目录后，从持久窗口收紧同一共享令牌；SQL 空窗口不回退配置，部分环境或失效绑定拒绝启动。独立 CLI 保留配置窗口。逐实例部分恢复、完整扫描调度、其余 U01 字段及真实项目效果仍未完成。

共享 CancellationToken 在任何公开观察首次确认期限已生效时记录原因，不依赖 watcher 调度。原生父链的期限与显式取消按已知单调发生时刻选择，原因一旦记录便不被后来事件改写；后注册的过去期限只在注册时生效。自定义父令牌通过公开接口观察，未知发生时刻保留原有父公开原因优先，不能以观察时刻伪造取消顺序，已记录的子原因仍保持不变。父链剩余预算取最小值，期限只可收紧。

### 扫描耗时与调度

fast 先准备各 TU 的函数摘要、规划缺口和图视图，再运行各构建的本地引擎、图规则和后端。丢弃状态的调用按精确 USR 共享被调函数摘要。调用方的函数缓存键记录被调方的构建与事实摘要，跨 TU 时还记录强符号和全部相关链接目标 ID。没有这类调用的函数可继续复用自身缓存。

发布前，冷算与缓存命中的调用方都复核本轮用到的链接收据。若收据清单发生变化，还会核对每个调用方的目标集合。调用方所属目标增减、收据失效或成员构建失败时，依赖它的调用方记为 `stale_status_callee_link_target`，该构建的结果撤回，其他健康构建可单独发布。各构建的本地和总耗时只累计本身的准备与执行时间。

扫描启动时记录生效的并发配置。报告的 `metadata.phase_timings_seconds` 用单调时钟分配顶层墙钟。重叠的验证阶段按当时活跃的 worker 数分摊，嵌套的 SVF 时间单列。顶层加上 `unaccounted_gap_s` 等于采样时的墙钟。子阶段和外部命令可同时运行，只用于定位热点。`project_semantics_ready_s` 和 `instance_input_checks_s` 分别计量项目语义就绪和实例输入核验。`entry_instance_orchestration_s` 仅计实例协调器内尚未归给其他顶层阶段的墙钟。报告旁的 `.timings.json` 另含写完 JSON、落盘后的采样值。

Deep 分层发现先处理函数，再处理同层 feature，最后按序处理 module，受 `RuntimeSpec` 的有界单元上限、叶子/组合轮数上限、物理软 Token 预算与单单元/全局候选上限约束（触及预算后停止派发新单元并保留显式覆盖缺口；程序侧登记前抑制与已有确定性候选同构建同函数同机制重复的假设，不向 LLM prompt 注入静态候选）。函数层和 feature 层最多同时运行配置数量的单元，任一单元完成就补交下一个。提交和接收结果时检查取消及输入变化。等待模型响应期间也监听取消，取消后调度器可以先行返回，在途单元无法发布本层结果。整层汇合后强制复核输入，再按稳定单元 ID 写缓存并发布结果。候选准备复用 `evidence_completion_workers`，按原候选顺序记入终态。子进程耗时、缓存命中和每秒并发采样随本次扫描结束。

### 增量入口与报告归因

差异规划器从 Git hunk 的增删行识别变更意图。只涉及注释或可确认无副作用日志的函数记入 `triage_only`。全部改动均已映射且均为此类时，扫描会保存零入口报告。含校验、读取或加锁的近距外部调用方可作为入口，高扇出内部 helper 则保留上游调用者列表。入口来源随编译实例、候选和批量验证传递。

合并报告在取得台账的最终结果后，对确认项和待复核项分别计算 `diff_relevance_granularity`。直接命中改动行、同函数未改动行和调用链上的其他位置仍共享兼容标签 `incremental`。判断缺陷是否由这次提交引入，还需比较前后版本。

## Assistant 预检与实际执行规格

[BuildPreflightService](../../zscope/orchestration/build_preflight.py) 在快检里分别报告 driver 选项探针和样本源文件预处理结果。深检委托 Linux 后台进程，保存每个工程的状态和日志，按当前目标生成正式扫描可复用的 bitcode。预约收到快检结果后即可排队，查询时区分深检中、已就绪和需要处理。clang 后端跳过 SVF 深检。

[AdaptiveSpecPlanner](../../zscope/orchestration/adaptive_spec.py) 读取 cgroup、可用内存、TU 数、工具与模型测活记录，保留 YAML 中显式选择的后端和配置上限。规格预览与实际扫描复用规划器。默认以 150 个 TU 为入口范围实验阈值，以 8 GiB 为低内存实验阈值，可通过 `Z_SCOPE_ADAPTIVE_ENTRY_TUS` 和 `Z_SCOPE_ADAPTIVE_LOW_MEMORY_GIB` 调整。资源不足以容纳一个 worker 时，预演返回 `needs_attention`。

### 增量和维护作业

持久作业把 `diff_base`、`diff_head`（传 `WORKTREE` 时对比 `diff_base` 与当前工作区，覆盖已暂存、未暂存及未跟踪源码/头文件）和 `diff_paths` 或 `maintain` 同时绑定到幂等请求、作业记录和扫描器命令行。恢复作业沿用原扫描模式。状态中的 `scan_mode` 为 full、diff 或 maintain。配置每日窗口的维护预约在上次作业完成后，下一窗口启动新的维护作业。未来预约会预先深检；深检失败后，工程指纹变化会触发复检。
