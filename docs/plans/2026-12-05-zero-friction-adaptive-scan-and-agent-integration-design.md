# Z-SCOPE 零摩擦自适应扫描与外部 Coding Agent 协助接入方案设计（讨论稿 v1）

> **文档状态**：方案讨论与架构设计稿（Draft v1），供团队与 `gpt-6.2-astra` 联合评审。本文中的新命令、配置形态、自适应策略与 MCP 扩展工具均属于**待评审规划目标**，不代表当前已实现产品接口；当前实际能力仍以源码、测试及 `docs/modules/` 为准。
> **关联边界**：遵循 [`docs/agent-rules/documentation/AGENTS.md`](../agent-rules/documentation/AGENTS.md) 与 [`docs/agent-rules/configuration/AGENTS.md`](../agent-rules/configuration/AGENTS.md) 中的核心产品不变量。

---

## 1. 需求背景与目标定位

### 1.1 核心背景

当前 Z-SCOPE 已具备较强的底层静态分析与验证能力（Clang 批量原生 AST/CFG 事实、编译实例 BuildContext/USR 隔离、SVF/Saber、确定性规则与 Validator 证据链、持久后台作业控制面与 WebUI 工作台），但面向普通业务研发人员（非静态分析专家，即“零前置知识 / 傻瓜式用户”）时，使用门槛仍然过高：

1. **上手成本高**：用户必须理解 Config v3 结构、手动维护环境变量、自己生成并定位 `compile_commands.json`、区分 `unified/clang/java_unified` 后端、理解 C/C++ 项目原语发现与人工审阅流程，稍有一步未满足即被硬门禁阻断。
2. **默认运行速度保守**：并发与后端参数默认写死在偏保守的静态值，既没有按宿主机 CPU/内存和项目规模自适应拉满吞吐，也没有按 LLM 端点的实际并发能力动态探顶，导致用户体感“配置麻烦、跑得又慢”。
3. **与用户日常 AI 编程环境割裂**：如今绝大多数开发者日常工作在 Coding Agent（如 OpenCode、Codex、Claude Code、Cursor 等）之中。这类 Agent 本身具备读仓库、看构建脚本、执行项目编译、与用户自然语言交互的能力，却无法零门槛接入 Z-SCOPE 帮用户完成配置、启动扫描与解读修复。

### 1.2 产品目标（双模式协同）

本方案旨在构建两条互补的产品路线，共享同一套底层服务与安全契约：

- **模式 A：产品内“零摩擦 + 自适应极速扫描”（Auto-Pilot Scan）**
  - **最小必要输入**：用户只需提供「目标目录」与「一次性全局 LLM 连接」（仅非标 C/C++ 构建在自动探测失败时才需协助提供编译命令）。
  - **内部自适应提速**：Z-SCOPE 在启动前快速体检宿主机硬件、项目规模、本地工具链与 LLM 能力，在运行中通过双向拥塞控制、内存背压与高危优先队列动态调度，在当前资源边界内尽可能快地输出高价值结果。
- **模式 B：外部 Coding Agent 协助模式（Smart Agent for Non-Expert Users）**
  - 让用户已有的 Coding Agent（Claude Code / Codex / OpenCode 等）通过**无配置启动的 MCP Server + 标准引导 Skill/CLI** 接入 Z-SCOPE。
  - Coding Agent 承担“聪明副驾驶”：读仓库自动补齐编译数据库、把 Z-SCOPE 诊断翻译成最少的人话问题、通过结构化接口安全落盘配置、启动后台持久扫描，并在扫描结束后结合代码上下文帮助用户解读与修复缺陷。

### 1.3 不可突破的架构红线

零摩擦与提速绝不以牺牲 Z-SCOPE 的核心工程严谨性为代价：

1. **诚实覆盖度原则**：任何为提速或开箱即扫所做的降级与裁剪（如使用内置+自动推导语义跳过人工原语审阅、跳过 SVF、按 Diff 增量裁剪、命中时间预算提前收尾），**必须**显式记录在报告 `metadata` 与结果首屏摘要中，**严禁**伪装为 `formal_qualified` 或 `scan_coverage_complete=true`。
2. **严格配置单一真源**：公共配置仍以 Config v3 及“YAML 所在目录即唯一工程根”为准；自动探测生成的配置仍是合法 v3 文档，用户在 YAML 中显式声明的参数永远优先于自适应推导值。
3. **凭据与权限边界**：LLM API Key 绝不以明文写入业务仓库的 `zscope.yaml`，也绝不引导用户在外部 Coding Agent 聊天框中粘贴明文密钥；外部 Agent 不能越权绕过用户确认自签高权限原语契约，MCP 不提供任意 shell 命令执行入口。
4. **严格模式与盲审隔离不退化**：现有的 `formal` 严格语义门禁，以及只读 MCP 的 `read_only` / `candidate_blind` profile 保持完整独立与向后兼容。

---

## 2. 现状差距盘点（基于现有源码核对）

| 差距维度 | 当前真实实现与源码锚点 | 对傻瓜用户的直接阻塞 | 可直接复用的现有底座 |
|---|---|---|---|
| **1. C/C++ 项目原语强前置门禁** | `require_workflow()` 在 CLI 扫描、Web/MCP 启动与作业服务中被强制调用（`zscope/config/semantics_workflow.py:281-350`、`zscope/config/project_semantics.py:1174-1198`、`zscope/orchestration/jobs/service.py:98-106`、`zscope/orchestration/scan_request.py:63-67`）。即使零自定义原语也要求声明、发现、完成人工审阅；且任意 `.c/.h` 变更会触发 `needs_rediscovery`。 | 新建 C/C++ 工程无法直接开扫，看到 `project_semantics_not_ready` 即卡死。 | 已有零 LLM 的编译器确定性自动推导 `zscope/semantics/automatic.py`（从内置标准根推导透明包装器闭包）与打包目录 `c_linux_catalog.py`。 |
| **2. 零配置起步、全局模型复用与构建接管缺失** | CLI 启动硬依赖已有合法 v3 `zscope.yaml`（`zscope/config/v3.py`）；Web 工程表不存模型配置（`zscope/web/projects.py:127`）；`zscope-init` 只写 `${Z_SCOPE_*}` 占位符且仅查 3 个固定 `compile_commands.json` 路径（`zscope/cli/init.py:49-64`）；多目标配置在组合执行时直接拒绝（`zscope/config/v3.py:566-575`）；`scan.focus` / `project.platform` 为 `DECLARED_ONLY`（`zscope/config/v3.py:695-719`）。 | 每次换项目都要重填模型与环境变量；缺少编译数据库或存在多目标时只能手动折腾。 | 已有 `detect_project_language`、`zscope/cli/doctor.py`、`zscope/config/preparation.py`、`zscope/config/v3_preparation.py` 与原子结构化编辑器 `zscope/config/editor.py`。 |
| **3. 静态保守并发与碎片化自适应** | `ConcurrencyConfig` 默认写死极小常量：`entry_workers=4, validator_workers=2, investigator_workers=1, evidence_completion_workers=2, index_workers=4, llm_max_inflight=4`（`zscope/config/config.py:384-397`）；`LLMClient` 已有 AIMD 但只能从硬上限（默认 4）往下砍、无法向上探顶（`zscope/framework/llm_client.py:884-950`）；硬件探测仅接入 SVF（`zscope/retrieval/indexing_runtime.py:74-180`、`svf_analyzer.py:404-406`）；`Z_SCOPE_SVF_LAZY_BITCODE` 与 `Z_SCOPE_CLANGD_SHARDS` 为默认关闭的隐藏环境变量；`RiskBudgetPlanner` 仅调单函数深度（`zscope/orchestration/budget.py`）；无 WSL `/mnt/*` I/O 规避与候选优先级调度。 | 高配机器与高速 LLM 全部闲置，中大型 C/C++ 工程冷启动和验证等待极长；低内存机器则直接失败而非诚实降级。 | 已有跨 Linux/cgroup v1&v2/Windows 的 `resource_limits()` 与 `admitted_workers()`、已有 `LLMClient` AIMD 框架、已有 `lazy_bitcode` / `clangd_shards` / 阶段耗时统计与 `diff_impact`。 |
| **4. MCP 启动死锁与配置/引导工具空白** | `zscope/mcp/server.py:249-254` 与 `http_server.py:260-265` 启动即调用 `ConfigLoader.load(config_path)`；`default` profile 在构造 `ZScopeMcpProvider` 时同步建 `CodeIndex(wait_for_cpg=True)`（`zscope/mcp/provider.py:114-125`）。MCP 工具面仅有只读 `config.prepare` 与作业控制，无环境体检、配置写入、LLM 探测与原语引导。Windows 客户端连 WSL 需手拼 `wsl.exe` 参数（`docs/guides/mcp-read-only.md:102-111`）。 | 未写好 `zscope.yaml` 时外部 Coding Agent 根本连不上 MCP；即使连上也无法协助完成配置，且冷索引极易导致 MCP 握手超时。 | 已有 `ProjectLibrary` 多工程注册与隔离、`ConfigService`/`editor.py`、`SemanticsService`、`PrimitiveTasks`、`ScanJobService` 与 `http_server.py` + `security.py` loopback 安全边界。 |

---

## 3. 方案 A：Z-SCOPE 内部“零摩擦一键扫描 + 自适应规格引擎”

### 3.1 极简输入层与全局 User Profile

将“用户/机器级信息”与“项目级信息”彻底分离，把每次开扫的用户输入压到最低：

1. **用户级全局配置 `~/.zscope/profile.yaml`（权限 `0600`，不进入业务仓库）**：
   - 存放用户默认 LLM Profile（`base_urls`、`models`、环境变量名或本机凭据引用、已知 `context_window`、上次探针缓存的 `supports_structured_output` 与实测安全并发基线）以及默认时区。
   - 提供 `zscope auth`（或 Web 首屏一次性配置页），配一次即全项目复用；若环境中已存在 `Z_SCOPE_*` / `OPENAI_*` / `DEEPSEEK_*` 等变量，允许交互一键确认复用。
2. **零配置直扫入口 `zscope auto [DIR]`（WebUI 同步提供“选目录 → 一键开扫”）**：
   - 目录中尚无 `zscope.yaml` 时，自动探测语言、构建系统与编译数据库，结合全局 Profile 生成标准 v3 配置并进入扫描（支持 `--dry-run-plan` 仅预览规格与配置草稿）。
   - 面向用户暴露**意图参数**而非底层工程旋钮：
     - `--goal auto|quick|thorough`（默认 `auto`：尽快交付高信噪比结果）；
     - `--scope auto|diff|full`（`auto` 在存在 Git 变更或脏工作区时优先提示/聚焦增量，否则全仓）；
     - `--time-budget <duration>`（如 `10m` / `30m`，自动映射为本轮协作截止时间窗口）。

### 3.2 C/C++ 原语准备双轨化（解除前置死锁）

将 C/C++ 语义就绪策略拆为两条显式轨道：

| 模式 | 适用入口 | 行为与消费范围 | 报告元数据与覆盖声明 |
|---|---|---|---|
| **开箱模式（`builtin_and_auto_only`）** | `zscope auto` 及未显式启用严格门禁的快速扫描 | 直接启用内置 `c_linux_catalog` + 编译器确定性自动推导（`zscope/semantics/automatic.py`，零 LLM、零人工前置审阅）；若已有 `confirmed` 条目则同时复用。 | 显式标注 `semantics_mode: "builtin_and_auto_only"`、`formal_qualified: false`；扫后输出 Top-N 高频未建模疑似自定义分配器/锁接口建议，引导用户按需渐进补齐。 |
| **严格模式（`strict` / `formal`）** | 正式合规/门禁扫描或显式开启严格原语审阅的工程 | 完整保留现有 `require_workflow()` 校验与全部当前性/人工审阅门槛。 | 保持现有 `formal_qualified` 验收口径不变。 |

### 3.3 编译数据库与多目标容错接管

1. **编译数据库广度发现**：将探测从 3 个固定路径扩展为扫描常见构建目录（`build*`, `out*`, `cmake-build-*`, `_build` 等），按有效条目数与最近更新择优。
2. **CMake / Meson 隔离自动导出（可选开关 / 确认）**：缺失 `compile_commands.json` 且检测到 `CMakeLists.txt` 或 `meson.build` 时，在隔离缓存目录（如 `.zscope_build/`）仅执行 configure 导出编译数据库，不污染用户原构建目录；Makefile/Autotools 工程检测 `bear` / `intercept-build` 并给出精确单行命令（在模式 B 下直接交由外部 Coding Agent 执行）。
3. **多目标不直接卡死**：当存在多个 `project.targets` 时，在 `auto` 模式下明确展示所有目标并按“最大源码覆盖 / 主目标”给出默认选择或支持按目标依次执行（而非仅在组合阶段硬报错），并在 `build_coverage` 中准确标注已扫目标与未扫目标。

### 3.4 核心架构：双闭环自适应规格引擎

```mermaid
flowchart TD
    U["用户输入: 目录 + 意图(goal/scope/time_budget)"] --> P["闭环 1: Preflight Profiler (<2s 轻量体检)"]
    P --> P1["宿主机画像: CPU/cgroup/可用RAM/WSL挂载检测"]
    P --> P2["项目画像: 语言/TU数/LOC/热缓存命中/Git Diff"]
    P --> P3["工具链画像: batch indexer/clangd/SVF/Joern"]
    P --> P4["LLM 探针: 连通性/TTFT/structured_output/context_window"]
    P1 & P2 & P3 & P4 --> PLAN["AdaptiveSpecPlanner"]
    PLAN --> SPEC["EffectiveExecutionSpec (写入报告 metadata.adaptive_spec)"]
    SPEC --> RUN["闭环 2: 运行时动态调速扫描"]
    RUN --> R1["LLM 双向慢启动探顶 AIMD + 延迟加权多端点分流"]
    RUN --> R2["本地子进程内存背压 (低水位暂停派发防 OOM)"]
    RUN --> R3["高危/强证据优先验证队列 + 流式进度与渐进结果"]
```

#### 闭环 1：启动前 `<2s` 体检与规格规划（`AdaptiveSpecPlanner`）

基于 4 维体检结果动态生成 `EffectiveExecutionSpec`（用户 YAML 中显式填写的字段永远锁定不被覆盖）：

1. **本地索引与分析并发自动拉满（防 OOM）**：
   - 统一复用 `indexing_runtime.resource_limits()` 替换静态默认值 `4/2/1/2`：
     - `index_workers = min(cpu_cores, max(2, int(avail_mem_gb / 1.5)), max(1, tu_count))`；
     - 检测到 `zscope-clang-indexer` 可用时强制选择 `batch` 前端；仅当回退 LSP 且大项目时自动开启 `clangd_shards = min(4, max(1, cpu_cores // 4))`。
   - **WSL `/mnt/*` I/O 加速**：检测到工程位于 WSL 跨 Windows 挂载路径（`/mnt/[a-z]/...`）时，给出明确提示并支持将高频读写的 SQLite 热库与中间索引暂存于 Linux 本机缓存目录（如 `~/.cache/zscope/<project_hash>`），消除跨文件系统 5~10 倍 I/O 放大。
2. **项目规模与硬件驱动后端及 SVF 策略**：
   - **小项目**（如 `TU <= 150`、工具齐全、可用内存 `>= 12 GiB`）：直接走 `unified` 全量，快且完整。
   - **中大项目**（`TU > 150`）：自动产品化并启用 `scope-first` 惰性位码编译（现隐藏变量 `Z_SCOPE_SVF_LAZY_BITCODE`）+ `svf_scope: entry`，只编译入口可达子集；单进程 `svf_heap_limit_mb` 按可用内存自适应封顶（例如 `min(8192, int(avail_mem_mb * 0.55))`），`svf_workers` 经 `admitted_workers` 放行。
   - **资源/工具受限**（缺 SVF 工具链或可用内存 `< 8 GiB`）：在 `auto` 模式下自动降级为 `clang` 后端（跳过 SVF），并写入 `adaptive_spec.degradations = ["svf_skipped: ..."]` 与报告首屏提示。
3. **LLM Worker 池解耦 + 模型能力自动探测**：
   - 启动前发送 1 次极小探针（或读取近期缓存），实测连通性、首 token 延迟（TTFT）以及是否支持 `response_format`；支持则自动打开 `supports_structured_output=true`，显著降低 JSON 校验失败重试耗时。
   - Worker 池（`entry_workers` / `validator_workers` / `evidence_completion_workers` / `hierarchical_workers`）不再写死为 `2~4`，而是按 `min(24, max(8, endpoint_count * 8))` 放宽为“虚拟并发容量”，真实在途请求数交由闭环 2 的动态拥塞窗口精细控制。
4. **范围与低价值开销按时间目标裁剪**：
   - 存在热缓存时自动走增量复用；命中 `--time-budget` 紧张或 `quick` 目标时，可对 `llm_decision_explanation` 采取“仅对 confirmed / high-severity 生成中文解释，低优先级按需延迟”，减少非核心验证往返。

#### 闭环 2：运行时动态调速器（Runtime Auto-Tuner）

1. **LLM 双向 AIMD（慢启动探顶 + 拥塞回退）**：
   - 升级 `zscope/framework/llm_client.py` 现有单向 AIMD：当用户未显式配置硬并发上限时，从温和初值（如 `4`）起步，允许向上探测至动态上限（如每端点 `16`，全局 `32`）：
     - **慢启动爬升**：连续 N 次成功且 P90 延迟未超过基线 `2.5×` 时，逐步抬升并发（`4 → 6 → 8 → 12 → 16`），自动吃满高速模型或本地 vLLM 吞吐；
     - **拥塞快速回退**：遇到 HTTP 429/503、连接超时或延迟陡增，立刻乘性减半（`×0.5`）并记录软天花板，随后转入温和加性探测（每 20 次成功 `+1`）；
     - **多端点加权分流**：按「EWMA 响应速率 × 剩余并发额度」动态派发，避免慢端点拖垮整批扫描。
2. **宿主机内存背压**：编译/索引/SVF 阶段按周期采样可用内存；若剩余内存跌破安全水位（如 `15%`），暂停派发新子进程直至水位恢复，避免触发 Linux OOM Killer 导致整轮失败。
3. **候选优先级队列与渐进出结果**：Validator 队列按 `严重度 × 确定性证据强度 × 是否命中 Diff` 排序，让最可能为真且影响最大的缺陷最先完成验证并持续更新进度/结果视图；即使中途因时间预算或用户取消提前结束，核心价值已先行交付。

---

## 4. 方案 B：外部 Coding Agent（Claude Code / Codex / OpenCode）协助接入方案

### 4.1 为什么“聪明 Coding Agent + 专业 Z-SCOPE”是最佳分工

傻瓜用户日常已经在 Claude Code / Codex / OpenCode 中写代码。把 Z-SCOPE 接入这些 Agent 后，能形成单靠静态分析器自己极难完成的端到端闭环：

| 阶段 | Coding Agent 负责（最擅长上下文与杂活） | Z-SCOPE 负责（最擅长确定性事实与深度验证） |
|---|---|---|
| **环境与构建** | 阅读 `README` / `Makefile` / CI 配置，用自身 Shell 工具帮用户编出 `compile_commands.json`，识别第三方目录加入 `exclude_paths` | 检测语言/工具链/硬件，严格校验编译数据库有效性与覆盖情况 |
| **配置引导** | 将 Z-SCOPE 机器诊断翻译成人话，合并为最少 1 轮自然语言确认，绝不让用户手写 YAML | 复用正式 v3 parser 结构化写入并原子保存，探测 LLM 能力与计算自适应规格 |
| **原语与业务假设** | 阅读疑似项目原语实现源码，向用户通俗解释并征求确认 | 提取精确 BuildContext/USR/CFG 证据，执行严格 schema 校验与持久化 |
| **扫描执行** | 发起异步后台任务，适时回报进度，不在对话里长时间干等 | 独立 detached owner 进程执行持久扫描，不受 Agent 对话中断影响 |
| **结果与修复闭环** | 浓缩高危结论、解释代码根因、直接编写修复补丁 | 提供精确结构化证据与增量复扫验证修复是否闭合 |

### 4.2 打破 MCP 启动死锁：无配置 Assistant 模式与本地统一守护

针对当前 MCP 必须绑定已有 `zscope.yaml` 且启动即同步建 `CodeIndex` 的死锁，设计新的接入形态：

1. **无配置可秒启的 `assistant` MCP 模式**：
   - 新增 `--mode assistant`（或独立命令 `zscope-mcp`），**启动不要求 `--config`、不加载 `CodeIndex`、不执行冷索引**，握手耗时 `< 200ms`，彻底解决外部客户端启动超时问题。
   - 复用 Web 侧现有 `ProjectLibrary`（`zscope/web/projects.py`）的工程登记与符号链接安全校验，各工具显式接收 `project_dir`（或在会话内绑定工作区），实现“一套全局 MCP 服务所有工程”。
   - 保留现有 `read_only` / `candidate_blind` 单工程严格 profile，互不干扰。
2. **统一本机守护 `zscope serve`（彻底解决 Windows ↔ WSL 接入痛点）**：
   - 在 Linux/WSL 启动一个轻量本地服务，同时提供 WebUI（如 `:8000`）和 MCP Streamable HTTP 端点（如 `http://127.0.0.1:8765/mcp`，复用 `zscope/mcp/http_server.py` 与 `security.py` 的 loopback 安全策略）。
   - 依托 WSL2 的 localhost 自动端口转发，Windows 宿主机的 Claude Code / Codex / OpenCode **只需配置一个本地 URL** 即可直连 WSL 中的 Linux Z-SCOPE，彻底消灭手工拼接 `wsl.exe -d ... --cd /mnt/c/...` 的脆弱配置。
   - 同时保留无配置 stdio 传输，供纯 Linux 终端用户按需拉起。

### 4.3 面向 Coding Agent 的粗粒度 MCP 工具面

为避免外部 Agent 在细碎底层接口间反复试错，提供 5 组面向任务的高内聚工具，所有响应均携带结构化 **`blockers`** 与 **`next_actions`** 状态指引：

| 分组 | 工具名 | 直接复用的现有核心模块 | 核心作用 |
|---|---|---|---|
| **1. 体检与摸底** | `zscope.onboard.inspect(project_dir)` | `detect_project_language`、`doctor`、`v3_preparation`、`resource_limits` | 一次返回语言、现有配置状态、`compile_commands.json` 状态、构建系统类型、工具链缺口、硬件资源、全局 LLM 就绪状态、阻塞项与推荐下一步。 |
| **2. 配置与探针** | `zscope.config.apply(project_dir, patch)`<br>`zscope.config.probe_llm(project_dir)` | `cli/init.py`、`config/editor.py`、`v3.py`、`LLMClient` | Agent 传结构化 JSON，后端用正式 v3 parser 校验并原子落盘；`probe_llm` 测连通性、延迟与 `supports_structured_output`，返回脱敏能力报告。 |
| **3. 规格预演** | `zscope.scan.plan(project_dir, goal?, scope?, time_budget?)` | `AdaptiveSpecPlanner`、`v3_preparation` | 在真正开扫前展示自适应算出的规格（后端、并发、语义模式、范围、是否存在降级），供 Agent 转述给用户确认。 |
| **4. 持久扫描运维** | `zscope.scan.run` / `status` / `events` / `result` / `cancel` / `resume`（增强） | `mcp/jobs_adapter.py`、`ScanJobService`、`job_result_projection.py` | 扩展支持 `project_dir`、`goal`、`diff_base`、`time_budget`；`run` 立即返回 `job_id` + WebUI 进度链接，后台持久运行；`result` 返回轻量高危排序结果与覆盖声明。 |
| **5. 原语辅助（可选进阶）** | `zscope.semantics.status(project_dir)`<br>`zscope.semantics.discover(project_dir)`<br>`zscope.semantics.submit_review(project_dir, decisions)` | `web/semantics_service.py`、`orchestration/primitive_tasks.py` | 仅在用户需要更高深度或严格模式时调用；Agent 可触发原语发现、读取待审候选及源码证据，经用户口头确认后提交审阅结果。 |

### 4.4 配套标准 Skill 与一键接入器（MCP + Skill/CLI 双轨）

- **跨 Agent 通用引导 Skill（`zscope-assistant/SKILL.md` + MCP Prompt `zscope.guided_scan`）**：
  固化 5 步傻瓜引导 SOP：
  1. **先体检再开口**：调用 `zscope.onboard.inspect`，能从仓库自动获取的信息绝不询问用户；
  2. **构建脏活 Agent 先扛**：C/C++ 缺 `compile_commands.json` 时，Agent 先阅读构建脚本并用自身 Shell 生成编译数据库，失败再向用户求助；
  3. **极简合并提问**：仅针对无法自动推导的必填项（如全局 LLM 未就绪、多目标取舍、全仓 vs Diff）合并提问一次；
  4. **规格透明 + 异步开扫**：调用 `zscope.scan.plan` 简述方案 → `zscope.scan.run` 后台启动，立即给出 WebUI 链接与追踪方式；
  5. **结论转译 + 修复复验**：任务结束后拉取 `zscope.jobs.result`，按严重度讲清根因并询问是否直接修复并增量复扫。
- **CLI 结构化镜像 + 一键注册**：
  - 上述核心服务同时通过 `zscope auto --inspect --json` / `--plan --json` 暴露，即使部分 Agent 未配 MCP 也能通过 Skill + CLI 顺畅驱动；
  - 提供 `zscope agent setup [claude-code|codex|opencode|all]` 自动探测本机客户端、生成配置预览并在用户确认后写入 MCP 端点与 Skill。
- **硬安全约束**：
  - **防 API Key 泄露到聊天上下文**：`zscope.config.apply` 严格拒绝接收疑似明文 API Key（只接受 `${ENV_VAR}` 或复用全局 `~/.zscope/profile.yaml`）。若全局未配置，Agent 引导用户在终端运行 `zscope auth` 或在本地 WebUI 填一次。
  - **防越权确认**：`submit_review` 必须附带用户确认声明及审阅版本冲突校验（复用 `row_version` / `evidence_version`），不能在无用户交互下自动批准高权限契约。

---

## 5. 分阶段落地路线与模块复用

| 阶段 | 核心交付 | 预期用户体感提升 | 主要改动与复用落点 |
|---|---|---|---|
| **Phase 1：破冰开箱（零配置能跑起来）** | 1. 全局 `~/.zscope/profile.yaml` 与 `zscope auth`<br>2. `zscope auto [DIR]` 一键入口<br>3. C/C++ `builtin_and_auto_only` 开箱语义模式 + 报告诚实标注<br>4. `compile_commands.json` 广度发现与 CMake/Meson 隔离导出 | 新项目从“30 分钟读文档填表踩坑”降到“1 条命令 10 秒内开始扫描”。 | `zscope/config/{v3,semantics_workflow,project_semantics,preparation}.py`、`zscope/cli/{cli,init}.py`、复用 `semantics/automatic.py` |
| **Phase 2：自适应极速引擎** | 1. `AdaptiveSpecPlanner`（4 维 Preflight 体检 → 并发/后端/SVF 惰性位码/低内存降级/WSL 缓存策略）<br>2. `LLMClient` 双向慢启动探顶 AIMD + 多端点延迟加权<br>3. 本地内存背压 + Validator 高危优先队列 | 同样硬件与 LLM 条件下扫描速度显著提升；中大型项目不再被保守并发或全量 SVF 卡死，也不易 OOM/429。 | 新增 `zscope/orchestration/adaptive_spec.py`；扩展 `retrieval/indexing_runtime.py`、`framework/llm_client.py`、`retrieval/svf_analyzer.py`、Validator 队列调度 |
| **Phase 3：外部 Coding Agent 生态接入** | 1. 无配置 `assistant` MCP 模式（秒启、多工程、懒加载）<br>2. 补齐 `onboard.inspect` / `config.apply` / `config.probe_llm` / `scan.plan` / `semantics.*` 工具<br>3. 本地统一守护 `zscope serve`（WebUI + `/mcp` HTTP）<br>4. 跨 Agent `SKILL.md` + `zscope agent setup` | 开发者无需离开 Claude Code / Codex / OpenCode，用自然语言即可完成构建准备、配置、扫描、解读与修 Bug 闭环。 | `zscope/mcp/{server,provider,http_server,jobs_adapter}.py`、`zscope/web/{server,projects,semantics_service}.py`、新增共享 `OnboardingService` 与引导 Skill |

---

## 6. 待与 Astra 重点评审与拍板的开放问题（Open Questions）

为了在进入正式实施前消除架构分歧与不变量冲突，建议重点讨论以下 7 个决策点：

1. **Q1（C/C++ 开箱语义模式的适用范围与门禁边界）**
   - `builtin_and_auto_only` 是否应同时允许 `fast` 与 `balanced` 开箱直跑（而将 `formal` / `deep` 保留为严格人工审阅门禁），还是仅在显式 `zscope auto` / `semantics_mode: auto` 时放行？
   - 如何确保该模式与现有 `test_semantics_workflow.py` / `test_project_semantics.py` 的既有严格契约测试零冲突？
2. **Q2（全局 `~/.zscope/profile.yaml` 与 Config v3 单一真相源的关系）**
   - 当工程目录尚无 `zscope.yaml` 或 `zscope.yaml` 未显式写 `llms.default` 时，更推荐哪种语义：
     - **选项 A（显式落盘）**：`zscope auto` / `config.apply` 生成标准 v3 YAML，其中凭据仍写 `${VAR}` 或显式引用用户级 profile 名称；
     - **选项 B（运行期继承）**：允许 v3 省略 `llms` 段并回退 `~/.zscope/profile.yaml`（需评估对配置指纹、多机迁移与可复现性的影响）。
3. **Q3（CMake/Meson 自动 configure 与多目标处理的副作用边界）**
   - `zscope auto` 缺失 `compile_commands.json` 时，自动在 `.zscope_build` 执行 `cmake` configure 是否属于可接受的只读外扩行为，还是应默认要求用户确认一次（或在模式 B 中完全交给外部 Coding Agent 的 Shell 工具）？
   - 多目标在 Auto 模式下是优先支持“自动选定主目标”，还是同步打通 `project.targets` 的多目标顺序作业编排？
4. **Q4（LLM 双向 AIMD 探顶的保守边界与持久化）**
   - 在未知下游 API 账户 RPM/TPM 配额的情况下，自动慢启动探顶（如 `4 → 16/32`）是否存在把小额账户快速打进长冷却期的风险？
   - 是否需要按 `(base_url_hash, model)` 在 `~/.cache/zscope/llm_profiles.json` 记忆上次实测稳定并发水位，避免每次扫描都重新触发 429？
5. **Q5（WSL `/mnt/*` 热缓存重定向与现有路径锚定不变量）**
   - 现有多处模块（只读 MCP、Web 离线报告、断点续扫、活动锁）默认状态目录位于 `<yaml_dir>/.zscope_knowledge` 与 `<yaml_dir>/.zscope_snapshots`。
   - 对 `/mnt/*` 路径将热 SQLite 重定向到 Linux `~/.cache/zscope/` 时，如何保持单工程锁（`activity.lock`）、只读 MCP 查找和断点恢复的一致性？还是优先只把临时索引/位码构建中间产物放 Linux 本地盘？
6. **Q6（外部 Coding Agent 接入的主推传输形态）**
   - 对 Windows 宿主机 Agent + WSL Linux Z-SCOPE 场景，优先主推「本地 `zscope serve` 提供 `127.0.0.1` Streamable HTTP `/mcp` + WebUI」，还是主推「无配置 stdio + 自动生成 `wsl.exe` 包装脚本」？两者共享同一服务层时的维护成本如何权衡？
7. **Q7（外部 Agent 协助原语审阅的人工授权级别）**
   - 当用户通过自然语言在 Claude Code / Codex 中口头确认原语后，MCP `zscope.semantics.submit_review` 写入 `confirmed` 并记录 `reviewed_by: "human_via_agent"` 是否满足项目原语的人工权威要求？还是应限制 MCP 仅能写入 `draft / recommended` 建议，最终仍要求用户在 WebUI 或 CLI 点一次确认？
