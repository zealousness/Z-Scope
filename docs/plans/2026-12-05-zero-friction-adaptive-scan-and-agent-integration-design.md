# Z-SCOPE Windows Coding Agent 副驾驶与自适应极速扫描方案（定稿 v4）

> **文档状态**：结合项目负责人确认与 `gpt-6.2-astra` 源码级评审后的最终收敛方案（v4），作为后续分批实施的统一基线。本文中的新命令、配置扩展、自适应引擎与 MCP 工具均为待实施规划目标，不代表当前已交付接口。
> **核心方向确认**：
> 1. **主路线聚焦方案 B**：远端 Linux 服务器运行无配置 `zscope serve`（WebUI + 多工程 HTTP `/mcp`），由用户 **Windows 本机 Coding Agent（Claude Code / Codex / OpenCode 等）担任副驾驶**，全程帮非专家用户完成配置、追问缺项、原语发现确认、SVF/LLVM 排错与扫描启动/预约；
> 2. **保留原语发现交互闭环（不引入 `project.semantics_mode: auto` 静默跳过）**：未完成原语发现的 C/C++ 工程，由 Coding Agent 在对话中主动询问用户是否执行原语发现，并在对话内直接完成发现与确认（复用现有 `SemanticsService`），用户明确选择跳过时才以显式声明放行；
> 3. **自适应极速引擎作为后台执行底座**：自动算好本地并发、SVF 策略与 LLM 双向探速，让 Coding Agent 启动或预约的扫描默认跑得又快又稳。

---

## 0. 核心决策拍板表

| 决策项 | 最终结论 | 依据与影响 |
|---|---|---|
| **D1 · 产品主形态** | **聚焦方案 B（Linux `zscope serve` + Windows 本机 Coding Agent 副驾驶）**；不做独立 `zscope auto` 新命令行向导，集中精力把 MCP + Skill + 后台自适应提速引擎做透。 | 贴合“Linux 服务器跑分析 + Windows 研发机用 Coding Agent”的真实场景，零重复维护两套交互向导。 |
| **D2 · C/C++ 项目原语闭环** | **不新增 `project.semantics_mode: auto` 静默放行**。若项目未完成原语发现，Coding Agent 主动提示：*“是否执行原语发现？如果项目内有较多自定义资源申请、加解锁接口/宏，建议执行并确认一遍”*；用户同意后直接在对话内复用 `SemanticsService` 完成发现与确认；用户明确拒绝/跳过时，显式写入 `declaration: "builtin_only_skipped"` 放行（仅用内置目录 + `automatic.py` 自动推导，报告如实标注）。 | 既不牺牲自定义内存池/锁的检出率，也不破坏现有 `zscope.yaml` schema 和 `strict` 测试，且同一工程状态在 CLI / Web / MCP / 定时计划下行为完全一致。 |
| **D3 · 编译参数适配与缓存** | 在 `compile_commands_prepare.py` 上游新增 `indexing.compile_flags`（`strip_flags` / `strip_flag_pairs` / `replace_flags` / `extra_flags`）：从原始备份派生，先展开 `@rsp`，区分直接参数与 `-Xclang`/`-Wp,` 转发参数并在精确选项位匹配完整 token；规则摘要入准备收据，单 TU bitcode 按实际生效参数增量复用。 | 纠正单/双 token 边界（如 `-mpreferred-stack-boundary=4` 属单 token `strip_flags`），改一条局部规则仅重编受影响少数 TU，无需改动 C++ LibTooling 二进制。 |
| **D4 · SVF 强符号重复定义** | 优先按真实构建目标各自分析（如 `server` 与 `admin_cli` 各有 `main()` 各自成组，不粗暴丢弃）；**显式单列工作包打通 `zscope-link-record` 链接记录 → `build_llvm.py` SVF 分组消费**；缺乏真实链接依据时，首屏展示冲突目标与覆盖变化请用户二选一。 | 补齐当前 `link_record` 未接入 `build_llvm.py` 的真实缺口，解决多可执行体冲突核心痛点。 |
| **D5 · 两级预检与预约体验** | **Level 1 秒级快检**（参数 `/dev/null` 探针与代表性源文件真实头文件可达分开展示，并作为原语发现前置保障）+ **Level 2 后台深检**（快检过即可提交立即扫描或定时预约，状态显示「深检中 / 已就绪 / 需要处理」，深检 bitcode/链接产物缓存直接给正式扫描复用）。 | 配置期不卡死用户等待全量编译，又能在预约开扫前提前暴露并修掉 SVF 编译/链接故障；选 `clang` 后端直接跳过 SVF 深检。 |
| **D6 · 自适应提速底座** | 本地并发统一走 `admitted_workers()`（不写死下限防低内存 OOM）；`150 TU` / `8 GiB` 先作可配置实验点以实测数据校准；LLM 在现有 AIMD 恢复逻辑上补慢启动探顶，并按 `(endpoint, model, quota_identity)` 带 TTL 缓存稳定并发仅作起步值。 | 让 Coding Agent 启动的扫描在任意规格 Linux 机器和模型端点下都自动跑在最优速度。 |
| **D7 · 无配置服务启动** | `zscope serve` 启动仅提供 WebUI、MCP 握手与工程浏览（`<200ms` 为本机冷启动到可握手目标），选定工程后按 `project_id` 懒加载服务，直接复用 `ProjectLibrary`；保留 `--mcp-stdio --config` 原入口；部署沿用现有 Linux portable 包。 | 打破“没配好 YAML 启不了 MCP”和冷索引导致握手超时的双重死锁。 |

---

## 1. 典型用户剧本与端到端 6 步闭环

### 1.1 典型剧本

1. 用户在 **Linux 服务器**运行一条 `zscope serve`（同时托管 WebUI 与 HTTP `/mcp`），终端输出 Windows 侧可直接粘贴的连接地址与配置片段。
2. 用户在 **Windows 本机**打开 Coding Agent（Claude Code / Codex / OpenCode），把杂乱信息**一股脑丢给它**：
   - 本地 `zscope.local.env` 或多组模型 `base_url`、`api_key`、模型 ID；
   - Linux 服务器上要扫的项目名或大概路径；
   - 项目对外头文件规律（如 `include/pub_*.h`、`api/*_export.h`）；
   - 项目平时的编译方式（如 CMake 参数、`make`、`./build.sh`）；
   - 定制扫描要求（如档位 `fast`/`balanced`/`deep`、今晚几点启动、每日时间窗）。
3. **Windows Coding Agent 副驾驶**全程通过 MCP 与用户对话闭环：定位项目 → 写入模型配置并测通 → 核验头文件规律 → 主动追问缺失项 → 补齐编译库并过 Level 1 快检 → **引导用户在对话中完成原语发现与确认（或显式跳过）** → 预演规格并立即开扫或挂定时预约 → 盯梢 Level 2 SVF/LLVM 深检并主动修复编译选项/重复定义错误 → 扫完汇总高危漏洞并协助修复。

### 1.2 端到端流程图

```mermaid
flowchart TD
    S0["用户一股脑投喂: local.env/模型 + 项目路径 + 头文件规律 + 编译方式 + 档位/启动时间"] --> S1
    S1["步骤 1: 远端项目定位与体检<br/>projects.browse + onboard.inspect"] --> S2
    S2["步骤 2: 模型/env 落盘与测活<br/>llm.configure + config.probe_llm"] --> S3
    S3["步骤 3: 头文件规律实测 + 基础配置写入 + 缺项追问<br/>entries.preview_patterns + config.apply"]
    S3 -->|"缺项/歧义(路径/时区/模型不通/头文件命中0)"| ASK1["Agent 用大白话主动追问用户"] --> S3
    S3 -->|"基础配置就绪"| S4
    S4["步骤 4: 编译库就绪 + Level 1 秒级快检<br/>参数(/dev/null) 与 代表性源文件头文件可达 分开验证"]
    S4 -->|"缺 compile_commands.json"| B1["build.run_compile_db 按用户编译方式生成并监控日志"] --> S4
    S4 -->|"快检报错(坏选项/缺头文件)"| B2["配 indexing.compile_flags / 补依赖 -> 重跑快检"] --> S4
    S4 -->|"Level 1 快检通过"| S5
    S5{"步骤 5: 检查 C/C++ 项目原语状态<br/>semantics.status"}
    S5 -->|"已就绪 或 Java"| S6
    S5 -->|"未完成发现/审阅"| ASK_P["Agent 询问: 是否执行原语发现?<br/>(若项目有较多自定义资源申请/加解锁接口或宏建议执行并确认)"]
    ASK_P -->|"用户选「是」"| P1["可选登记已知核心原语 -> semantics.discover 后台运行<br/>-> Agent 读取待审条目与源码, 用大白话分组汇总给用户<br/>-> 对话确认 -> semantics.review + complete"] --> S6
    ASK_P -->|"用户选「否/跳过」"| P2["semantics.skip 显式登记 builtin_only_skipped<br/>(仅用内置目录 + automatic.py 自动推导, 报告如实标注)"] --> S6
    S6["步骤 6: 自适应规格预演 & 立即开扫 / 定时预约<br/>scan.plan -> scan.run 或 schedules.create<br/>(unified 后端同步启动 Level 2 后台深检)"]
    S6 --> D1{"Level 2 后台深检 (仅 unified):<br/>深检中 / 已就绪 / 需要处理"}
    D1 -->|"不支持编译选项(failed_tus)"| H1["Agent 读 diagnostics -> 配 indexing.compile_flags / exclude_paths -> 增量重验"] --> D1
    D1 -->|"强符号重复定义(duplicate_symbols)"| H2["优先按真实链接目标拆 SVF 组 (link_record -> build_llvm);<br/>无链接记录时展示冲突目标请用户选"] --> D1
    D1 -->|"SVF 内存超限"| H3["切 entry + lazy_bitcode / 拆池 / 询问是否切 clang"] --> D1
    D1 -->|"已就绪 (bitcode/链接产物缓存复用)"| S7["正式执行 / 到点复核输入启动 -> 监控进度 -> jobs.result 汇报与协助修复"]
```

---

## 2. 核心子系统详细设计

### 2.1 对话式项目原语发现与确认闭环（直接复用 `SemanticsService`）

现有 [semantics_service.py](../../zscope/web/semantics_service.py) 与 [primitive_tasks.py](../../zscope/orchestration/primitive_tasks.py) 已经完整实现了后端原语发现、符号检索、分页条目查询、源码与证据读取、批量审阅与审阅完结；本方案只需将其透出为 MCP 工具并增加显式跳过选项，即可在 Windows Coding Agent 对话框内完成全流程：

1. **触发时机**：放在 **步骤 4（Level 1 快检通过）之后、步骤 6（启动/预约扫描）之前**——确保 Clang native 索引器与 `compile_commands.json` 已先验通，原语发现不会因缺编译库或坏 GCC 参数中途崩溃。
2. **对话引导脚本**：
   - Agent 调 `zscope.semantics.status(project_id)` 发现 `stage` 非就绪（`missing` / `undeclared` / `needs_discovery` / `needs_rediscovery` / `needs_review`）时，主动用固定清晰的提示语询问用户：
     > **“该项目尚未完成原语发现。如果项目内有较多自定义资源申请/释放、加解锁接口或宏，建议执行原语发现并在对话中确认一遍（能明显提升内存泄漏、UAF、锁配对等问题的检出率）。是否现在执行原语发现？”**
3. **路径 A：用户同意执行原语发现与确认**
   - Agent 顺带问一句：“有没有几个最核心的底层自定义分配/加解锁函数名可以先告诉我？（没有也可以直接自动发现）”
     - 若用户提供了函数名：Agent 调 `zscope.semantics.run_task(mode="inventory")` → `zscope.semantics.search_symbols(q=...)` 找到精确 USR/BuildContext → `zscope.semantics.declare_primitive(...)` 登记；
     - 若用户没提供：Agent 调 `zscope.semantics.declare_none(...)`（表示无额外人工种子，直接基于内置标准根发现包装器与宏）。
   - Agent 调 `zscope.semantics.run_task(mode="discovery")` 启动后台发现，并通过 `zscope.semantics.task_status` 跟踪进度直到完成。
   - 发现完成后，Agent 分批调用 `zscope.semantics.entries(state="todo")` 与 `zscope.semantics.entry_detail(collection, id)` 读取候选契约与真实源码片段，**把晦涩的 JSON/YAML 契约按领域（内存分配释放、文件/FD、加解锁、封装宏、分发器）翻译成人话清单展示给用户**（含函数名、文件路径、识别作用、配对关系与一句话源码依据），供用户在对话中一次性或分批拍板（例如“1~4 确认，5 不是释放拒掉，6 的配对不对”）。
   - Agent 按用户回复调用 `zscope.semantics.review(items=[...])`（携带 `version` / `row_version` / `evidence_version`）并调用 `zscope.semantics.complete(...)` 完成正式审阅，项目进入 `stage="ready"`。
4. **路径 B：用户明确选择跳过原语发现**
   - Agent 调用 `zscope.semantics.skip(project_id, reason="user_declined_discovery")`，在 `zscope.semantics.yaml` 的 `discovery_receipt` 中显式写入 `declaration: "builtin_only_skipped"`（仅在用户显式表态时写入，**新建空文件默认仍是 `undeclared`**）。
   - 共享服务 `workflow_status()` / `require_workflow()`（被 `ScanJobService`、`ScanScheduleService`、`ScanSessionRunner._run_locked` 统一消费）识别该显式声明后返回 `stage="ready_builtin_only"` 并放行扫描，运行时使用内置 `c_linux_catalog` + `zscope/semantics/automatic.py` 确定性包装推导；报告 `metadata` 如实记录 `semantics_mode: "builtin_only_skipped"`、`formal_qualified: false`。后续用户随时可让 Agent 重新补做原语发现。

### 2.2 无配置 `zscope serve`、远端配置与 env 持久化

- **无配置懒启动**：`zscope serve` 启动仅暴露 WebUI、MCP 握手与 `projects.list`/`browse`（`<200ms` 本机冷启动到可握手），复用 `ProjectLibrary`（[projects.py](../../zscope/web/projects.py)）的 `project_id` 绑定与延后创建索引工厂；选定工程后才按操作实例化配置、原语、预检、作业或定时服务。保留 `--mcp-stdio --config` 兼容旧调用方。
- **Linux 侧模型与 env 自动加载**：`zscope.llm.configure` 将用户丢给 Coding Agent 的 `zscope.local.env` / 多套 `(base_urls, models, api_key, ...)` 写入 Linux 用户侧 env 文件（如 `~/.zscope/envs/<project_id>.env`，不污染业务仓库 git 跟踪文件），并在 `<project>/zscope.yaml` 写标准 `${VAR}` 引用；`ConfigLoader`、detached owner 与 `schedule_runner` 自动加载对应 env 文件（显式进程环境变量优先），再由 `zscope.config.probe_llm` 3 秒测活（连通性、模型名、TTFT、`supports_structured_output`）。
- **对外头文件规律实测与定时调度接入**：
  - `zscope.entries.preview_patterns` 在 Linux 真实工程上实测 `entry_discovery.interface_files`（POSIX `/` glob）命中数与样例路径，命中 0 个或误中第三方库立即纠偏或反问用户；
  - `zscope.schedules.create / list / cancel` 直接适配现有 `ScanScheduleService`（[schedules.py](../../zscope/orchestration/jobs/schedules.py)），支持指定启动时间、总截止时间与跨午夜每日窗口。

### 2.3 编译数据库、两级预检与 SVF/LLVM 故障自愈闭环

1. **项目级编译参数适配 `indexing.compile_flags`（统一在 `compile_commands_prepare.py` 生效）**：
   ```yaml
   indexing:
     compile_flags:
       strip_flags: ["-fstack-usage", "-mpreferred-stack-boundary=4"] # 完整单 token（含 =value）
       strip_flag_pairs: ["--param", "-auxbase-strip"]                # 仅用于“选项 + 独立值”双 token
       replace_flags:
         "-march=native": "-march=x86-64"
       extra_flags: ["-DZSCOPE_ANALYSIS=1"]
   ```
   - 从 `.zscope-compile-commands/original/` 原始备份派生 → 先展开 `@rsp` → 区分直接参数与 `-Xclang`/`-Wp,`/`-Xassembler`/`-Xlinker` 转发参数 → 在精确选项位匹配完整 token，Clang batch / clangd / bitcode 三条后端共享同一生效命令，无需改动 C++ LibTooling 二进制；
   - 规则摘要写入 `PreparationReceipt` 签名，单 TU bitcode 继续按 `(有效参数, 源码摘要, 头文件依赖, 工具身份)` 复用，改一条局部规则仅重编命中的少数 TU。
2. **SVF 强符号重复定义：打通 `zscope-link-record` → `build_llvm.py` 真实分组**：
   - 明确补齐接线：`build_llvm.py` 读取 `link_targets` 真实链接记录，把不同可执行体/库的成员自动分入各自独立的 SVF 链接组（如 `server` 与 `admin_cli` 各自分析，不粗暴丢弃其一）；
   - `zscope.build.diagnostics` 首屏直接输出：冲突符号、各冲突源文件与 BuildContext、所属目标与归属依据、以及拆分/排除后的覆盖变化；有唯一真实链接归属（如 CMake `link.txt` 经 `zscope.build.record_links`）自动分组，仅有目录名或 `mock` 字样时展示实际目标请用户拍板。
3. **两级预检 + 不阻塞预约**：
   - **Level 1 秒级快检**：复用 `compile_preflight.py`（`/dev/null` 参数探针）+ 代表性源文件真实头文件预处理检查，**分开展示「参数通过」与「项目头文件可达」**；缺失 `compile_commands.json` 时由 `zscope.build.run_compile_db` 按用户提供的编译方式生成并流式监控日志；
   - **Level 2 后台深检**：Level 1 通过且原语阶段处理完毕后，即可立刻提交扫描或定时预约，状态显示 **「深检中 / 已就绪 / 需要处理」**；Linux 后台按本次目标与范围真实编译 bitcode 并执行 `llvm-link`，产物缓存直接留给正式扫描复用；到点启动复核输入只重验变化部分；选 `clang` 后端直接跳过 SVF 深检。

### 2.4 后台自适应极速执行底座

1. **硬件并发与 SVF 策略（`AdaptiveSpecPlanner`）**：
   - 全部本地并发统一经 `indexing_runtime.admitted_workers()`（[indexing_runtime.py](../../zscope/retrieval/indexing_runtime.py)）按 cgroup/可用内存/单任务预留计算，避免低内存机器强开多并发 OOM；
   - 优先 `batch` 前端；`150 TU`（切 `scope-first` 惰性位码编译 + `svf_scope: entry`）与 `8 GiB`（低内存自动退化 `clang` 并显式标注 `svf_skipped`）先作为可配置实验基线，按实测的首条结果耗时、总耗时、峰值内存与覆盖度校准；
   - 报告写入 `metadata.adaptive_spec`，用户 YAML 显式字段永远优先。
2. **LLM 双向 AIMD + 高危优先队列 + 内存背压**：
   - 在 [llm_client.py](../../zscope/framework/llm_client.py) 现有“过载减半、连续成功 20 次 +1”恢复逻辑上补齐**自动起步与慢启动探顶**（P90 延迟未恶化时阶梯爬升）；按 `(endpoint, model, quota_identity)` 带 TTL 缓存上次稳定并发仅用于决定起步速度，严格遵守用户显式上限；多端点按「EWMA 速率 × 剩余额度」加权分流；
   - 本地子进程监听内存低水位暂停派发；Validator 队列按 `严重度 × 确定性证据强度 × Diff 命中` 优先验证。

---

## 3. 完整 MCP 工具面与跨 Agent 引导 Skill

| 分组 | MCP 工具 | 底层复用/新增 |
|---|---|---|
| **1. 远端项目浏览** | `zscope.projects.list` / `browse`、`zscope.workspace.read_files` | `web/projects.py` + 工程内只读读取 |
| **2. 体检与模型落盘** | `zscope.onboard.inspect`、`zscope.llm.configure`、`zscope.config.probe_llm` | `v3_preparation`、`doctor`、`resource_limits`、env 持久加载 |
| **3. 规律核验与配置** | `zscope.entries.preview_patterns`、`zscope.config.apply`、`zscope.config.prepare` | `entry_discovery`、`config/editor.py`、`v3.py` |
| **4. 编译库与两级预检** | `zscope.build.run_compile_db`、`zscope.build.preflight(level=quick\|deep)`、`zscope.build.diagnostics`、`zscope.build.record_links` | `compile_commands_prepare`、`compile_preflight`、`bitcode_compile`、`build_llvm`、`link_record.py` |
| **5. 对话式项目原语** | `zscope.semantics.status`、`search_symbols`、`declare_primitive`、`declare_none`、`skip`、`run_task(inventory\|discovery)`、`task_status`、`entries`、`entry_detail`、`review`、`complete` | 直接复用 `web/semantics_service.py` 与 `primitive_tasks.py`（零重复实现） |
| **6. 规划、作业与定时** | `zscope.scan.plan`、`zscope.scan.run` / `status` / `events` / `result` / `cancel` / `resume`、`zscope.schedules.create` / `list` / `cancel` | `AdaptiveSpecPlanner`、`mcp/jobs_adapter.py`、`ScanJobService`、`ScanScheduleService` |

配套随包提供跨 Agent 通用 **`zscope-assistant/SKILL.md`（及内置 MCP Prompt）**，固化上述 6 步副驾驶 SOP（含原语提示话术、待审原语大白话分组总结格式、以及同类编译故障最多连续自动重试 3 轮的收敛规则）。

---

## 4. 实施工作包拆分（按依赖分 3 批落地）

| 批次 | 工作包 | 核心范围与验收要点 |
|---|---|---|
| **Batch 1（远端副驾驶基础 + 对话式原语闭环）** | **WP-1A：无配置 `zscope serve` + 基础 Assistant MCP** | 复用 `ProjectLibrary` 懒启动 WebUI + HTTP `/mcp`；补齐 `projects.browse`、`workspace.read_files`、`onboard.inspect`、`llm.configure`（Linux env 持久化与后台自动加载）、`config.probe_llm`、`entries.preview_patterns`、`config.apply`、`schedules.*`；保持旧 `--mcp-stdio --config` 不变。 |
| | **WP-1B：对话式项目原语 MCP 适配 + 显式跳过声明** | 将现有 `SemanticsService` 与 `PrimitiveTasks` 接入 MCP（`status`/`symbols`/`declare_*`/`run_task`/`entries`/`entry_detail`/`review`/`complete`）；新增显式 `skip`（`declaration: "builtin_only_skipped"`）并收口到共享 `workflow_status()`/`require_workflow()`，验证 CLI/Web/MCP/定时行为一致且既有 `strict` 单测全过。 |
| **Batch 2（SVF/LLVM 两级预检与自愈闭环）** | **WP-2A：`indexing.compile_flags` 上游适配** | 在 `compile_commands_prepare.py` 支持 `strip_flags` / `strip_flag_pairs` / `replace_flags` / `extra_flags`（`@rsp` 先展开、转发参数隔离、完整 token 匹配）；验证单 TU 增量复用不误清未受影响缓存。 |
| | **WP-2B：链接记录接入 SVF 分组（`link_record` → `build_llvm`）** | 实现并验收真实链接记录成员自动进入对应 SVF 链接组，解决多 `main()` / 多可执行体各自分析问题。 |
| | **WP-2C：两级预检、结构化诊断与跨 Agent 引导 Skill** | 实现 `BuildPreflightService`（Level 1 参数+代表性头文件分开检查；Level 2 后台真实编译链接并缓存复用、预约三态联动）；实现 `zscope.build.{run_compile_db,preflight,diagnostics,record_links}` 与 `zscope-assistant/SKILL.md`。 |
| **Batch 3（自适应极速执行底座）** | **WP-3A：硬件与规模自适应规格规划器** | 接入 `admitted_workers()` 取代静态默认值；产品化 `lazy_bitcode` + `svf_scope: entry` 与低内存降级标注；以真实项目实测首条结果耗时、总耗时、峰值内存与覆盖度校准实验基线。 |
| | **WP-3B：LLM 双向 AIMD 探顶 + 优先队列 + 内存背压** | 扩展 `LLMClient` 自动起步与慢启动探顶 + 带 TTL 的稳定并发起步缓存；多端点速率加权分流；本地内存背压与 Validator 高危优先队列。 |
