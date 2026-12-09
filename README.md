# Z-SCOPE v1.3.6

[文档总导航](docs/README.md) · [使用指南](docs/guides/README.md) · [开发专题](docs/development/README.md) · [开发规划](docs/plans/README.md) · [发布记录](docs/releases/README.md) · [历史归档](docs/archive/README.md)

**Z-SCOPE** 是一款结合**静态程序事实**与**多智能体（Multi-Agent）验证**的本地化安全审计平台，主力面向 C/C++ 大型工程，并提供 Java Preview。它将代码索引、确定性规则、Clang/SVF 值流事实、项目知识库、人工误报记忆与大语言模型（LLM）分层验证串成一条可追溯、可恢复的审计流水线，让模型始终围绕真实代码证据做判断，而不是凭印象点评代码。

### v1.3.6 重点更新

- **大仓 C/C++ `unified` 索引与存储全面重构**：原生批量前端升级为 **`zscope.clang-facts.v3`**（gzip JSONL + TU 级路径/结构布局/目标共享字典 + 函数级完整规范化值字典），KnowledgeDB 升级至 **schema v20**（内容寻址 `fact_blobs` 压缩共享存储 + 单遍流式原位原子增量发布），显著缓解大仓冷扫磁盘放大与单文件增量重导耗时；支持仅增删 `compile_commands.json` 时复用未变实例正文并刷新收据；`frontend: auto` 收敛回退边界，仅将失败/受限 TU 交给 LSP；解耦 Clang 并发预留与单进程 OOM 上限，并隔离 Clang 预处理环境与 gllvm/SVF 环境变量。
- **Bitcode 缓存复用与 SVF 百万行内存治理**：修复 LLVM/Clang 系统资源头 `__has_include_next` 导致的 Bitcode 缓存大面积失效，`llvm-nm` 改为单遍并行并持久化 TU 符号摘要；重校 WPA/Saber 内存预检因子并按 `.bc` 字节预算动态分簇；超 300 TU 且存在明确入口时在 `auto`/`entry` 模式默认启用 `lazy_bitcode` 与一轮有界缺失符号补编，WPA 与 Saber 各 checker 共用统一内存准入池并发调度。
- **C/C++ 静态候选精确率与协议验证增强**：增强跨 TU 阻塞锁转发与条件/尝试加锁识别、同函数共享访问主候选收敛（优先锚定无锁侧）、静态结构体持久槽位泄漏判定、固定全局数组重赋值过滤与 `error_probe_can_return_success` 跨 TU 绑定；为路径状态键竞争、事件队列漏唤醒与信号路径死锁规则补齐结构化协议验证义务与源码 witness 位置校验。
- **未提交工作区 Diff 扫描与副驾驶体验提升**：`--diff-head` 与 MCP `diff_head` 支持传入 **`WORKTREE`**，无需先提交即可扫描当前工作区（含已暂存、未暂存与未跟踪源码/头文件）变更影响面；副驾驶新增 `zscope.config.get`（返回当前配置、v3 JSON Schema 与参考模板）及 `zscope.config.apply(patch=...)` 增量深合并补丁；`project.entry_discovery.max_entries` 默认上限提升至 `2000`；后台扫描新增细粒度索引/准备阶段事件上报，且 `zscope.scan.status` 默认附带 `scanner.log` 尾部日志。

> 包内 `zscope._version.__version__`（当前为 `1.3.6`）是唯一产品版本真源，对应发布标签 `v1.3.6`；报告中的 `zscope.candidate.v3.5` 等标识仅代表内部数据协议版本。完整变更说明见 [v1.3.6 发布说明](docs/releases/v1.3.6.md)（v1.3.5 重大特性见 [v1.3.5 发布说明](docs/releases/v1.3.5.md)）。

---

## 扫描档位说明（`fast` / `balanced` / `deep`）

Z-SCOPE 提供三档扫描深度，均共用同一套按精确编译上下文（`BuildContext` + native USR）去重的项目级静态发现底座，不再按入口重复分析相同函数：

| 档位 | 当前状态 | 适用场景 | 核心工作方式 |
|---|---|---|---|
| `fast` | **稳定推荐（默认）** | 提交前快速检查、CI 门禁、初次摸底 | 项目级确定性静态分析 + V0 确定性证明 + V1 单次结构化裁决；等价镜像规则共享验证，报告聚合去重，成本低、速度快。Java 当前仅支持 `fast`。 |
| `balanced` | **稳定推荐（深度审计主力）** | 常规安全审计、发版前深度排查、夜间扫描 | 在 `fast` 基础上对所有未闭合候选启用 V2 索引定向补证与 V3 自主只读调查（跨实例共享队列、首轮预取候选与小函数/宏定义、稳定前缀折叠与定向并发/调用方证据），大幅提升复杂跨函数缺陷确认率。 |
| `deep` | **实验阶段（Experimental）** | 探索性深度审计、规则外复杂逻辑挖掘 | 在 `balanced` 基础上增加分层契约摘要（函数 → 功能 → 模块）与候选盲态主动发现（Active Discovery）。**当前组合层收敛、噪声控制与长任务稳定性仍在实验中，暂不建议作为常规默认档位使用。** |

> 扫描档位只决定分析深度，与何时执行无关；产品运行时不设 scan-wide token 硬上限，所有调用成本均由账本如实记录并在报告中汇总。

---

## 核心特性

- **证据优先的候选与验证流水线**：由 Regex、Clang AST/CFG、跨函数图分析、SVF/Saber 与 Java 结构/信号后端先产出带 `source`/`sink`/路径/对象身份的结构化候选，统一汇入全局 `CandidateLedger` 去重冻结，再经由 **V0 确定性证明 → V1 单次结构化判定 → V2 索引定向补证 → V3 有界自主调查** 逐层收敛。确定性反证（`rejected_with_proof`）与有证据的模型反驳（`rejected_with_evidence`）严格区分，缺少关键依据或业务前提的候选保留在待复核视图，不会被静默隐藏。
- **LLM Wiki 项目知识库**：支持仓库内说明性 Markdown 自动发现，以及 PDF、DOCX、HTML、XLSX、CSV、TXT、RST、AsciiDoc 的托管导入（扫描版 PDF 可选配置多模态模型视觉转写）。通过 **L1 全局背景卡片**（含人工钉选）、**L2 按路径/符号/缺陷族检索的文档约束** 和 **L3 Agent 只读查文档工具** 为验证与分析补充项目上下文；文档只作参考前提，源码事实始终拥有最高优先级。详见 [LLM Wiki](docs/modules/wiki.md)。
- **Review Memory 误报记忆库**：在 WebUI 或副驾驶中将告警标为误报时，实时对理由进行质检——过短或缺少代码锚点的说明自动存入同点基线（`local_only`），不会污染通用模式；有明确依据的理由进入后台抽取与源码冲突检测。后续扫描按**同点精确抑制 → 代码漂移复检 → 跨点核验折叠**三级机制生效，折叠项单独归入 `report_views.suppressed` 视图并支持一键恢复；成熟模式还可经人工确认升级为 Wiki 约束、背景卡片或 C/C++ 待审原语。详见 [Review Memory](docs/modules/review-memory.md)。
- **Coding Agent 副驾驶模式**：在 Linux 服务器运行 `zscope-serve` 即可同时拉起 WebUI 和无配置多工程 HTTP `/mcp`，搭配内置引导 Prompt 与 `zscope-assistant` Skill，由 Windows 或本机 Coding Agent 帮用户完成项目浏览、模型配置与测活、入口头文件预览、编译选项适配、两级预检、对话式原语确认、扫描预约与告警修复。
- **全新 Web 仪表盘与离线复核**：零配置启动即进入工程选择器与三步创建向导；内置八大一级工作区、顶部引导条、重新设计的问题工作台（含快捷键与系统结论/验证状态双维度筛选）、中文规则目录与持久定时计划；支持导出含离线阅读器与逐条 Markdown 的 `zscope-report.zip`，离线审阅后增量回写并处理版本冲突。
- **项目原语独立管理（C/C++）**：以工程内唯一的 `zscope.semantics.yaml` 管理自定义分配/释放、加解锁、封装宏、函数指针与分发器契约。原语发现与正式扫描解耦：发现结果须经人工确认才生效，正常扫描严格只读消费，源码或构建变动自动标为过期（`stale`）；未做原语发现时也可在副驾驶中显式跳过（仅使用内置标准库与自动推导，并在报告中如实标注）。
- **跨语言规则治理与增量能力**：内置规则目录、YAML 规则包（`rule_pack_version: 1`）与 Python Provider 共用严格预检与 `rules.disabled_ids` 开关（禁用规则不影响 SVF/Joern 后端信号与 LLM 独立发现）。支持断点续扫（`--resume`）、增量维护（`--maintain`）、Git Diff 影响面扫描（`--diff-base/--diff-head`）、第三方 SARIF 告警二次验证（`--mode alert-verify`）与 SARIF v2.1.0 导出（`--export-sarif`）。

---

## 系统架构

```text
入口与交互层
├─ Coding Agent 副驾驶：zscope-serve（单端口 WebUI + 多工程 HTTP /mcp + 引导 Skill）
├─ Web 仪表盘：zscope --web（零配置工程选择、八大工作区、持久作业与定时计划）
├─ CLI 命令行：zscope（全量 / 批量 / --resume / --maintain / --diff-base / alert-verify / SARIF）
└─ 单工程 MCP：zscope --mcp-stdio / --mcp-http（default / read_only / candidate_blind）
      │
      ▼
配置与编排层（Public Config v3 + WorkflowRunner + AdaptiveSpecPlanner + 持久作业/计划）
      │
      ▼
事实与知识层
├─ CodeIndex（统一查询接口）
│  ├─ UnifiedBackend     — C/C++ 默认：Clang 批量索引/clangd + SVF/Saber 指针与值流分析
│  ├─ ClangBackend       — C/C++ 轻量：仅 Clang AST/CFG（无需 SVF）
│  ├─ JavaUnifiedBackend — Java Preview 默认：源码结构前端 + SootUp/WALA/Joern 信号
│  ├─ JavaSourceBackend  — Java 轻量：仅源码结构分析
│  └─ RegexBackend       — 零外部依赖正则回退
├─ KnowledgeDB（代码事实、宏、调用图、SVF 信号、Inspection IR）
├─ ProjectSemanticsStore（C/C++ zscope.semantics.yaml 人工确认原语契约）
└─ LLM Wiki（多格式导入 → L1 全局卡片 / L2 作用域约束 / L3 只读章节查询）
      │
      ▼
候选与发现层
├─ 确定性规则 + 跨函数图分析 + 后端信号（项目级一次收集，按 BuildContext + USR 去重）
├─ [实验] deep 分层契约摘要（函数 → 功能 → 模块）与候选盲态主动发现
└─ 全局 CandidateLedger（跨入口去重合并 + 冻结）
      │
      ▼
分层验证与反馈闭环
├─ V0 确定性证明 → V1 单次结构化判定 → V2 索引定向补证 → V3 有界自主调查
├─ ReviewMemory（同点精确抑制 / 漂移复检 / 跨点核验折叠 / 人工升级）
└─ ReportAssembler（default / with_needs_review / suppressed 视图 + 同位点聚合 + Markdown/SARIF/ZIP）
```

更深入的分层设计与源码映射请阅读 [总体架构](docs/architecture.md) 与 [模块导航](docs/modules/README.md)。

---

## 环境与依赖

### Python 运行环境

Z-SCOPE 基于 **Python 3.13** 开发、测试与交付：

- **源码安装**：要求 Python >= 3.13（Windows 请在 WSL2 的 Linux 虚拟环境中安装和运行）。
- **Linux Portable 包**：内置 CPython 3.13 及对应工具链，解压即可使用；带哈希约束文件位于 `requirements/constraints/py313.txt`。
- **SQLite 运行库**：要求 `sqlite3.sqlite_version >= 3.8.10.2`。

核心与可选 Python 依赖（以 [`pyproject.toml`](pyproject.toml) 为准）：

| 依赖组 | 主要包 | 用途 |
|---|---|---|
| 核心依赖 | `openai`、`httpx`、`requests` | OpenAI 兼容模型客户端与 HTTP 通信 |
| 核心依赖 | `click`、`tqdm`、`pyyaml`、`ruamel.yaml`、`regex` | CLI 框架、保留注释的 YAML 读写与增强正则 |
| 核心依赖 | `pypdf`、`python-docx`、`beautifulsoup4`、`openpyxl` | LLM Wiki 多格式文档（PDF/Word/HTML/Excel）离线解析 |
| `.[wiki-vision]` | `pypdfium2`、`pillow` | 可选：将扫描版 PDF 渲染为图片供多模态模型转写 |
| `.[java]` | `cpgqls-client` | 可选：Java Preview 所需的 Joern CPGQL 客户端 |
| `.[benchmark]` | `ijson` | 可选：大型 Benchmark 报告流式解析 |
| `.[browser-test]` | `playwright` | 可选：WebUI 浏览器端自动化回归 |
| `.[dev]` | `pytest`、`pytest-cov`、`black==26.10.1`、`mypy==1.19.1` 及类型存根 | 开发测试与质量门禁 |

### 外部工具依赖（按后端）

| 后端 | 适用语言 | 必需工具 | 说明 |
|---|---|---|---|
| `unified`（默认） | C/C++ | `zscope-clang-indexer` 或 `clangd >= 20.1`、`compile_commands.json`、配套 Clang/LLVM 18、SVF 3.2（`wpa`/`saber`）、`llvm-link`/`llvm-nm`（兼容路径需 `gllvm`/`objcopy`） | Clang AST/CFG + SVF 指针与值流分析；缺少 SVF 工具链时请显式改用 `clang` 后端，系统不会静默降级 |
| `clang` | C/C++ | `zscope-clang-indexer` 或 `clangd >= 20.1`、`compile_commands.json` | 完整 AST/CFG 与符号索引，无需 `libclang` 与 SVF |
| `regex` | C/C++ | 无 | 零外部依赖，仅用于受限或应急环境 |
| `java_unified`（默认） | Java Preview | JDK 21（Temurin 21）、Maven、SootUp/WALA runner；默认信号还需 Joern CLI | CodeQL 仅支持用户自备，不随包分发 |
| `java_source` | Java Preview | JDK 21、Maven（可选） | 轻量 Java 源码结构前端 |
| `joern` | Java（C 仅 1.x 兼容） | Joern CLI + JDK 21 | 仅 Joern CPG 信号；C/C++ 已弃用 |

---

## 安装指南

### 1. Linux Portable 解压即用（推荐）

按宿主架构（`x86_64` / `aarch64`）与语言（`cpp` / `java`）下载对应的独立 portable 包及校验/签名文件。包内已打包 Python 3.13 与全套分析工具链，解压后即可运行（Windows 用户在 WSL2 中使用）：

```bash
openssl dgst -sha256 -verify public-key.pem -signature SHA256SUMS.sig SHA256SUMS
sha256sum -c SHA256SUMS
tar -xzf zscope-1.3.6-linux-x86_64-cpp-portable.tar.gz
export PATH="$PWD/zscope-1.3.6-linux-x86_64-cpp-portable/bin:$PATH"
zscope-doctor --json-output
```

- 构建基线为 glibc 2.38，运行时使用宿主 glibc；实际兼容范围见逐包附带的 ABI 与 smoke 报告。
- C/C++ 包内置 `zscope-clang-indexer`、`clangd 22.1.7` 及独立的 LLVM 18 / gllvm / SVF 3.2 链路；Java 包内置 JDK 21、Maven、预编译分析 JAR 与 Joern Java 能力（不含 Gradle）。
- 发布目录支持任意移动与只读挂载。详细布局、断网部署与制作流程见 [离线安装与发布](docs/guides/offline-installation.md)。

### 2. 从源码安装

请在 Linux 或 WSL2 的 Python 3.13 虚拟环境中安装：

```bash
git clone https://github.com/zealousness/Z-Scope.git
cd Z-Scope
python -m pip install -e .

# 按需安装可选功能组
python -m pip install -e ".[wiki-vision]"  # 扫描版 PDF 视觉转写渲染
python -m pip install -e ".[java]"         # Java Preview（含 Joern 客户端）
python -m pip install -e ".[dev]"          # 开发与测试依赖
```

### 3. 源码安装时的后端工具准备

- **Regex 后端**：无需额外依赖。
- **Clang 后端**：安装 `clangd >= 20.1`（如 `sudo apt install clangd-20` 或下载独立二进制并在 `indexing.tools.clangd` 指定路径），并为目标工程生成 `compile_commands.json`（如 `cmake -DCMAKE_EXPORT_COMPILE_COMMANDS=ON ..` 或 `bear -- make`）。大项目推荐从源码编译安装更快的批量前端 `zscope-clang-indexer`，见 [Clang 批量索引与 SVF 输入验收](docs/development/clang-batch-indexing.md)。
- **Unified 后端（Clang + SVF）**：在 Clang 后端基础上，补充安装与 SVF 3.2 匹配的 Clang 18、LLVM 工具链、binutils、Go/gllvm 与 SVF 预编译包：

```bash
sudo apt install clangd-20 clang-18 llvm binutils golang
go install github.com/SRI-CSL/gllvm/cmd/...@latest

# 下载 SVF 3.2 及其配套 LLVM 18 运行库
curl -sL -o svf.zip \
  https://github.com/SVF-tools/SVF/releases/download/SVF-3.2/SVF-3.2-ubuntu-24.04-x86_64.zip
unzip svf.zip -d ~/.local/svf/
curl -sL -o llvm.tar.gz \
  https://github.com/SVF-tools/SVF/releases/download/SVF-3.2/llvm-18.1.0-ubuntu20-rtti-x86-64.tar.gz
tar xzf llvm.tar.gz -C ~/.local/svf/
```

将以下环境变量加入 `~/.bashrc`，确保 `wpa`/`saber` 能找到配套共享库：

```bash
export PATH="$HOME/go/bin:/usr/lib/llvm-18/bin:$HOME/.local/svf/SVF-linux-x86_64/bin:$PATH"
export LD_LIBRARY_PATH="$HOME/.local/svf/SVF-linux-x86_64/lib:$HOME/.local/svf/llvm-18.1.0.obj/lib:${LD_LIBRARY_PATH:-}"
export LLVM_COMPILER=clang
export LLVM_CC_NAME=clang-18
```

在执行扫描的 Linux/WSL 环境中快速核验工具链：

```bash
for tool in clang clangd gclang get-bc llvm-link llvm-nm wpa saber; do
  command -v "$tool" || { echo "missing tool: $tool" >&2; exit 1; }
done
ldd "$(command -v wpa)" "$(command -v saber)" | grep 'not found' && exit 1 || echo "SVF OK"
```

- **Java Joern 信号提供器**：需 JDK 21，可通过 `curl -L https://github.com/joernio/joern/releases/latest/download/joern-install.sh | bash` 安装，并确认 `joern --version` 可用。

> **WSL2 使用提示**：在 Windows 挂载盘（`/mnt/c/...`）直接构建 LLVM bitcode 时，部分工具（`gclang`/`objcopy`）可能受 NTFS 权限与性能限制失败；Z-SCOPE 会自动把 bitcode 构建目录重定向到 Linux 原生临时目录，并在其中保留 `bitcode_scope_<group>.json` 供排查。建议优先将代码仓和缓存放在 WSL Linux 文件系统中。

---

## 快速上手与使用指南

Z-SCOPE 提供三种日常使用方式，你可以按团队习惯自由搭配（它们共享同一套工程配置、任务库与报告数据）：

1. **Coding Agent 副驾驶模式（推荐）**：最省心，适合 Linux 跑分析、本机用 Claude Code / Codex / OpenCode 对话操作的研发工作流。
2. **Web 仪表盘**：可视化全流程引导，适合团队集中审阅告警、管理知识库、配置定时扫描与导出离线复核包。
3. **CLI 命令行**：适合脚本自动化、CI/CD 集成与高级批量运维。

---

### 方式一：Coding Agent 副驾驶模式（推荐）

副驾驶模式专为“**Linux 服务器运行分析工具 + 本机/Windows Coding Agent 负责对话协作**”设计。无需事先手写 `zscope.yaml`，在任意目录（甚至空目录）即可启动：

```bash
# 仅本机监听（推荐配合 SSH 隧道从 Windows 接入）
zscope-serve --host 127.0.0.1 --port 8765
# 等价命令
zscope --serve --host 127.0.0.1 --port 8765 --mcp-endpoint /mcp

# 内网直连（未指定鉴权选项时，自动生成本次临时访问密码与 Bearer token）
zscope-serve --host 0.0.0.0 --port 8765
```

启动后终端会直接打印：
1. **WebUI 地址**（如 `http://127.0.0.1:8765/`）与 **MCP 地址**（同端口的 `/mcp`）；
2. **Windows SSH 端口转发命令**（本地监听模式）；
3. **可直接复制到 Coding Agent 的 `mcpServers` JSON 配置**（内网直连模式自动附带临时 Bearer token，同一密码也用于浏览器访问；亦可显式传入 `--mcp-auth-token-env` 或 `--mcp-client-allowlist`）。

连上 MCP 后，直接把你的工程路径、模型信息、对外头文件规律、编译方式和扫描需求发给 Coding Agent（可调用内置引导 Prompt `zscope.guided_setup_and_scan`，或加载随包的 [`zscope-assistant/SKILL.md`](zscope/mcp/skills/zscope-assistant/SKILL.md)），它会带你走完整个闭环：

1. **定位工程与体检**：用 `zscope.projects.browse` / `open` / `create` 绑定工程，之后所有调用以返回的 `project_id` 隔离上下文；用 `zscope.onboard.inspect` 列出缺项、建议与保留 `${VAR}` 引用的当前配置，用 `zscope.config.get` 读取结构化配置、v3 JSON Schema 与对应语言参考模板，并用 `zscope.config.apply(patch=...)` 做增量深合并更新（自动保留既有 `llms`/`wiki`/`review_memory`/`targets`）。
2. **配置模型并测活**：用 `zscope.llm.configure` 配置一组或多组模型，凭据自动写入 Linux 当前用户的 `~/.zscope/envs/<project_id>.env`（权限 `0600`，不污染 Git 仓库），工程 YAML 仅存 `${VAR}` 引用；用 `zscope.config.probe_llm` 实测连通性、首 token 延迟与结构化输出能力。同一用户启动的后台扫描与定时任务会自动加载该 env（进程显式变量优先；测试隔离可设 `ZSCOPE_DISABLE_PROJECT_ENV=1`）。
3. **核对入口与编译预检**：用 `zscope.entries.preview_patterns` 实测对外头文件匹配数；缺少编译库时用 `zscope.build.run_compile_db` 生成；C/C++ 先跑 `zscope.build.preflight(level="quick")` 分开核验编译参数与真实源文件头文件可达性，遇不兼容 GCC 选项可通过 `indexing.compile_flags` 适配，多可执行体强符号冲突可用 `zscope.build.record_links` 按真实链接目标拆分 SVF 组，用 `zscope.build.diagnostics` 查看诊断日志。
4. **对话式确认项目原语（C/C++）**：如果工程尚未完成原语审阅，Agent 会主动询问是否运行原语发现，并将待审条目整理成通俗分组清单（内存、FD、锁、宏、分发器）供你直接拍板；如果你明确选择跳过，会显式登记为仅用内置目录与自动推导（报告会标注 `semantics_mode: builtin_only_skipped` 与 `formal_qualified: false`）。
5. **导入文档与管理知识**：扫描前可用 `zscope.wiki.import_files`（Linux 工程内文件）或 `zscope.wiki.import_markdown`（本机整理文档或口述约定）导入资料，设置全局背景钉选（`wiki.set_brief_overrides`）并触发重编（`wiki.rebuild`）与检索验证（`wiki.search`）。
6. **规划执行、定时预约与告警复核**：
   - 用 `zscope.scan.plan` 预览自适应并发、后端和覆盖范围，再用 `zscope.scan.run` 立即运行或 `zscope.schedules.create` 创建单次/每日定时计划（副驾驶作业以静态扫描执行，即使工程配置了 `scan.reproduction: auto` 也能平滑兼容）。支持传入 `diff_base`/`diff_head`（传 `WORKTREE` 可直接对比未提交工作区变更）/`diff_paths` 做增量检查，或传 `maintain: true` 做维护扫描（二者互斥）；运行中通过 `zscope.scan.status` 实时查看索引/准备阶段与 `scanner.log` 尾部日志。
   - 扫描完成后，用 `zscope.findings.list` 按目录前缀 `path_prefix` 分页浏览告警，用 `zscope.findings.detail` 查看完整证据与源码，与你核实后通过 `findings.feedback`、`findings.disposition` 和 `findings.business_review` 保存结论、处置与业务前提回答。
   - 对已折叠误报，可用 `zscope.findings.list(view="suppressed")` 查看依据，用 `review_memory.records` / `clarify` 补全 `local_only` 理由，用 `review_memory.overturn` 一键恢复折叠项，并在确认后用 `review_memory.promote` 将成熟模式升级为 Wiki 约束或 C/C++ 待审原语。

---

### 方式二：Web 仪表盘（零配置向导与可视化审计）

无需提前手写配置文件即可启动 Web 仪表盘（也可直接指定已有配置）：

```bash
# 无配置直接启动，进入最近工程与创建向导
zscope --web

# 直接打开指定工程（可选 --dashboard-host 127.0.0.1 --dashboard-port 8000）
zscope --web -c /path/to/project/zscope.yaml
```

> **提示**：目录浏览展示的是**运行 Z-SCOPE 的执行机文件系统**（在 WSL 中浏览的是 Linux 或 `/mnt/...` 路径），最近工程记录保存在执行用户的 `~/.zscope/web/projects.json`（只保存路径与标识，不保存密钥）。每个标签页通过工程身份绑定独立工作，互不串扰。

#### 三步创建工程向导与八大一级工作区

首次打开目录如果没有 `zscope.yaml`，向导会分三步引导完成「1 工程与构建 → 2 模型连接 → 3 确认创建」，创建后自动跳转到项目设置检查配置。进入工程后，左侧导航提供八大工作区，顶部引导条会按工程当前状态（如尚未完成 C/C++ 原语引导）提示下一步：

| 工作区 | 核心功能 |
|---|---|
| **项目概览** | 展示工程根目录、最近任务、告警统计与覆盖状态，并按当前准备度提示下一步操作。 |
| **项目原语** | C/C++ 专属（Java 显示不适用）。提供连续引导、六类常见原语模板、高级 YAML 编辑、后台发现任务、分页审阅、显式勾选批量预检以及旧 XLSX 单向迁移；读写工程唯一的 `zscope.semantics.yaml`。 |
| **项目知识库** | 拖放上传 PDF/Word/Excel/HTML/Markdown/CSV/文本、查看导入收据（含扫描版 PDF 跳过页提示）、预览归一化 Markdown、维护全局背景卡片与人工钉选、触发增量重编、查阅文档约束/冲突并在线检索章节。老工程支持一键启用。 |
| **误报记忆** | 集中展示待完善理由、源码冲突预警、知识升级建议、跨点模式与同点基线。支持补全理由、停用/重启用模式，以及将成熟建议一键升级为 Wiki 约束、背景卡片钉选或 C/C++ 待审原语。老工程支持一键启用。 |
| **扫描任务** | 检查已保存配置、选择扫描模式（快速 / 均衡 / 深度实验）与单次或每日定时安排；在「运行与历史」中追踪持久任务、查看绑定结果、取消或重新尝试。 |
| **问题工作台** | 全新两栏/三栏响应式工作台：列表卡片清晰区分**系统结论**（已确认 / 待确认 / 业务前提待确认 / 已排除）与**验证状态**（已验证 / 需复核 / 误报 / 不确定 / 待处理 / 未验证）及来源角标；支持「已抑制误报」视图查看与一键恢复；内置快捷键 `j/k`（切换）、`/`（搜索）、`f`（筛选）、`1/2/3`（快捷状态）、`?`（帮助）、`Esc`（收起）；支持连续 Markdown 证据阅读、业务前提验收、独立处置（重复标记/风险接受/后续待办）与离线复核包导入导出。 |
| **覆盖与诊断** | 展示逐编译实例的索引与分析覆盖、未完成范围、工具健康状态与配置告警；已记录缺口与未测量范围分开展示，不把“未知”当成“安全”。 |
| **项目设置** | 结构化编辑工程、targets、模型 profile、默认模式与视觉模型，保留注释、环境变量引用与未编辑字段（空密码保留原值）；内置中文**规则目录**（支持双栏/抽屉详情与按引擎/类别/状态检索）。 |

> WebUI 全部脚本与样式均随包本地化打包（不依赖外网 CDN），支持页面刷新恢复与 URL 定位。视觉规范与多视口实装截图见 [第四档界面文案及对照](docs/design/webui/visual-system.md)，历史新旧对照与交互原型见 [WebUI 交付目录](docs/design/webui/README.md)。

#### 持久扫描任务与每日时间窗口

扫描模式（`fast` / `balanced` / `deep`）与执行时间相互独立：

- 支持**立即开始**或**指定日期时间开始**，结束条件可选**直到完成**或**总截止时间**。
- 支持设置**每日运行时段**（支持如 `23:00–08:00` 跨午夜窗口与显式 IANA 时区）。每日计划默认循环，只有后台真实作业完整完成才结束计划；单次窗口结束时会停止新任务并有界收尾，下一窗口自动在同一作业下复用已核对状态继续推进。
- 关闭浏览器或切换工程**不会停止**已在后台运行的任务；但关闭执行机/WSL 或系统休眠时无法计算（重启后重新打开对应工程可唤起已保存计划，非 OS 开机自启动服务）。
- 命令行也提供复用同一计划服务的守夜人脚本：

```bash
python scripts/night_watchman.py --config /path/to/project/zscope.yaml \
  --start 23:00 --end 08:00 --timezone Asia/Shanghai --scan-depth balanced
```

#### 离线 Markdown 复核流程

适合在无网环境或分发给研发团队并行审阅问题：

1. 在「问题工作台」保存未回写草稿后点击**离线导出**，下载 `zscope-report.zip`（包含 `index.html` 离线阅读器与逐条 `issues/*.md`）。
2. 解压后双击打开 `index.html`，点击**打开报告目录**授权本地写入（Chrome/Edge 直接保存修改；其他浏览器可导出修改包）。
3. 仅修改验证状态与**本次人工反驳 / 复核说明**（支持 Markdown 预览；Validator 原始结论与历史说明只读）。
4. 回到线上页面点击**导入**（支持多选 `.md`、ZIP 或目录）。**本次说明为空或仅空白的条目始终跳过，不会覆盖线上记录**；无冲突条目自动合并，存在并发变更时弹出三方对比由人工确认。单 `.md` 上限 16 MiB，单次导入上限 128 MiB / 10,000 条。完整协议见 [离线复核指南](docs/guides/offline-reviews.md)。

#### 跨机器迁移工程

只要将 `zscope.yaml` 放在工程根目录、并使用工程内相对路径，即可连同仓库一起拷贝到另一台机器直接打开；但包含绝对路径的 `compile_commands.json`、链接记录和本地编译事实缓存须在目标机重新生成，不能直接复用旧机器缓存。

---

### 方式三：命令行（CLI）端到端流程

#### Step 1：初始化、检查配置与准备项目原语

仓库根目录提供两份语言隔离的参考模板，复制到目标工程根目录并改名为 `zscope.yaml` 即可，或者直接运行交互式初始化命令 `zscope-init`：

| 参考模板 | 目标语言 | 默认后端 | 默认模式 |
|---|---|---|---|
| [`zscope.c_cpp.yaml`](zscope.c_cpp.yaml) | `c_cpp` | `unified` | `fast`（含 Wiki 与 Review Memory 默认开启） |
| [`zscope.java.yaml`](zscope.java.yaml) | `java` | `java_unified` | `fast`（Java 当前仅支持 `fast`） |

```bash
cd /path/to/target-project

# 交互式初始化（自动识别语言与 compile_commands.json）
zscope-init --project-root . --output zscope.yaml

# 非交互 / CI 模式
zscope-init --project-root . --language c_cpp --preset balanced --no-interactive --output zscope.yaml
```

在执行扫描的同一环境中注入模型环境变量（切勿将真实 API Key 提交到仓库）：

```bash
export Z_SCOPE_LLM_BASE_URL='https://provider.example/v1'
export Z_SCOPE_LLM_MODEL='your-model-id'
export Z_SCOPE_API_KEY='your-api-key'
```

依次校验配置、检查环境并预览入口（`prepare` 与 `--plan-entries` 均不消耗 LLM token）：

```bash
zscope-config validate --config zscope.yaml
zscope-config prepare --config zscope.yaml   # 只读检查路径、编译变体、工具存在性与扫描准备度
zscope-doctor --config zscope.yaml           # 完整环境与工具链诊断
zscope -c zscope.yaml --plan-entries         # 仅建索引并写出 entry_functions.discovered.json
```

**C/C++ 首次扫描前的项目原语准备**（Java 跳过此步）：

C/C++ 正常扫描严格只读消费 `zscope.semantics.yaml`，不会在扫描中途调用原语发现模型或改写该文件。首次接入固定按四步完成（详细填写规范见 [项目原语清单填写与审阅](docs/guides/project-semantics.md)）：

1. **声明根原语（或显式声明无）**：在 Web「项目原语」页声明项目自定义的底层分配/释放/加解锁函数；若无额外自定义根原语，运行 `zscope-config review-semantics --config zscope.yaml --declare-none`。
2. **运行独立发现**：执行 `zscope -c zscope.yaml --discover-primitives`。系统会基于标准库与已声明根原语，在当前编译事实中自动推导高信号包装器、宏、已闭合函数指针与分发器，按需给出 LLM 审阅建议，结果以 `pending` 写入 `zscope.semantics.yaml`（模型永不能自动标为 `confirmed`）。
3. **人工审阅确认**：在 Web「项目原语」页或编辑器中将每条待审条目改为 `confirmed` 或 `rejected`（确认时需确保条件谓词可执行且至少含一个 `applies` 分支；恒真条件请写成字符串 `op: 'true'`，不要写成布尔 `true`）。源码或编译参数变化后旧决定自动标为 `stale`。
4. **标记审阅完成**：即使零待审候选也需运行一次 `zscope-config review-semantics --config zscope.yaml --complete`（Web 点击「完成本轮审阅」），随后即可正常扫描。

> 如果此前使用旧版 `user_config.xlsx`，可执行一次单向迁移：`zscope-config migrate-semantics --config zscope.yaml --from-xlsx legacy.xlsx --output zscope.semantics.yaml`（原文件保留；`module_lifecycle` 与 `function_intents` 改由 LLM Wiki 承载）。

#### Step 2：执行扫描与常用命令

```bash
# 默认扫描（自动根据入口发现或 entry_functions_list 进入批量模式；--verbose 录制会话到 .zscope_conversations/）
zscope -c zscope.yaml
zscope -c zscope.yaml --verbose

# 临时覆盖本轮扫描档位（优先级：CLI --scan-depth > YAML scan.preset > 默认 fast）
zscope -c zscope.yaml --scan-depth balanced

# 断点续扫：跳过已完成函数，继续中断的批量扫描
zscope -c zscope.yaml --resume

# 增量维护：未变更函数复用历史结果，变更函数先调和历史告警再重扫
zscope -c zscope.yaml --maintain

# 差异影响扫描（Diff Impact）：只分析受 Git 变更影响的最小入口集，并区分增量与存量发现
zscope -c zscope.yaml --diff-base origin/main --diff-head HEAD
zscope -c zscope.yaml --diff-base HEAD --diff-head WORKTREE    # 直接扫描未提交工作区变更（含暂存/未暂存/未跟踪文件）
zscope -c zscope.yaml --diff-base origin/main --diff-head HEAD --diff-path src/net --diff-path src/fs
# 若工作区与 Git 根不同，可显式指定 --diff-repo-root /path/to/git/root

# 自动入口发现（写出 entry_functions_list.json 并扫描）
zscope -c zscope.yaml --discover-entries

# 仅构建代码索引（预热缓存，不执行分析）
zscope -c zscope.yaml --build-index

# 扫描完成后导出标准 SARIF v2.1.0
zscope -c zscope.yaml --export-sarif zscope-results.sarif

# 外部 SAST 告警二次验证（导入第三方 SARIF，由 Validator 复核）
zscope --mode alert-verify --sarif cppcheck_results.sarif -c zscope.yaml

# 1.x 兼容：Joern 规则驱动模式（C/C++ 已弃用，计划 2.0 移除）
zscope --mode ruledriven -c zscope.yaml
```

**常用子命令速查**：

```bash
# 规则目录查看与自定义 YAML 规则包测试
zscope-rules list --config zscope.yaml
zscope-rules list --config zscope.yaml --language c_cpp --engine cpp_graph --json
zscope-rules show clang_cfg_use_after_release --config zscope.yaml
zscope-rules validate security-rules/acme.yaml
zscope-rules test security-rules/acme.yaml

# LLM Wiki 项目知识库管理（多格式导入、查看收据与移除）
zscope-wiki -c zscope.yaml import manuals/guide.pdf --doc-kind api_manual --scope 'src/**'
zscope-wiki -c zscope.yaml imports
zscope-wiki -c zscope.yaml remove-import <import_id>

# Review Memory 误报记忆管理
zscope-review-memory -c zscope.yaml list
zscope-review-memory -c zscope.yaml extract --enqueue
zscope-review-memory -c zscope.yaml jobs
zscope-review-memory -c zscope.yaml extract --job-id <job-id>
zscope-review-memory -c zscope.yaml replay <pattern-id> --input report.json --output replay.json
zscope-review-memory -c zscope.yaml export --output review-memory.json

# 将自包含共享对象格式 JSON 导出为兼容旧工具的完整展开 JSON
zscope-report export --input zscope_batch_report.json --output report.legacy.json --format legacy-json
```

#### Step 3：查看报告与退出码

扫描产物均写在工程根目录下：

| 文件 / 目录 | 说明 |
|---|---|
| `zscope_batch_report.md` / `zscope_batch_report.json` | 批量扫描的人类可读报告与结构化 JSON（覆盖前自动备份旧版至 `.zscope_knowledge/backups/`） |
| `report.md` / `report.json` | 单入口模式的 Markdown 与 JSON 报告 |
| `zscope_alert_verify_report.json` | `--mode alert-verify` 的外部告警验证报告 |
| `*.sarif` | `--export-sarif` 生成的 SARIF v2.1.0 文件 |
| `entry_functions_list.json` / `entry_functions_diff.json` | 入口发现或 Diff Impact 规划出的入口清单与覆盖摘要 |
| `zscope.semantics.yaml` | C/C++ 项目原语与接口语义的唯一人工权威配置 |
| `.zscope_knowledge/code_knowledge.db` | 代码索引、SVF/Saber 信号与候选证据 IR |
| `.zscope_knowledge/wiki/` 与 `imports/` | LLM Wiki 编译版本库、审计链与托管导入资料 |
| `.zscope/review-memory/` | 人工误报反馈记录、模式提议、抽取任务与审计链 |
| `.zscope_snapshots/` | 语义快照库（`snapshots.db`）、原语发现机器证据（`semantics/`）、状态库（`user_config.state.db`） |
| `.zscope_acceptance/dispositions.sqlite3` | Web/副驾驶的独立处置记录（重复标记、风险接受、后续待办，不改写验证结论） |
| `.zscope_jobs/` | 持久扫描作业与定时时间计划数据库 |

**报告三类视图**：
- `report_views.default`：默认可报告的已确认缺陷（`confirmed`）。
- `report_views.with_needs_review`：包含待人工复核观察项（`needs_review`），证据不足或无确定性反证的模型否决不会从审计中凭空消失。
- `report_views.suppressed`：经同点基线或 Review Memory 源码核验后折叠的误报记录，完整保留原始理由、构建身份与核验依据，随时可恢复。

> 默认 JSON 报告采用自包含共享对象封套以节省体积；Python 侧统一用 `zscope.reporting.json_io.read_report(Path(...))` 读取（自动兼容新旧格式），外部旧脚本可用 `zscope-report export --format legacy-json` 导出展开版。

**CLI 退出码（由 `--exit-policy` 控制，默认 `review`）**：
- `0`：扫描完整结束，且当前策略下无触发门禁的问题。
- `1`：`review` 策略下存在确认缺陷或 `needs_review` 项；`confirmed` 策略下存在确认缺陷；`legacy` 沿用旧版 issues 计数。
- `2`：已启用阶段因超时、取消或工具故障未完全结束（报告已保存并标注 `completeness=partial`；`fast` 中未启用的发现阶段不会触发 `partial`）。

---

## 配置参考（Public Config v3）

Z-SCOPE 唯一接受 **`config_version: 3`**。**YAML 所在目录就是唯一工程根目录**，所有工程内相对路径均以该目录为基准，不再接受旧版 `project.root` 或 `source_root`。所有字符串值支持 `${VAR}` / `$VAR` 环境变量展开（缺失即报错）；未知键、重复键、错误类型和跨语言字段会严格报错。

最小 C/C++ 配置示例（与 [`zscope.c_cpp.yaml`](zscope.c_cpp.yaml) / `zscope-init` 一致）：

```yaml
config_version: 3

llms:
  default:
    base_urls: ["${Z_SCOPE_LLM_BASE_URL}"]
    models: ["${Z_SCOPE_LLM_MODEL}"]
    api_key: "${Z_SCOPE_API_KEY}"
    max_tokens: 8192

project:
  language: c_cpp
  platform: linux_user
  semantics_file: zscope.semantics.yaml
  wiki:
    mode: active
    auto_maintain: true
    compiler_enabled: true
    project_brief_enabled: true
  review_memory:
    mode: active
    extraction: auto_extract
    auto_fold_verified_matches: true
  targets:
    - id: main
      compile_commands: build/compile_commands.json

scan:
  preset: fast # fast（快速）| balanced（均衡）| deep（深度，实验阶段）
```

> 顶层仅允许 `config_version`、`llms`、`project`、`scan`、`execution`、`indexing`、`concurrency`、`rules` 八个区块。日常使用只需填写模型、语言和目标；需要精细调优时在同一文档中按需追加其余区块即可。

### 1. `llms`（模型配置表，`default` 必填，可按需定义命名 profile）

| 字段 | 默认值 | 说明 |
|---|---|---|
| `base_urls` | 必填 | OpenAI 兼容端点列表；多端点自动按最闲优先分流，故障端点自动冷却 |
| `models` | 必填 | 模型名列表，按序回退；非瞬态 4xx 直接切换下一个模型 |
| `api_key` | 必填 | 鉴权密钥，建议通过 `${Z_SCOPE_API_KEY}` 注入 |
| `max_tokens` | `8192` | 单次模型响应 token 上限（不是全扫描预算） |
| `context_window` | `192000` | 模型输入+输出上下文容量；按实际端点填写，不自动猜测 |
| `model_context_windows` | `{}` | 按 `models` 中精确模型名单独覆盖上下文容量 |
| `timeout` | `120` | 单请求超时秒数（`null` 表示不限） |
| `max_retries` | `2` | 单个模型遇到 5xx/429/网络错误时的常规重试次数 |
| `retry_until_available` | `false` | 常规重试耗尽后，对瞬态错误持续重试直至恢复或任务取消 |
| `base_url_rate_limit_per_minute` | 不限 | 单端点每分钟请求数上限（60 秒滑动窗口） |
| `base_url_max_concurrent_requests` | 不限 | 单端点并发在途请求上限，与 `concurrency.llm_max_inflight` 共同生效 |
| `supports_structured_output` | `false` | `true` 时使用 `response_format` 输出 JSON，`false` 时用 tool 约束 |
| `supports_vision` | `false` | 显式声明该 profile 支持 OpenAI 兼容图像输入（供扫描版 PDF 视觉转写） |

`scan.llm_profiles` 可将 `modeling` / `analysis` / `validation` 角色分别绑定到不同 profile；Wiki 编译器固定读取 `wiki_compiler`（未定义时复用 `default`）。

### 2. `project`（工程、入口、Wiki 与 Review Memory）

| 字段 | 默认值 | 说明 |
|---|---|---|
| `language` | 必填 | `c_cpp` 或 `java` |
| `id` | 目录名 | 报告与持久化状态的工程标识 |
| `platform` | `linux_user` | 当前仅接受 `linux_user`（保留声明） |
| `targets` | 必填 | 非空目标列表，每项 `id` 必填且唯一；C/C++ 须填 `compile_commands`，Java 禁止填写。多目标可校验和保存，当前单次执行仅支持一个目标 |
| `semantics_file` | `zscope.semantics.yaml` | 仅 C/C++；项目原语语义文件路径（须在工程内） |
| `include_paths` / `exclude_paths` | `[]` | 相对工程根的源码纳入/排除目录（`include_paths` 非空时替换默认全工程扫描；不是编译器 `-I`） |
| `entry_function` / `entry_file_path` / `entry_signature` | — | 单入口模式及同名消歧字段 |
| `entry_functions_list` | — | 批量入口 JSON 路径（相对工程根），优先级高于自动发现 |
| `user_config_file` | 历史字段 | 仅用于旧 XLSX 工作簿迁移定位，运行时不再读取 |

**`project.entry_discovery`**（入口自动发现）：

| 字段 | 默认值 | 说明 |
|---|---|---|
| `enabled` | `true` | 开启自动发现（头文件公共 API、网络/IPC、线程与回调入口） |
| `search_root` | `.` | 待扫模块目录（相对工程根，须在工程内） |
| `interface_files` | `[]` | 相对 `search_root` 的 POSIX glob，限定视为公共接口的头文件 |
| `max_entries` | `2000` | 最多选出的入口数，其余标为 `deferred` |
| `max_functions` | `10000` | 候选函数枚举上限 |

**`project.wiki`**（LLM Wiki 项目知识库；旧 YAML 省略时默认 `off`，`zscope-init` / Web 新建工程默认写入 `active`）：

| 字段 | 默认值 | 说明 |
|---|---|---|
| `mode` | `off` | `off` 关闭 / `build_only` 只构建不注入 / `shadow` 仅记录不改结论 / `active` 注入验证与分析 |
| `auto_maintain` | `false` | 启用编译器时自动为文档变动触发增量编译 |
| `compiler_enabled` | `false` | `true` 启用 LLM 编译器抽取约束与背景卡；`false` 仅做确定性索引 |
| `project_brief_enabled` | `true` | 生成带出处的 L1 项目全局背景卡片 |
| `state_dir` | `.zscope_knowledge/wiki` | Wiki 状态目录（仅允许工程内相对路径） |
| `imports_dir` | `.zscope_knowledge/imports` | 托管导入文档目录（仅允许工程内相对路径） |
| `vision_llm_ref` | `null` | 扫描版 PDF 使用的视觉 profile 名称（须配置 `supports_vision: true`） |
| `vision_max_pages_per_doc` | `50` | 单份 PDF 允许视觉转写的最大页数 |
| `documents.exclude` | `[]` | 排除出 Wiki 语料的 Markdown glob |
| `documents.classify.explanatory` / `generated` | `[]` | 显式覆盖文档分类为说明文档或生成物（两者不可重叠） |
| `max_file_bytes` / `max_files` / `max_total_bytes` | `10 MiB` / `10000` / `100 MiB` | 语料文件与总容量上限 |
| `compiler_max_tokens` / `max_wall_seconds` / `max_constraints` | 不限 | 可选的 Wiki 编译局部上限 |

**`project.review_memory`**（Validator 误报记忆库；旧 YAML 省略时默认 `off`，`zscope-init` / Web 新建工程默认写入 `active`）：

| 字段 | 默认值 | 说明 |
|---|---|---|
| `mode` | `off` | `off` 关闭 / `archive` 仅归档 / `extract` 归档并抽取 / `active` 抽取并注入 Validator |
| `state_dir` | `.zscope/review-memory` | Review Memory 状态目录（仅允许工程内相对路径） |
| `project_scope` | `project` | 固定项目级隔离 |
| `extraction` | `auto_extract` | `auto_extract` 后台自动抽取；`async_cli` 由 CLI 手动触发 |
| `llm_enabled` | `true` | 是否允许抽取流程调用 LLM |
| `max_patterns_per_finding` | `3` | 单条告警最多注入的匹配模式数（设为 `0` 关闭跨点召回） |
| `max_context_tokens` | `1200` | Review Memory 提示的独立 token 预算 |
| `auto_fold_verified_matches` | `true` | `active` 模式下，经 Validator 当前源码核实的命中自动归入 `report_views.suppressed` |
| `stale_on_source_drift` | `true` | 源码漂移后停止直接复用历史模式，交由 Validator 重验 |
| `allow_direct_suppression` | `false` | 固定为 `false`，禁止 Review Memory 绕过 Validator 直接抑制跨点告警 |

### 3. `scan` 与 `execution`

| 区块与字段 | 默认值 | 说明 |
|---|---|---|
| `scan.preset` | `fast` | `fast` / `balanced` / `deep`（`deep` 为实验阶段；Java 仅支持 `fast`） |
| `scan.task` | `""` | 空串启用当前语言全部适用 Skill；非空文本收窄本次审计重点（如“只关注并发与锁顺序”） |
| `scan.llm_profiles` | 全 `default` | 映射 `modeling` / `analysis` / `validation` 到 `llms` 命名 profile |
| `scan.reproduction` | `off` | `off` 关闭；在 Linux C/C++ 目标设为 `auto` 时，对高危未决内存/整数候选尝试受控 ASan/UBSan/TSan 动态复现（未复现绝不视为安全反证；副驾驶作业默认以静态模式运行） |
| `scan.focus` | `[memory, resources, async_lifecycle]` | 保留意图声明，当前尚未驱动执行过滤 |
| `execution.timezone` | 无 | IANA 时区（如 `Asia/Shanghai`）；填写 `stop_at` 时必填 |
| `execution.stop_at` | 无 | 本地 `HH:MM`，解析为下一次有效停止时刻（用于 CLI 与新建持久作业；`resume` 不重新套用） |
| `execution.max_workers` | 无 | 统一并发默认值，显式 `concurrency` 子项优先 |

### 4. `indexing`、`concurrency` 与 `rules`

**`indexing`**：
- `backend`：C/C++ 支持 `unified` / `clang` / `regex`；Java 支持 `java_unified` / `java_source` / `joern`。
- `compile_flags`（仅 C/C++）：把工程原始 GCC/特定编译参数适配到 Clang/SVF，且仅重编受影响的 TU：
  ```yaml
  indexing:
    compile_flags:
      strip_flags: [-mpreferred-stack-boundary=4]       # 完整单 token
      strip_flag_pairs: [--param]                       # 选项 + 独立操作数双 token
      replace_flags: { -march=native: -march=x86-64 }
      extra_flags: [-DSTATIC_ANALYSIS]
  ```
- `clang.frontend`（仅 C/C++）：`auto`（优先 `zscope-clang-indexer` 批量工具，不可用或失败 TU 回退 clangd LSP）/ `batch`（严格批量）/ `lsp`。
- `svf`（仅 C/C++）：支持 `scope`（`auto`/`entry`/`full`）、`entry_depth`（默认 4）、`max_selected_tus`（默认 200）、`fallback`（`full`/`skip`）、`groups_file`、`always_include`、`exclusive_pools`、`shared_pools`、`heap_limit_mb`（默认 8192）、`timeout_seconds`（默认 1800）。
- `java`（仅 Java）：`structure_frontend`（`auto`/`spoon`/`javaparser`/`builtin`）、`signals`（`joern`/`sootup`/`wala`/`codeql`，默认 `[joern]`）、实验用 `extractor_command` / `provider_commands`。
- `tools`（可选）：显式覆盖本地工具路径（C/C++：`clangd`、`clang_indexer`、`gclang`、`get_bc`、`llvm_link`、`svf_bin_dir`；Java：`joern.command`/`host`/`port`/`heap`）。省略时自动从 Portable 包或 `PATH` 定位。

**`concurrency`**（均为正整数，按需覆盖）：

| 字段 | 默认值 | 说明 |
|---|---|---|
| `entry_workers` | `4` | 并行分析入口数 |
| `validator_workers` | `2` | Validator 并发验证线程数 |
| `evidence_completion_workers` | `2` | 并行证据准备与确定性补证线程数 |
| `index_workers` | `4` | 索引阶段并行度 |
| `wiki_compiler_workers` | `4` | Wiki 编译并发度 |
| `hierarchical_workers` | `min(validator_workers, 8)` | 仅 C/C++；`deep` 分层发现并发上限 |
| `svf_workers` | 自动 | 仅 C/C++；按机器内存预算自适应收敛 |
| `llm_max_inflight` | `4` | 进程级 LLM 并发上限 |
| `investigator_workers` | `1` | 内部调查子代理并发 |

**`rules`**（可选）：

```yaml
rules:
  packs: [security-rules/acme.yaml]   # YAML 规则包（相对工程根）
  providers: [acme_rules]             # Python Provider 入口名
  enabled_ids: []                     # 显式启用默认关闭的实验规则
  disabled_ids:                       # 禁用指定确定性规则（优先于 enabled_ids）
    - clang_cfg_use_after_release
```

> 禁用某条规则只关闭对应确定性检测器，不会屏蔽 SVF/Saber、Joern 后端信号或 LLM 独立发现；扩展开发契约见 [规则开发与治理](docs/development/rules.md)。

### 配置迁移

从旧版 v2 升级到 v3 时，请勿直接把版本号改成 3，而是使用迁移命令自动转换并保留原有模型、规则、Wiki 与并发设置：

```bash
zscope-config migrate --input /path/to/project/old-zscope.yaml \
  --output /path/to/project/zscope.yaml
zscope-config validate --config /path/to/project/zscope.yaml
zscope-config prepare --config /path/to/project/zscope.yaml
```

- 自动将 `scan.depth` 转为 `scan.preset`（旧 `quick`/`overnight` 转为 `fast`/`deep`）、`project.compile_commands_path` 转为 `project.targets[0].compile_commands`。
- 输出文件必须直接放在原工程根目录，不会覆盖源文件；旧 v2 使用相对 `project.root` 时需附加 `--legacy-working-directory <原执行目录>`。
- 无版本或 v1 配置请用 `zscope-init` 生成新配置后对照本节手动迁移；C/C++ 工程迁移配置后仍需完成 `zscope.semantics.yaml` 的原语审阅。

### 内置 RuntimeSpec 与高级/实验性能力

- **内置 RuntimeSpec**：Agent 拓扑、内部预算、缓存与报告策略由随包的 `zscope/config/runtime_defaults.yaml` 统一管理，不暴露在用户 YAML 中。开发调试如需覆盖，须同时设置 `Z_SCOPE_DEVELOPER_MODE=1` 和绝对路径 `Z_SCOPE_RUNTIME_SPEC`。
- **多目标与受限跨 TU 链接记录（`zscope-link-record`）**：当工程包含多个可执行体（如多个 `main()` 导致 SVF 强符号冲突），或需要启用受限跨 TU 对象协议分析时，可在 Linux/WSL 工程根目录显式记录真实链接关系（保存至 `.zscope-link-targets/`）：
  ```bash
  zscope-link-record --project-root . --compile-commands build/compile_commands.json -- \
    clang build/a.o build/b.o -o build/app
  ```
  源码、头文件或编译参数变动后需重新记录。支持范围与边界见 [代码检索与后端](docs/modules/retrieval-backends.md#已观察链接目标与受限跨-tu)。
- **默认关闭的实验性协议规则**：包含受限对象生命周期/单槽池协议（`object_protocol_path`）、非原子引用计数、自定义整数句柄表、读/排他锁覆写核验、有限 C++ RAII 清理，以及受限 Linux glibc `pthread` 回调、单工作者队列、条件等待与延迟取消清理等能力。这类规则默认关闭，可通过 `rules.enabled_ids` 显式启用，相关业务前提集中在 WebUI「业务前提验收」中统一确认；详细边界见 [分析流水线](docs/modules/analysis-pipeline.md)。
- **受控动态复现**：默认关闭（`scan.reproduction: off`）；设为 `auto` 时仅对 Linux C/C++ 单编译实例且含自身 `main` 的未决高危候选尝试隔离复现，产物写入快照目录 `reproductions/`，未复现或构建失败绝不作为安全反证。

---

## Agent 分析工具与 MCP 接口

### 运行时分析工具

Z-SCOPE 向分析与验证 Agent 暴露一套统一、带严格 `ToolPolicy` 校验与审计日志的只读工具集（不同后端通过返回信封的 `coverage`/`status` 表达能力差异，不改变工具词汇）：

| Agent 工具 | 单工程 MCP 名称 | 用途 |
|---|---|---|
| `search_code` | `zscope.code.search` | 搜索符号并返回稳定 `symbol_id`；`scope=text/files` 支持字面内容与路径检索 |
| `read_code` | `zscope.code.read` | 按 `symbol_id` 或工程相对路径+行范围读取带绝对行号的源码 |
| `get_semantic_context` | `zscope.semantic.context` | 读取函数快照，或查询 `build_contexts` 与精确实例的 `program_facts` |
| `query_code_graph` | `zscope.graph.query` | 查询直接调用、引用、回调注册与解析出的间接调用关系 |
| `trace_data_flow` | `zscope.flow.trace` | 基于真实 def-use/CFG 或 Joern 证据追踪有界数据流路径 |
| `query_static_findings` | `zscope.findings.query` | 查询已冻结的 CandidateLedger 与后端静态信号（不触发新扫描） |
| `search_project_knowledge` | `zscope.wiki.query` | Wiki 启用时开放：检索项目文档章节与已编译约束 |
| `read_knowledge_section` | `zscope.wiki.read_section` | Wiki 启用时开放：按 `docref_*` 分页读取指定文档章节 |

### 两种 MCP 接入模式

1. **多工程副驾驶 HTTP MCP（`zscope-serve` / `zscope --serve`）**：
   - 无需预先准备 YAML，单端口同时托管 WebUI 与 `/mcp`，面向 Claude Code / Codex / OpenCode 等 Coding Agent。
   - 完整覆盖工程浏览与创建、模型配置与测活、入口预览、编译库生成与两级预检、对话式原语发现与审阅、Wiki 文档导入与检索、Review Memory 质检/推翻/升级、扫描规划与定时预约，以及告警分页查询、证据阅读与反馈回写。详见[方式一：Coding Agent 副驾驶模式](#方式一coding-agent-副驾驶模式推荐)。

2. **单工程 MCP Server（`--mcp-stdio` / `--mcp-http`）**：
   - 绑定单个已配置好的 `zscope.yaml`，支持三种权限 profile：`default`（完整工具与持久作业控制）、`read_only`（只读代码/缓存查询，不触发扫描或索引构建）、`candidate_blind`（盲调查模式，禁止读取 findings 与报告）。
   - 除上表证据与 Wiki 工具外，`default` profile 还提供 `zscope.config.prepare`、`zscope.knowledge.query`、`zscope.entries.discover`、`zscope.scan.run/status` 与 `zscope.jobs.list/events/result/cancel/resume` 等管理工具，并暴露 `zscope://reports/latest`、`zscope://rules/effective`、`zscope://config/preparation` 等只读资源。

```bash
# 本地 stdio MCP（适合 IDE / Codex / Claude Desktop 本地集成）
zscope -c zscope.yaml --mcp-stdio

# 只读盲调查模式（不启动后端索引、不暴露告警与报告）
zscope -c zscope.yaml --mcp-stdio --mcp-profile candidate_blind

# 单工程 Streamable HTTP MCP（远程绑定必须配置 token 环境变量与客户端 IP 白名单）
export ZSCOPE_MCP_TOKEN="replace-with-strong-token"
zscope -c zscope.yaml --mcp-http --mcp-host 127.0.0.1 --mcp-port 8765 \
  --mcp-auth-token-env ZSCOPE_MCP_TOKEN --mcp-client-allowlist 127.0.0.1
```

只读权限矩阵、缓存边界与 Windows → WSL 项目级 Codex `.codex/config.toml` 示例见 [只读 MCP 与 Codex 接入](docs/guides/mcp-read-only.md)。

---

## 后端能力对比

| 特性 | `regex`（C/C++） | `clang`（C/C++） | `unified`（C/C++ 默认） | `java_source` / `java_unified`（Java Preview） |
|---|---|---|---|---|
| 外部依赖 | 无 | `zscope-clang-indexer` 或 `clangd >= 20.1` | Clang 工具链 + 配套 LLVM 18 + SVF 3.2 | JDK 21、Maven、SootUp/WALA；默认信号含 Joern |
| 源码与类型精度 | 正则匹配 | AST 精确 | AST 精确 | Spoon / JavaParser 源码级精确 |
| 调用图 | 不支持 | 直接调用 | 直接 + 间接（SVF Andersen 指针分析） | 完整方法调用图 |
| 值流 / 污点信号 | 不支持 | 不支持 | SVF Saber（泄漏 / UAF / 双重释放等） | SootUp / WALA / Joern 数据流信号 |
| SVF 入口裁剪 | 不适用 | 不适用 | 支持入口聚类、符号闭包、互斥/共享 pool 与按需回退 | 不适用 |
| 规则目录控制 | Regex 规则受 `disabled_ids` 控制 | Clang AST/CFG/Matcher 与 Graph 规则受控 | 确定性规则受控；SVF/Saber 信号保持 `backend_signal` | Java 本地规则受控；后端信号保持 `backend_signal` |
| 内存占用 | 极低 | 中 | 中高（随内存预算自适应控制） | 中高（JVM） |

---

## 数据安全与审计留痕

1. **凭据隔离**：推荐通过环境变量注入 API Key；副驾驶模式将项目模型凭据保存在 Linux 当前用户的 `~/.zscope/envs/<project_id>.env`（`0600` 权限），工程 YAML 与最近工程列表均不保存明文密钥。
2. **快照持久化与报告热备份**：语义快照、单函数结果与作业状态均持久化到 SQLite；覆盖 `zscope_batch_report.json` 前自动按时间戳归档旧版本至 `.zscope_knowledge/backups/`。
3. **证据可溯源**：规则、图分析与后端信号的 `source`/`sink`、路径切片及资源/锁事件均沉淀至 `code_knowledge.db` 与报告元数据；每条告警带稳定指纹与构建身份，便于跨版本比对、CI baseline 与复核。
4. **人工决策可治理**：误报基线、Review Memory 模式、业务前提回答与验收处置分层持久化并附哈希审计链，修改冲突时保留草稿并提示重新核对，不静默覆盖。
5. **调用成本与会话可审计**：`ScanTokenUsageLedger` 逐次记录 prompt/completion token、重试与工具调用统计；`--verbose` 录制完整工具交互至 `.zscope_conversations/`，事件字典见 [会话事件说明](docs/development/conversation-events.md)。
6. **网络与工具暴露面收敛**：`ToolPolicy` 统一拦截敏感路径与越界文件读取；远程 HTTP 服务默认强制鉴权与来源检查。

---

## 开发与测试命令

> **环境要求**：测试与质量检查**一律在 Linux 环境执行**；Windows 开发请进入 WSL2 Linux 虚拟环境执行，不要使用原生 Windows Python 形成测试结论。

```bash
# 安装开发依赖
python -m pip install -e ".[dev]"

# 代码格式化、严格类型检查与全量字节码编译检查
black zscope/ --line-length 100
python -m mypy zscope
python -m compileall -f -q zscope scripts test tests

# 运行单元测试与文档契约测试
python -m pytest
python -m pytest -q tests/test_agent_docs.py tests/test_release_contract.py

# WebUI 第一方资源改动后离线刷新摘要锁；浏览器端复核需安装 .[browser-test] 与 chromium
python scripts/portable/web_assets.py --refresh-first-party
python -m pytest -q tests/test_issue_markdown.py tests/test_markdown_report_browser.py

# 存量质量基线与密钥审计
python scripts/check_mypy_baseline.py
python scripts/check_black_baseline.py
python scripts/scan_git_history_secrets.py --current-only

# Benchmark 卫生检查与无 LLM 离线 smoke
python scripts/check_benchmark_hygiene.py
zscope-benchmark run --language c_cpp --mode smoke
zscope-benchmark run --language java --mode smoke

# 正式 Range Benchmark（至少 5 轮；C/C++ 在 Windows 下自动转入 WSL）
zscope-benchmark run --language c_cpp --mode formal --runs 5

# 外部 Benchmark 协议与工具可用性评测
python scripts/external_benchmark.py run-prepared --suite-root benchmarks/external/workspace/<suite> --condition candidate_layer --run-kind smoke
python scripts/evaluate_tool_use.py --emit-template /tmp/zscope-tool-use-traces.jsonl
python scripts/evaluate_tool_use.py --traces /tmp/zscope-tool-use-traces.jsonl --output /tmp/zscope-tool-use-score.json
python scripts/agent_plan_evaluation.py --help
```

详细评测协议见 [Benchmark 模块说明](docs/modules/benchmarking.md)。

---

## 更新日志

### v1.3.6

完整说明见 [v1.3.6 发布说明](docs/releases/v1.3.6.md)。

- **大仓 C/C++ `unified` 索引协议 v3、内容寻址压缩存储与真增量发布**：原生批量前端升级至 `zscope.clang-facts.v3`（gzip JSONL + TU 级路径/结构布局/目标共享字典 + 函数级完整规范化值字典），KnowledgeDB 升级至 schema v20，新增内容寻址表 `fact_blobs` 供 `compilation_facts` 与 `function_program_facts` 共享并读时验证正文 SHA-256；批量发布重构为单遍流式原位原子增量更新（仅替换变更实例与受影响导航文件，增删编译数据库条目时复用未变实例正文并刷新收据，提交前由独立校验器并行复核依赖）；`frontend: auto` 仅将失败/受限编译数据库 TU 回退 LSP；解耦 Clang Batch 并发预留（默认 2 GiB）与单进程 OOM 上限（默认 8 GiB）；隔离 Clang 预处理环境与 gllvm/Bitcode、`SVF_EXTAPI` 环境指纹，并跳过开库无条件全表宏迁移更新。
- **Bitcode 增量缓存修复、单遍并行 `llvm-nm` 与 SVF 百万行内存治理**：修复系统 Clang 资源头 `__has_include_next` 导致的 Bitcode 缓存大面积失效（支持严格等价 native 探测复用、资源头正向转发核验与同版本原生探测采集）；`LlvmNmSymbolReader` 改为单遍并行（精确区分弱未定义 `w`/`v`）并持久化 TU 符号摘要；重校 WPA/Saber 内存预检因子（默认 450 / 550）并按 `.bc` 字节预算动态分簇；超 300 TU 且存在明确入口时在 `auto`/`entry` 模式默认启用 `lazy_bitcode` 及一轮有界缺失符号补编，并在 `bitcode_manifest.json` 输出 `memory_budget_skips` 与 `symbol_coverage`；WPA 与 Saber 各 checker 共用统一内存准入池并发调度。
- **C/C++ 静态候选精确率与 Validator 协议验证增强**：增强带空指针守卫/诊断的跨 TU 阻塞锁转发与条件/尝试加锁（`possible_locks`）识别；同函数共享访问主候选规范收敛并优先锚定无锁侧（其余冲突归入 `additional_accesses`）；函数退出泄漏结合完整编译事实识别静态存储结构体成员等持久槽位；固定全局数组在索引前重赋值时跳过误报；`error_probe_can_return_success` 跨 TU 核验同一被调构建内同一对象 USR 并绑定被调缓存摘要；补齐路径状态键竞争（3 条规则）、事件队列漏唤醒与信号路径死锁规则的结构化协议验证义务与源码 witness 位置校验。
- **未提交工作区 Diff 扫描、副驾驶配置补丁与阶段可观测性**：`--diff-head` / MCP `diff_head` 支持 `WORKTREE`（覆盖已暂存、未暂存与未跟踪源码/头文件）；副驾驶新增 `zscope.config.get` 与 `zscope://config/{schema,reference/c_cpp,reference/java}` 资源、`zscope.config.apply(patch=...)` 增量深合并补丁与 `readiness` 配置快照；`project.entry_discovery.max_entries` 默认上限提升至 `2000`；后台扫描实时上报 `indexing_clang` / `indexing_bitcode` / `indexing_svf_wpa` / `compiling_wiki` / `discovering_entries` 等阶段事件，`zscope.scan.status` 默认附带 `scanner.log` 尾部日志。

### v1.3.5

完整说明见 [v1.3.5 发布说明](docs/releases/v1.3.5.md)。

- **`fast` 与 `balanced` 档位大幅强化**：重构项目级静态发现与同位点报告聚合（保护近邻独立资源、显著降低跨引擎重复告警），新增 V0 后置严格 1:1 镜像规则共享验证、修复 `calloc` 乘积溢出跨行/非数值误报与拷贝长度证据；`balanced` 引入跨编译实例共享 Validator 队列、V1 局部确定性反证直拒、V2 索引定向补证，以及全面优化的 V3 自主调查闭环（固定工具 schema、高水位前缀折叠、终态内联登记证据、首轮预取候选与小函数/宏定义、定向并发/调用方编译证据与截断恢复）。
- **`deep` 档位状态如实标注**：`deep` 分层契约摘要与候选盲态主动发现继续处于**实验阶段**，正在持续收敛组合层开销与噪声，日常推荐优先使用 `fast` 或 `balanced`。
- **LLM Wiki 项目知识库完整落地**：新增 PDF/DOCX/HTML/XLSX/CSV/TXT/RST/AsciiDoc 多格式托管导入与扫描版 PDF 可选多模态视觉转写；落地 L1 项目全局背景卡片（支持人工钉选）、L2 按路径/符号/缺陷族检索的作用域约束与 L3 Agent 只读查文档工具；`zscope-init` 与 Web 向导默认开启，旧 YAML 兼容保持关闭。
- **Review Memory 误报记忆库完整落地**：新增人工误报理由实时质检与 `local_only` 防污染分流、后台抽取与源码冲突预警，以及「同点精确抑制 → 代码漂移自动复检 → 跨点核验折叠到 `report_views.suppressed`」三级闭环，支持一键恢复（`overturn`）与显式升级为 Wiki 约束、背景卡片或 C/C++ 待审原语。
- **Web 仪表盘全面焕新与引导增强**：支持无配置直接启动与三步创建工程向导；重构八大一级工作区导航、顶部引导条、全新问题工作台（系统结论与验证状态双维度展示、快捷键与折叠结构化证据）与中文规则目录；支持持久化扫描任务与跨午夜每日定时窗口。
- **新增 Coding Agent 副驾驶模式与自适应执行底座**：新增 `zscope-serve` / `zscope --serve` 单端口托管 WebUI 与无配置多工程 HTTP `/mcp`，随包提供引导 Prompt 与 `zscope-assistant` Skill；支持项目级 env 安全持久化（`~/.zscope/envs/<project_id>.env`）、`indexing.compile_flags` 编译参数适配、两级构建预检、真实链接记录驱动的 SVF 多目标分组、对话式原语审阅与跳过、硬件/规模自适应并发规划（`AdaptiveSpecPlanner`）与 LLM 双向探速。

### v1.3.2

以下记录 v1.3.2 早期及主线同步能力，详见 [v1.3.2 发布说明](docs/releases/v1.3.2.md) 与 [2026-11-02 主线同步](docs/releases/v1.3.2.md#2026-11-02-主线同步)。

- **LLM Wiki 初版底座**：新增 `zscope/wiki` 子系统与 `zscope-wiki` CLI，支持仓库说明性 Markdown 分类切分、不可变 revision 发布与损坏回退原文摘录查询。
- **自适应语义发现与 Validator v3**：收敛为 V0–V3 分层验证协议，保留完整 reasoning 并新增 `user_rebuttal` 人工复议字段；Agent 与单工程 MCP 工具收敛为 6 个核心证据导向工具。
- **配置 v3 与项目原语独立化**：推出 `config_version: 3`（以 YAML 父目录为唯一工程根）与 `zscope.semantics.yaml`，分离原语发现与正式扫描；内置 RuntimeSpec 管理内部策略，`rules.disabled_ids` 统一治理确定性规则。
- **Clang 批量索引与 SVF 链路性能**：新增源码构建的 `zscope-clang-indexer` 批量前端、按 use-site 身份解析派生引用与 SVF 懒构建/内存预算内并行执行。
- **Linux Portable 四包发布与 Python 3.13 基线**：按架构（`x86_64`/`aarch64`）× 语言（`cpp`/`java`）交付解压即用 portable 包，Python 最低要求升至 3.13、SQLite 最低要求明确为 3.8.10.2。

### v1.3.1
- **版本与 Python 门禁**：包版本、CLI/MCP/Web 同步到 `1.3.1`，Python 3.9–3.14 使用独立带哈希约束和真实解释器 CI。
- **离线交付**：新增签名校验的一键安装器、CPython 3.13 应用包、按语言拆分依赖包、SBOM、许可证与升级/回滚布局。
- **Java Preview**：迁入 Java source/java_unified 索引、SootUp/WALA/Joern 信号接口、48 条本地规则和 58 条 truth（覆盖 49 个规则 ID）/54 个入口的结构 benchmark；`c047dca` 上已归档首个五轮 Preview LLM 基线，但不参与 v1.3.1 C/C++ 发布门禁。
- **统一规则扩展**：新增 `rule_pack_version: 1` YAML 校验、`zscope.rule_providers` entry point、语言隔离、重复 ID/未知 Skill 失败以及 `zscope-rules list|validate|test`。
- **候选生命周期 v3.3**：项目事实、结构化安全义务、validation group、occurrence alias 和 canonical outcome 进入单一流水线；正常完成时不允许残留 `pending`、`requested`、`running` 或 `validation_not_completed`。
- **确定性证据闭环**：新增 guard/边界、所有权/生命周期、锁/HB、调用契约等 proof provider。完整正向 proof 直接确认，完整反证才允许拒绝，证据冲突或缺失保守进入一个组级 `needs_review`。
- **低噪声根因投影**：`FindingRoot v1` 按结构化对象、sink/exit、decision region、代码和 proof 上下文投影 primary/alias，保留全部 occurrence 与 provenance，不使用 LLM 文本去重隐藏告警。
- **Validator token 收敛**：`ValidatorEvidenceSlice v2`、类型化补证、项目事实复用和最多两响应协议消除重复上下文及无边界浏览。五轮正式 Range 冷扫描 tokens 中位数为 1.324M。
- **发布门禁与证据**：五轮 WSL、自动入口发现、unified+SVF、GLM-5.1 正式扫描均完成 88/88 入口并通过硬门槛；Confirmed TP 中位数 89、raw FP 中位数 2、含复核 TP 固定 134。聚合和哈希清单保存在 `docs/reports/benchmarks/v33_release_final2_glm51_20260810/`。

### v1.2
- **版本号刷新**：包版本、README、架构文档和 Web 默认展示同步到 `1.2`。
- **Diff impact 精细化**：`--diff-repo-root`、重复 `--diff-path`、`project.diff_impact`、按 intent 的 caller 搜索深度、按需 `llm_triage`、`coverage_summary` 与 `function_coverage` 共同约束扫描 root，不再把所有反向外部路径都当成独立入口。
- **Unified/SVF 性能增强**：SVF entry scope 默认上限收敛为 200 TU，新增入口聚类布局缓存、bitcode/link manifest、互斥/共享 bitcode pool、link variant 记录和重复符号审计，批量入口可先共享 Clang 索引再延迟运行 SVF。
- **Clang 与 KnowledgeDB 增量鲁棒性**：Clang 后端用文件哈希跳过未变 TU，清理删除文件及其关联缓存，持久化 macro 定义；KnowledgeDB 增加调用图查询缓存、WAL/per-thread connection 和删除 TU 影响分析。
- **LLM 与验证链路提速**：LLM profile 支持多个 `base_urls`、每 endpoint RPM/并发上限、429/5xx cooldown 与累计 token 统计；Validator 增加 compact evidence fast-path、并行验证、entry-root retry 和更宽容的 JSON 解析；alert-verify 也可并行复核。
- **候选与去重精度增强**：本地/Clang/图候选新增或细化 fd 类型/编码契约、协议版本过滤、EAGAIN/EINTR 无预算重试、协议元素数与字节数错配、宏锁 no-op、部分资源重试失败清理等形态；语义去重继续使用类别家族、资源签名和 root-cause key 控制合并边界。
- **Benchmark 审计协议补强**：range ground truth 仍为 version 13 / 121 个有效漏洞；`zscope.benchmark.v3` 增加 false-positive audit 分类、duplicate-of-matched 拆分、suite-specific FP 审计规则和 benchmark 泄漏守卫。

### v1.1
- **版本号刷新**：包版本、README、架构文档、Web 默认展示和根配置样例同步到 `1.1`。
- **Diff impact 扫描落地**：新增 `--diff-base` / `--diff-head` / `--diff-path`，从 git diff 映射变更函数，按语义义务选择扫描 root，输出 `entry_functions_diff.json`、覆盖摘要和路径过滤 metadata，并在报告中标注增量、存量和影响待确认。
- **最终报告语义去重**：`reporting.semantic_dedup` 新增程序化同根因合并和可选 LLM 判重；报告保留 `semantic_dedup_summary`、`duplicate_sources`、`alternate_evidence`、`dedup_decisions`、`category_family` 与 `resource_signature`。
- **协议/运行时类候选扩展**：候选层新增对象发布顺序、语义单位错配、字节序逻辑、reader/global/slot/shared-memory race、lost wakeup、状态机、signal deadlock、callback self-destroy、文件类型验证和 FD 表示契约等规则。
- **Deep Worker 与预算控制细化**：新增 `subagent_max_turns`、`subagent_ticket_timeout`、`subagent_spawn_allowlist`、`subagent_skill_llm_refs`、`subagent_skill_efforts` 和 `tool_audit_log` 配置；风险预算会识别 thin facade 与 protocol/runtime callee，扩大必要的直接 callee 扫描。
- **Benchmark v13**：range ground truth 升级到 version 13，当前包含 121 个有效漏洞；评分协议支持把已命中 TP 的重复报告从有效 FP 中区分出来，并能读取嵌套 evidence location anchor。

### v1.0
- **首个正式发布版本**：版本号统一为 `1.0`，README、架构文档、Web 前端和 MCP `serverInfo.version` 同步展示 v1.0。
- **架构模块拆分完成**：原先集中在 `Analyzer` 与 `zscope/core/*.py` 的职责拆分到 `zscope/core/analysis/`、`zscope/core/candidates/`、`zscope/core/validation/`、`zscope/reporting/`、`zscope/common/issue_identity.py`、`zscope/memory/`、`zscope/semantics/`、`zscope/tools/` 和 `zscope/orchestration/`。
- **候选流水线稳定化**：`CandidatePipeline` 统一收集 local / graph / backend candidates；Clang AST/CFG、SVF value-flow、Joern CPG、KnowledgeDB call-edge 与用户语义 overlay 都进入同一 evidence-only 候选面。
- **稳定缺陷身份落地**：`canonical_issue_key`、`stable_issue_fingerprint` 与 source context fingerprint 统一服务报告去重、ReviewMemory、SARIF partial fingerprints、baseline 命中和 benchmark 匹配。
- **验证与反馈闭环收敛**：`ValidationRunner`、`ValidationPipeline`、`ReviewMemory` 和 `ReportAssembler` 明确分层；`verified` / `rejected` / `uncertain` / `needs_review` / `unvalidated` 的报告与 Web 复核语义保持一致。
- **Web 与用户配置工作簿升级**：Dashboard 增加项目配置、用户配置工作簿、看板和配置告警视图；`GET/POST /api/user_config/workbook`、`POST /api/user_config/workbook/import` 与下载接口支撑 `user_config.xlsx` 作为人工配置入口。
- **MCP 暴露面加强**：stdio MCP 保持本地集成；实验性 Streamable HTTP MCP 增加 bearer token 环境变量、客户端 allowlist、loopback 检查和 `ToolPolicy` 审计。
- **Benchmark 体系扩展**：range fixture 当前 ground truth version 10，包含 93 个有效漏洞；外部 benchmark harness 输出 `zscope.benchmark.v3`，记录双视图指标、matched pairs、stable identity、cost、trajectory 和多 trial 稳定性。

### v0.6.0
- **证据优先候选流水线成型**：新增 `DeterministicCandidateGenerator`，以通用 C 语言模式生成带 `candidate_id`、`dedup_key`、source/sink、正反证据和 `evidence_pack` 的候选，覆盖整数/边界、资源生命周期、时序内存、栈逃逸、空指针、锁与共享状态、格式串、命令注入和 stale fd/mmap 等问题。
- **跨函数图候选补强**：新增 `GraphCandidateGenerator`，从调用图、锁区域、生命周期协议和 liveness 形态中生成候选，覆盖跨函数递归锁、锁顺序反转、错误清理契约、线程参数生命周期、全局容器生命周期、timer/pipe 等级联等待和 stale tree/list 链接。
- **后端信号进入同一报告链路**：Unified 后端产生的 SVF/Saber/KnowledgeDB 信号会被规范化为 `backend_signal` 候选，与本地规则和 LLM finding 一起进入 CandidateLedger、Deep Worker、Validator、去重和报告输出。
- **风险自适应预算**：新增 `RiskBudgetPlanner`，把配置中的最大递归、预建模、图遍历和 Deep Worker 数量转为每入口 `effective_budget`，并在报告 metadata 中保留 `budget_scores` 与 `budget_reasons`，让低风险函数更轻量、高风险函数保留深挖空间。
- **KnowledgeDB schema v7 与 Inspection IR**：`code_knowledge.db` 新增 `ir_statements`、`ir_resource_events`、`ir_lock_events`、`ir_shared_accesses`、`ir_path_slices` 和 `function_contracts`，用于保存候选证据、路径切片、资源/锁/共享状态事件及评分组件。
- **三态验证与评分分层**：Validator 支持 `verified` / `rejected` / `uncertain`，Analyzer 计算 `final_score` 与 `score_components`。高分结果进入 `issues`；`needs_review`、`uncertain` 和验证失败的候选进入 `metadata.audit_observations`，默认不触发 CI 失败。
- **报告视图、根因去重与 SARIF 导出**：新增 `report_views.default` / `report_views.with_needs_review`，当时通过根因级去重合并重复 finding；CLI 新增 `--export-sarif`，可把完成后的 Z-SCOPE 报告导出为 SARIF v2.1.0。该去重链路在 v1.0 已统一到 `zscope/common/issue_identity.py`。
- **人工反馈闭环落地**：`UserConfigStore` 新增 `finding_suppressions` 与 `finding_baselines`。Web 仪表盘支持六种验证状态，并会把 `rejected` 写成误报抑制，把 `validated` / `needs_review` / `uncertain` 写成 baseline，后续扫描自动过滤或调整评分。
- **用户配置工作簿与推断链路**：移除批量 `prompt_autofill` 流程，新增 `user_config.xlsx`、`UserConfigWorkbook` 和 `--infer-user-config`。系统可推断 resource/lock API、多对多配对、dispatcher 分支、module lifecycle、pointer target 与 function intent，并在扫描时只注入相关配置片段。
- **入口发现结果落盘**：`--discover-entries` 会把候选入口、exposure、reasons、confidence 和审计提示写入项目根目录 `entry_functions_list.json`；`entry_discovery.search_root` 可把发现范围限制到指定目录（支持相对路径，固定基于 YAML 所在工程目录解析，且必须位于工程之内）。
- **Range benchmark 回归体系扩展到 v6**：`test/range` 新增全局容器注册生命周期、scheduler/pipe 复合并发失败、嵌套 child-list 清理、AVL key 截断/陈旧节点和宏门控锁场景，总漏洞数提升到 45 个，并由 pytest 回归用例约束确定性候选覆盖率。
- **索引与构建鲁棒性补强**：Clang/regex 内部源码检索支持更多 C 声明修饰并附带声明/实现前导注释块，帮助 Agent 看到头文件契约；SVF bitcode 构建自动注入兼容 flag，并支持 `svf_scope` 入口裁剪、`llvm-nm` 符号闭包和 `bitcode_scope_<group>.json` 审计计划；Deep Worker 会接收结构化 evidence，Validator 输出兼容旧 `is_valid` 与新 `verdict` 格式。

### v0.5.0
- **全架构重构与扁平化**：扁平化了冗余的 `zscope/zscope` 目录结构，统一通过 `pip install -e .` 安装，更贴合标准 Python 打包规范。大幅强化三库同源（`code_knowledge.db`, `snapshots.db`, `user_config.db`）的底层持久化隔离与可观测性。
- **声明式工作流与智能体编排**：引入 `workflows/` 机制（如 default/maintain/resume 工作流）和基于 Markdown Frontmatter 的 `AGENT.md`/`SKILL.md` 契约。`zscope/workflows/*.yaml` 现在驱动实际执行步骤和 Agent 编排，报告 metadata 会记录 `workflow_progress` 与当前步骤。
- **Task 驱动的 Skill 选择**：`vulnerability_analyzer.task` 现在会解析用户关注点并限制本轮启用的漏洞挖掘 Skill。Agent 契约注入、Deep Worker 工单规划和最终 finding 过滤都遵循同一组 active skills，从源头减少用户不关心类别的检出。
- **批量 custom_prompt 自动补齐（历史能力）**：v0.5 曾提供 `zscope-prompt-autofill` 与 `PromptAutofillExecutor`，用于在批量扫描前补齐 `entry_functions_list` 中缺失或过短的 `custom_prompt`。该链路在 v0.6 已由 `user_config.xlsx` 与 `--infer-user-config` 取代。
- **C 内存/并发确定性候选层**：新增通用候选生成与证据包路径，覆盖边界/整数、资源生命周期、时序内存、栈逃逸、锁与共享状态等高价值缺陷，并接入 Deep Worker、Validator、报告分层和回归评测。
- **CLI Workflow 自动映射**：`--maintain` 自动选择 `maintain.yaml`，`--resume` 自动选择 `resume.yaml`。`analysis.workflow_name` 是运行时内部字段，禁止写入 `zscope.yaml`；两种 CLI 模式互斥，CLI 会提前拦截非法组合。
- **Deep Worker 启发式任务规划**：引入 `SubAgentOrchestrator`，基于启发式自动探测函数内的分配、拷贝、加锁等关键操作，先全量收集候选点，再按风险和预算下发给聚焦型 `Deep Worker`。未执行候选、失败/invalid/partial Worker 结果都会回传给主 Agent，避免预算截断造成静默漏检。
- **智能入口点自动发现**：使用 `--discover-entries` 时，`EntryDiscovery` 扫描公共头文件 API、通信 IPC 接口、线程入口、注册回调和标准 IO 输入源。`signal` / `sigaction` 的处理函数及 `atexit` / `at_quick_exit` / `on_exit` 的退出回调作为 `callback` 入口；支持源码可解析的嵌套函数封装和参数转发，信号回调保留异步信号审计上下文。
- **原生支持 MCP (Model Context Protocol)**：内置本地 MCP stdio Server (`--mcp-stdio`)，对外暴露了 Z-SCOPE 专有的 `CodeIndex` 结构化查询、语义快照索引等能力，允许第三方 MCP 客户端（如 Claude Desktop）安全地调取分析底座的数据与工具链。
- **递归预建模与并发防护**：引入 `SnapshotLockManager`，在实际漏洞分析前通过 BFS 逆拓扑遍历，提前将所有可达子函数推给 `语义建模Agent` 并在多 Worker 间互斥上锁。彻底消除上下文膨胀问题以及多线程同时并发请求同一个下层函数的复述问题。
- **平凡函数旁路拦截器**：结合极简代码行数（默认 `≤5`）和危险关键字黑名单正则（杜绝 `alloc`、`lock` 等操作漏网），直接在调度层利用 Python 硬拼装阻断 LLM API 请求，实现零成本微快照注入，整体节约 `20~40%` 并发扫描 Token 开销。
- **引入 IssueReconcilerAgent 增量分析优化**。支持断点续扫（`--resume`）特性的完善支持。利用大语言模型（LLM）精准跟踪源码变更情况下历史已验证缺陷的存在状态；对扫描阶段产生的新缺陷进行语义级别的去重判决。
- **第三方告警标准化适配**：重构告警验证模式，引入统一的 `AlertAdapter` 适配层与 `ExternalAlert` 模型，轻松接入 Coverity/CodeQL/Cppcheck 等第三方 SAST 的告警确认。
- **严格类型与编译检查补强**：开发依赖新增类型存根，并固定兼容的 `mypy<2.0`。当前代码通过 `python -m mypy zscope` 与 `python -m compileall -f -q zscope scripts test` 检查，降低解释型语言冷门分支延迟暴露错误的风险。

### v0.4.2 (2026-03-05)
- **绝对行号注入法**：摒弃了大模型容易产生幻觉的相对偏移（Offset）行号计算，采用在源码侧直接注入绝对行号前缀的方式，将报告的定位精度提升至 100% 物理行级。
- **快照指纹抗扰动**：优化了语义特征的哈希计算逻辑，自动忽略源码中新注入的行号前缀，确保历史语义快照缓存持久有效。
- **跨环境扫描增强**：优化了 `rglob` 文件遍历逻辑，自动忽略因权限不足或 WSL 符号链接（如 `venv/lib64`）引发的 `OSError` 崩溃，大幅提升了在 Windows/WSL 混合环境下的扫描鲁棒性。

### v0.4.1 (2026-03-01)
- **SVF 3.2 兼容性**：更新 `svf_parser.py` DOT 正则以支持 SVF 3.x `{CallGraphNode ID: N \{fun: name\}|...}` 节点格式和端口化边引用。
- **SVF 3.2 saber 兼容性**：移除无效 `-uaf` 标志，新增 SVF 3.x `NeverFree/DoubleFree/...` 输出解析器（兼容 v2/v3）。
- **gllvm 环境自动检测**：`build_llvm.py` 新增 `_make_gllvm_env()` 自动检测 `clang-{version}` 并设置 `LLVM_COMPILER`/`LLVM_CC_NAME`。
- **WSL NTFS 兼容**：检测 `/mnt/` 路径时自动重定向 bitcode 输出到 Linux 原生临时目录。
- **SVF 共享库自动发现**：`svf_runner.py` 自动发现 SVF/LLVM `LD_LIBRARY_PATH`。
- **SVF 优雅降级**：SVF 工具不可用时输出框式告警并继续运行 Clang 部分。
- **修复**：`build_llvm.py` 中 `Path.with_suffix(".o.bc")` 改为字符串拼接，修复复合后缀不可靠问题。

### v0.4.0 (2026-02-28)
- **UnifiedBackend Facade**：新增 `unified` 后端，组合 ClangBackend + SvfAnalyzer，共享 KnowledgeDB，通过 `(file_path, line)` 坐标缝合 Clang AST 与 SVF LLVM IR 结果。
- **告警验证模式**：新增 `--mode alert-verify --sarif <file>`，导入外部工具 SARIF 报告，LLM 二次确认。
- **工具增强**：增加高聚合的调用、间接调用和静态信号调查能力；该历史接口现已由证据导向工具契约取代。
- **KnowledgeDB schema v3**：`indirect_calls` 表增加 `call_file`/`call_line` 坐标列，新增 `find_function_at()` 和 `get_enriched_taint_bugs()` 缝合查询。
- **废弃 SvfBackend**：独立 SVF 后端已废弃，功能合并至 `unified` 后端。

### v0.3.0 (2026-02-20)
- **三种分析模式**：新增自上而下模式（`--mode topdown`）和规则驱动模式（`--mode ruledriven`）。
- **用户配置系统**：SQLite 存储外部函数描述、配对函数、函数指针指向、函数设计意图，分析时自动注入上下文。
- **Joern 异步 CPG 构建**：后台线程构建 CPG，支持 `--build-cpg` 预构建和 Web 端触发。
- **规则引擎**：集成 Joern `run.scan.toJson` 内置规则、自定义 `.sc` 脚本、配对函数检查。
- **Web 仪表盘**：新增配置管理（5 子页签）、CPG 状态监控、误报标记、配置告警展示。
- **误报反馈闭环**：按 `(function, location, subcategory)` 匹配，报告生成前自动过滤。

### v0.2.0 (2026-02-18)
- **重大重构**：代码索引后端从 clangd LSP 迁移至 Joern CPG。
- **工具增强**：增加调用、类型、图、流和函数指针调查能力；这些历史入口现已收敛到证据导向工具契约。
- **依赖变更**：移除 `libclang`，新增 `cpgqls-client`。

### v0.1.0
- 初始版本：多智能体协作、语义建模缓存、模型自动降级。
