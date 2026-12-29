# Z-SCOPE v1.3.9

[安装指南](#安装指南) · [快速上手](#快速上手) · [查看报告](#查看报告) · [配置字段参考](#配置字段参考) · [文档导航](docs/README.md) · [发布记录](docs/releases/README.md)

**Z-SCOPE** 是一款在本地运行的 AI 静态分析工具，主要面向 C/C++ 工程，也提供 Java 预览版。它先读取源码和编译信息，再结合项目文档和大语言模型核对问题。你可以在报告中查看相关代码和判断依据，记录自己的复核意见。

### v1.3.9 重点更新

- **候选收敛与低级误报修复。** 合并跨引擎同点候选与伴随拷贝长度候选，修复构造函数/指针参数成员所有权转移、已建模可变参/`va_list` 格式化包装器、封闭调用集受限分配，以及宏守卫与状态覆写等常见误报。
- **大报告增量复核与加速读取。** 512 KiB 以上紧凑共享报告支持按单键/单索引惰性读取，复核写回改为块拷贝增量追加并直交热缓存；快照同步与 Review Memory 改为 SQLite 键索引查询。
- **长扫描稳定性与内存治理。** 补齐验证窗口内存遥测与资源回收，修复已完成验证会话退出时的 `ConversationRecorder` 生命周期异常，改进后台作业调度和 WebUI/MCP 大报告体验。

从 v1.3.8 升级可以沿用现有配置。详见 [v1.3.9 发布说明](docs/releases/v1.3.9.md)。

---

## 安装指南

在 Linux 上运行。Windows 用户请在 **WSL2 的 Linux 环境**中安装和执行以下命令。

### 方式一｜Linux 免安装包（推荐）

运行 `uname -m` 查看机器架构，到 [v1.3.9 下载页](https://github.com/zealousness/Z-Scope/releases/tag/v1.3.9) 选择对应的 C/C++ 免安装包，同时下载 `SHA256SUMS`。包内已有 Python 3.13 和分析工具，模型服务和工程自身的依赖需要另行准备。

以 x86_64 的 C/C++ 包为例，在下载目录中先按[离线安装指南](docs/guides/offline-installation.md)校验文件，再执行以下命令。

```bash
tar -xzf zscope-1.3.9-linux-x86_64-cpp-portable.tar.gz
export PATH="$PWD/zscope-1.3.9-linux-x86_64-cpp-portable/bin:$PATH"
zscope --version
zscope-doctor --json-output
```

ARM64 机器把 `x86_64` 换成 `aarch64`。上面的 `export` 只在当前终端生效。本次发布只提供 C/C++ 包，Java 工程请按下方说明从源码安装。

### 方式二｜从源码安装

需要 Python 3.13 或更高版本。请确认 Python 可以导入 `sqlite3`。[Python 3.13 的标准库](https://docs.python.org/zh-cn/3.13/library/sqlite3.html)要求 SQLite 3.15.2 或更高版本。

```bash
git clone https://github.com/zealousness/Z-Scope.git
cd Z-Scope
python3.13 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
zscope --version
```

在同一目录下，Java 用户再运行 `python -m pip install -e ".[java]"`。如需识别扫描版 PDF，运行 `python -m pip install -e ".[wiki-vision]"` 并配置支持图片输入的模型。

**源码安装还需要准备外部工具。** 下表按语言列出常用的分析工具组合，配置中称为「后端」。使用免安装包时，可以直接进入[快速上手](#快速上手)。

| 工程 | 后端 | 需要准备什么 |
|---|---|---|
| C/C++ | `unified`（默认） | Clang 索引工具、配套的 Clang/LLVM 18 和 SVF 3.2（`wpa`、`saber`） |
| C/C++ | `clang` | `zscope-clang-indexer` 或 `clangd` 20.1 及以上，无需 SVF |
| C/C++ | `regex` | 无额外分析工具，能读取的代码信息较少 |
| Java 预览版 | `java_unified`（默认） | JDK 21、Maven、源码解析工具和 Joern。SootUp、WALA 按需配置 |
| Java 预览版 | `java_source` / `joern` | 分别使用 Java 源码解析工具或 Joern |

C/C++ 工程需提供 `compile_commands.json`，它记录每个源文件的编译方式。使用 CMake 时，可以在**目标工程根目录**运行 `cmake -S . -B build -DCMAKE_EXPORT_COMPILE_COMMANDS=ON`。安装或升级批量索引工具见 [Clang 批量索引指南](docs/development/clang-batch-indexing.md)。

---

## 快速上手

三种方式都使用工程目录里的 `zscope.yaml`。第一次使用可以从网页或副驾驶开始，无需提前手写配置。已经有配置的工程可以直接打开。

> **使用远程模型前**，请确认项目允许把相关代码片段和文档发送给该服务。需要完全离线运行时，请使用本地模型。

| 你想怎么用 | 启动方式 |
|---|---|
| 用 Codex、Claude Code 等编程助手对话操作 | `zscope-serve`，同时提供网页和 MCP 服务 |
| 在浏览器里建工程、安排任务、复核问题 | `zscope --web` |
| 在终端或 CI 脚本里运行 | `zscope-init` 创建配置，`zscope -c zscope.yaml` 运行 |

### 选择扫描档位

| 档位 | 适合什么时候用 | 主要区别 |
|---|---|---|
| `fast` 快速（默认） | 第一次检查、日常提交 | 先用静态规则检查，再让模型做一轮判断。Java 目前只支持这一档 |
| `balanced` 均衡 | C/C++ 日常审查、发版前复核 | 对仍有疑问的问题，继续查看相关函数和调用位置，补充判断依据 |
| `deep` 深度（实验中） | 有充足时间的 C/C++ 项目 | 额外分析函数和模块之间的关系，耗时和模型用量可能更高 |

扫描档位和运行时间可以分开设置。例如，夜间定时任务也能用 `fast`。

### 方式一｜Coding Agent 副驾驶

在工程所在的 Linux 或 WSL2 环境中启动服务。按连接方式选择下面一条命令。

**可信内网直连。** 如果工程在远程 Linux 服务器上，且公司内网或局域网允许直接访问，可以省去 SSH 端口转发。

```bash
zscope-serve --host 0.0.0.0 --port 8765
```

`0.0.0.0` 让服务监听所有 IPv4 网卡。**客户端填写服务器的实际内网 IP**。例如服务器地址是 `192.168.1.20`，编程助手连接 `http://192.168.1.20:8765/mcp`，浏览器打开 `http://192.168.1.20:8765/`。

按这条命令启动时，终端会打印网页临时密码和已带访问令牌的 `mcpServers` 配置。支持该格式的客户端可以直接复制配置。每次重启服务都会生成新密码和令牌，记得同步更新客户端配置。

**本机使用或通过 SSH 连接。** 让服务只监听本机地址。

```bash
zscope-serve --host 127.0.0.1 --port 8765
```

远程访问时，先在本机按终端提示建立 SSH 端口转发。编程助手连接 `http://127.0.0.1:8765/mcp`，浏览器打开 `http://127.0.0.1:8765/`。

一个服务可以管理多个工程。告诉助手工程在 Linux 上的绝对路径即可，换了对话也不用记住任务编号。把下面的 `/work/demo` 换成你的工程路径。

| 可以直接这样问 | 助手会怎么查 |
|---|---|
| “先看看 `/work/demo` 用什么构建，有没有现成的配置。先别改文件。” | 用 `zscope.projects.overview` 只读查看源码、构建文件和配置文件名，据此判断语言和构建方式 |
| “帮我检查 `/work/demo` 的配置，把需要我确认的事情一次列出来。” | 打开或创建配置后，用 `zscope.onboard.inspect` 汇总缺项。即使还没配置模型，也能检查 C/C++ 编译数据库和项目自定义接口的准备情况 |
| “把 `/work/demo` 的默认扫描档位改成快速，其他设置保持不变。” | 助手先读取当前配置，按需查阅字段说明，只修改扫描档位 |
| “昨晚 `/work/demo` 的任务为什么停了？” | 用 `zscope.projects.list` 找回工程，再用 `zscope.jobs.list` 按时间和状态定位任务，最后用 `zscope.scan.status` 查看记录的原因和日志线索 |
| “上次任务显示 0 条，检查完了吗？” | 用同一个 `job_id` 查询 `zscope.findings.list`，核对正式报告是否可用、是否只有部分结果、覆盖范围和筛选条件 |
| “把知识库里提到这个接口的资料都找出来。” | 用 `zscope.wiki.search` 查看命中总数，按 `next_offset` 继续翻页。摘要被节选时再核对原文 |
| “这次准备开几个并发？中断后能接着跑吗？” | 用 `zscope.scan.plan` 核对预计并发和上限，运行后用 `zscope.scan.status` 查看已保存的验证进度和快速恢复提示 |

首次配置可使用内置引导 `zscope.guided_setup_and_scan` 或随包的 [副驾驶使用说明](zscope/mcp/skills/zscope-assistant/SKILL.md)。模型连接需要另行测试。C/C++ 工程可以逐项确认项目自定义接口，也可以明确跳过，报告会注明这次选择。任务运行期间可以查看已保存的结果，正式报告生成后再提交复核意见。

通过副驾驶的 `zscope.llm.configure` 保存模型密钥时，密钥默认存放在项目目录 `.zscope/env`（权限 `0600`，`.zscope/.gitignore` 默认忽略），工程配置只保留环境变量名；兼容读取旧版 `~/.zscope/envs/<project_id>.env`。

`zscope-serve` 与 `zscope --serve` 支持可选参数 `--mcp-auth-token <token>`（与 `--mcp-auth-token-env` 互斥），避免每次重启随机生成密码而需要重新配置 MCP。

如果只需要在本机编辑器里查看已有工程的代码和缓存，可以用 `zscope -c zscope.yaml --mcp-stdio --mcp-profile read_only`。权限和客户端示例见[只读 MCP 与 Codex 接入](docs/guides/mcp-read-only.md)。

### 方式二｜Web 仪表盘

```bash
# 从最近使用的工程中选择，或新建工程
zscope --web

# 已有配置时，直接打开指定工程
zscope --web -c /path/to/project/zscope.yaml
```

默认地址为 `http://127.0.0.1:8000/`。网页里看到的是**运行 Z-SCOPE 的机器**上的目录。例如，在 WSL2 中，Windows 的 C 盘通常位于 `/mnt/c/`。

1. **新建或打开工程。** 按「工程与构建 → 模型连接 → 确认创建」完成设置。已有工程可在「项目设置」中检查已保存的配置。
2. **确认项目接口。** C/C++ 工程按「项目原语」页的提示，核对工程自己封装的分配、释放、加锁等函数。Java 跳过这一步。
3. **按需补充资料。** 「项目知识库」可导入接口手册、设计文档和表格。「误报记忆」可以查看过去标为误报的理由，补充或撤销记录。
4. **安排扫描。** 在「扫描任务」中选档位和运行时间。可以立即开始、预约一次，或每天在指定时段续扫，例如晚上 23:00 到次日 08:00。
5. **跟踪结果。** 在「运行与历史」中查看进度。需要暂停时，选「停止并保留已有结果」，之后点「继续扫描」。进入「问题工作台」核对问题，在「覆盖与诊断」中查看哪些文件还没检查完。

> **直接在网页里填写密钥，会把它写入 YAML。**建议填 `${Z_SCOPE_API_KEY}`，并在启动服务前设置对应的环境变量。编辑已有模型时，密钥栏留空会保留原值，输入新值会把原有密钥列表替换成这一个值。

关闭网页或切换工程不会停止后台任务。主机休眠、关机或 WSL 停止后，任务无法继续运行。重启后，请重新打开对应工程，让工具读取已保存的计划。

### 方式三｜命令行（CLI）

#### 第一步　在目标工程中创建配置

```bash
cd /path/to/target-project
zscope-init --project-root . --output zscope.yaml
```

`zscope-init` 会尝试识别语言和编译数据库。C/C++ 工程还会生成 `zscope.semantics.yaml`，用来保存人工确认过的项目接口。**已有配置可以跳过初始化。** 如需手动配置，可参考 [C/C++ 模板](zscope.c_cpp.yaml)和 [Java 模板](zscope.java.yaml)。

#### 第二步　填写模型信息并检查配置

将示例地址和模型名换成你的实际值。在即将运行工具的 Bash 终端里设置环境变量，按提示输入密钥。

```bash
export Z_SCOPE_LLM_BASE_URL='https://provider.example/v1'
export Z_SCOPE_LLM_MODEL='your-model-id'
read -rsp 'API 密钥：' Z_SCOPE_API_KEY && echo
export Z_SCOPE_API_KEY

zscope-config validate --config zscope.yaml
zscope-config prepare --config zscope.yaml
zscope-doctor --config zscope.yaml
```

`validate` 检查配置格式，`prepare` 核对路径、构建目标和本地工具，`zscope-doctor` 提供更详细的环境诊断。`prepare` 不会调用模型，检查通过也不能保证模型服务可用。

#### 第三步　确认项目原语（仅 C/C++）

想查项目公开的宏或封装，打开「项目原语 → 全部接口」。例如把类别切到「锁与互斥」，再选择「函数式宏」，就能查看当前构建的定义、嵌套调用和使用样例。也可直接搜索宏名。勾选同页多条关系可以一次登记为目录说明。

“项目原语”指工程自己定义的基础接口，例如对象池的借出和归还函数。首次使用可在网页的「项目原语」页声明已知接口，再执行发现。目录按独立调用函数数量排序，展开可查看配对、条件、包装关系与源码依据。已核验的接口自动采用。展开「推荐配对」可登记、编辑、忽略或撤销。**目录登记不改变扫描契约或就绪状态。**

通过编程助手审阅时，助手先列出变更和适用范围。你只需在客户端表单里勾选同意的项目并提交一次。客户端没有表单时，助手会给出本批次的网页链接。未勾选的项目保持原样。[登记和审阅说明](docs/guides/project-semantics.md#通过编程助手确认)

**确认前先看“提交后”的条件。** 如果一个接口原先只有“每次调用 → 效果未知”，直接确认会把它改成每次调用都生效。只在返回成功时生效的接口，请先调整条件。副驾驶可以用 `zscope.semantics.review(preview=true)` 预览这次修改。

如果全程使用命令行，先在 `zscope.semantics.yaml` 中声明已知接口。**只有确定没有自定义接口时**，才用 `zscope-config review-semantics --config zscope.yaml --declare-none` 记录这一点。

```bash
zscope -c zscope.yaml --discover-primitives
zscope-config review-semantics --config zscope.yaml --catalog all
zscope-config review-semantics --config zscope.yaml --catalog interfaces --kind macro --category locks
```

按[项目原语填写与审阅指南](docs/guides/project-semantics.md)处理争议与手工声明。输入有效且没有待审项时自动就绪。直接编辑 YAML 或处理旧版收据后，若状态仍要求完成审阅，执行 `zscope-config review-semantics --config zscope.yaml --complete`。正常扫描只读这份文件。

#### 第四步　运行扫描

下面的命令按需选择，日常使用第一条即可。

```bash
# 使用工程配置运行
zscope -c zscope.yaml

# 只在本次使用均衡档（C/C++）
zscope -c zscope.yaml --scan-depth balanced

# 继续上次中断的批量扫描
zscope -c zscope.yaml --resume

# 代码更新后，复用未变更部分的结果并复查历史问题
zscope -c zscope.yaml --maintain

# 对比当前提交与工作区，包括已暂存、未暂存及未跟踪的源码和头文件
zscope -c zscope.yaml --diff-base HEAD --diff-head WORKTREE

# 对比两个 Git 版本
zscope -c zscope.yaml --diff-base origin/main --diff-head HEAD

# 运行一次扫描，同时导出 SARIF 2.1.0
zscope -c zscope.yaml --export-sarif zscope-results.sarif

# 复核其他工具生成的 SARIF 报告
zscope -c zscope.yaml --mode alert-verify --sarif cppcheck_results.sarif
```

要在网页里管理后台任务、查看实时进度，请从网页或副驾驶启动任务。

<details>
<summary>其他常用命令</summary>

| 操作 | 命令 |
|---|---|
| 只构建索引 | `zscope -c zscope.yaml --build-index` |
| 预览入口并写入 `entry_functions.discovered.json`，不调用模型 | `zscope -c zscope.yaml --plan-entries` |
| 自动发现入口，再开始扫描 | `zscope -c zscope.yaml --discover-entries` |
| 查看当前工程的规则 | `zscope-rules list --config zscope.yaml` |
| 查看导入的项目文档 | `zscope-wiki -c zscope.yaml imports` |
| 查看误报记录 | `zscope-review-memory -c zscope.yaml list` |
| 查看全部命令行选项 | `zscope --help` |

Git 仓库根目录与工程目录不同时，可用 `--diff-repo-root` 指定仓库根目录。`--diff-path` 可重复填写，用来限定参与比较的路径。

</details>

---

## 查看报告

### 在网页中复核

打开「问题工作台」，按需要切换视图。

| 视图 | 你会看到什么 |
|---|---|
| 仅已验证 | 系统已确认的问题 |
| 含需复核 | 已确认的问题，以及仍需人工判断的项目 |
| 已抑制误报 | 根据复核记录折叠的问题。可以查看折叠原因，必要时恢复 |

**进度里的“已完成”包含已排除和已合并的项目**，所以它通常和问题列表里的数量不同。实时结果只供查看。正式报告生成后，工作台会切换到本次报告。

流式验证默认每完成 32 组或经过 30 秒，在下一个检查点保存进度。突然中断时，尚未保存的部分可能重算。C/C++ 后台作业的快速档和均衡档还会尝试保存验证前的恢复计划。原始数据超过 4 GiB 或压缩后超过 1 GiB 时，本轮扫描继续，续跑改用常规恢复。「运行与历史」和 `zscope.scan.status` 会说明原因。

链接失效时，请重新选择作业和问题。报告读取失败时，先检查文件是否完整。若保存复核后提示快照尚未同步，当前报告已经保存，刷新核对最新结论后再重试同步。

用 `j` / `k` 切换问题，`/` 搜索，`f` 展开筛选。`1`、`2`、`3` 分别切换到「报告与证据」「复核与处置」「技术详情」。按 `?` 查看所有快捷键。

**离线复核**时，先保存草稿。如果当前查看的是某次任务，请点「返回项目报告」。然后从「导入与导出 → 离线导出」下载 `zscope-report.zip`。大报告会自动分册，解压后分别打开各册的 `index.html`，按册导入复核结果。**本次说明为空的条目会跳过**。详见[离线复核指南](docs/guides/offline-reviews.md)。

### 在工程目录中找文件

| 文件或目录 | 内容 |
|---|---|
| `zscope_batch_report.md` / `zscope_batch_report.json` | 批量报告，前者便于阅读，后者便于程序处理 |
| `report.md` / `report.json` | 单入口报告 |
| `zscope_alert_verify_report.json` | 外部 SARIF 告警的复核结果 |
| `entry_functions_list.json` / `entry_functions_diff.json` | 自动发现或 Git 差异检查选出的入口 |
| `.zscope_knowledge/` | 代码索引、项目知识库、导入的资料与批量 JSON 报告备份 |
| `.zscope_snapshots/` | 分析快照和项目原语的相关资料 |
| `.zscope_jobs/` | 后台任务、时间计划和已保存的验证进度 |
| `.zscope/review-memory/` | 误报记录和处理历史 |

批量 JSON 报告会合并重复内容。Python 脚本可以用 `zscope.reporting.json_io.read_report` 读取。需要完整展开的 JSON 时，运行以下命令即可，无需重新扫描。

```bash
zscope-report export --input zscope_batch_report.json --output report.legacy.json --format legacy-json
```

### 命令行退出码

扫描生成报告后，默认按 `--exit-policy review` 判断结果。使用 `--exit-policy confirmed` 时，只有已确认的问题会触发退出码 `1`。

| 退出码 | 含义 |
|---|---|
| `0` | 扫描完成，没有触发当前策略的问题 |
| `1` | 默认策略下，有已确认或待复核的问题 |
| `2` | 报告不完整或执行失败，请检查终端提示 |
| `130` | 批量扫描被中断 |

如果命令在扫描开始前就失败，也可能返回 `1` 或 `2`。请先检查配置和报错信息。

---

## 配置字段参考

当前使用 **`config_version: 3`**。**`zscope.yaml` 所在目录就是工程根目录**，编译数据库、入口清单等相对路径都从这里算起。普通命令行默认读取当前目录下的 `zscope.yaml`，从其他目录运行时请用 `-c` 指定配置文件。

下面是一份精简的 C/C++ 配置。新建工程时，`zscope-init` 还会开启项目知识库和误报记忆。完整示例见 [C/C++ 模板](zscope.c_cpp.yaml)和 [Java 模板](zscope.java.yaml)。

```yaml
config_version: 3

llms:
  default:
    base_urls: ["${Z_SCOPE_LLM_BASE_URL}"]
    models: ["${Z_SCOPE_LLM_MODEL}"]
    api_key: "${Z_SCOPE_API_KEY}"

project:
  language: c_cpp
  platform: linux_user
  semantics_file: zscope.semantics.yaml
  targets:
    - id: main
      compile_commands: build/compile_commands.json

scan:
  preset: fast
```

除了示例中的四项，顶层还可以添加 `execution`、`indexing`、`concurrency` 和 `rules`。配置不接受未知字段和重复字段。表中的默认值指省略字段时的值，模板里明确写出的设置优先。

### 1. 模型连接（`llms`）

至少需要一组名为 `default` 的配置。可以添加多个命名 profile，通过 `scan.llm_profiles` 分别绑定不同 Agent 角色。每个 profile 支持**多提供商池（`providers`，推荐）**或**扁平写法（`base_urls` + `models` + `api_key`/`api_keys`）**，二者互斥。

| 字段 | 默认值 | 说明 |
|---|---|---|
| `providers` | 与扁平写法二选一 | 推荐：以唯一 `base_url` 为索引的提供商列表。每项含 `base_url`、`api_key`/`api_keys`、`models`（字符串或 `{id, rate_limit_per_minute, max_concurrent_requests, context_window}`），以及可选 `rate_limit_per_minute` / `max_concurrent_requests` / `supports_structured_output` |
| `base_urls` | 扁平写法必填 | 兼容 OpenAI 接口的服务地址列表，优先使用较空闲的地址 |
| `models` | 扁平写法必填 | 模型名列表；并发与限流/异常退避时在同池内主动切换利用 |
| `api_key` / `api_keys` | 扁平写法二选一 | 一个密钥用 `api_key`，多个密钥用 `api_keys` 列表。支持 `${变量名}` |
| `model_rate_limits_per_minute` | `{}` | 按精确模型 ID 配置每分钟请求数上限（如 `{"model-a": 30}`） |
| `max_tokens` | `8192` | 单次回复最多生成的 token 数 |
| `context_window` | `192000` | 单次请求中输入和输出合计的容量，请按模型实际限制填写 |
| `model_context_windows` | `{}` | 用完整模型名单独指定容量 |
| `timeout` | `120` | 单次请求的超时秒数，`null` 表示不限时 |
| `max_retries` | `2` | 遇到网络故障、服务过载等临时错误时每条路由的重试次数 |
| `retry_until_available` | `false` | 常规重试用尽后，是否在全路由池（所有 `base_url` / `api_key` / `models`）内持续切换等待恢复 |
| `base_url_rate_limit_per_minute` | 不限 | 每组地址和密钥每分钟最多发出的聚合请求数 |
| `base_url_max_concurrent_requests` | 不限 | 每组地址和密钥同时处理的请求上限 |
| `supports_structured_output` | `false` | 模型支持 `response_format` 时可开启 JSON 格式输出 |
| `supports_vision` | `false` | 模型能否接收图片，识别扫描版 PDF 时需要开启 |

**多提供商 / 多密钥 / 多模型池示例（推荐）**：

```yaml
llms:
  validator_pool:
    providers:
      - base_url: "${PROVIDER_A_URL}"
        api_keys: ["${PROVIDER_A_KEY_1}", "${PROVIDER_A_KEY_2}"]
        models:
          - id: "model-fast-a"
            rate_limit_per_minute: 30
          - id: "model-fast-b"
            rate_limit_per_minute: 60
        max_concurrent_requests: 8
      - base_url: "${PROVIDER_B_URL}"
        api_key: "${PROVIDER_B_KEY}"
        models: ["provider-b/model-c"]
    retry_until_available: true
```

单个模型路由撞 429、限流或临时异常时会主动冷却该 `(base_url, api_key, model)` 并立即切换同池其他可用模型、密钥或提供商；仅当某 `base_url` 下全部模型和密钥均不可用时才触发整个 `base_url` 退避。

**扁平写法配多个密钥时**，把 `api_key` 替换为 `api_keys: ["${Z_SCOPE_API_KEY_1}", "${Z_SCOPE_API_KEY_2}"]`。一个密钥也可以配多个地址；如果地址和密钥都有多个，两份列表长度必须相同并按下标配对。

### 2. 工程与入口（`project`）

| 字段 | 默认值 | 说明 |
|---|---|---|
| `language` | 必填 | `c_cpp` 或 `java` |
| `platform` | `linux_user` | 当前支持 Linux 用户态工程 |
| `id` | 工程目录名 | 报告中使用的工程标识 |
| `targets` | 必填 | 每个目标有唯一的 `id`。C/C++ 还要填写 `compile_commands`，Java 请省略。可以保存多个目标，当前启动扫描时只能有一个 |
| `semantics_file` | 未指定 | 仅 C/C++ 使用。常规扫描前要指定并通过就绪检查，初始化时会填入 `zscope.semantics.yaml` |
| `include_paths` / `exclude_paths` | `[]` | 限定或排除源码目录。填了 `include_paths` 后只检查所列目录 |
| `entry_function` | 未指定 | 指定单个入口。遇到同名函数时，用 `entry_file_path`、`entry_signature` 进一步区分 |
| `entry_functions_list` | 未指定 | 批量入口 JSON 文件路径，优先于自动发现 |
| `entry_discovery.enabled` | `true` | 自动寻找公开接口、回调等入口 |
| `entry_discovery.search_root` | 工程根目录 | 仅在指定的工程子目录中查找入口 |
| `entry_discovery.interface_files` | `[]` | 相对 `search_root` 的文件匹配规则，例如 `include/*.h` |
| `entry_discovery.max_entries` | `2000` | 最多选择多少个入口 |
| `entry_discovery.max_functions` | `10000` | 查找入口时最多考察多少个函数 |

**换机器时**，所有项目运行状态统一存放在 `zscope.yaml` 同级的 `.zscope/` 目录中（旧版 `.zscope_*` 目录会在打开项目时自动迁移）。直接复制整个项目目录，或使用 `zscope-config pack` / `zscope-config unpack`（以及 WebUI 的「导出项目包 / 导入项目包」）即可迁移到另一台主机任意目录。首次运行时会自动适配编译数据库并按内容复用仍然有效的索引、原语审阅、建模与验证结果；`.zscope/env` 密钥默认随项目保留（也可通过 `--no-secrets` 不打包）。跨项目机器级状态默认位于 `Z_SCOPE_STATE_HOME`（未设置时为 `~/.zscope`），保持 Portable 包只读。

<details>
<summary>项目知识库（project.wiki）</summary>

新建工程默认开启，已有配置省略这一节时保持关闭。支持 Markdown、PDF、Word、Excel、HTML、CSV 等资料。文档用于补充项目背景，问题判断仍需核对源码。

| 字段 | 默认值 | 说明 |
|---|---|---|
| `mode` | `off` | `off` 关闭，`build_only` 只整理，`shadow` 只记录，`active` 供分析时参考 |
| `auto_maintain` | `false` | 自动更新有变化的文档 |
| `compiler_enabled` | `false` | 用模型从文档中提取约定和背景资料 |
| `project_brief_enabled` | `true` | 生成带出处的项目背景卡片 |
| `state_dir` / `imports_dir` | `.zscope_knowledge/wiki` / `.zscope_knowledge/imports` | 分别保存知识库和导入资料，均须位于工程内 |
| `vision_llm_ref` | `null` | 识别扫描版 PDF 的模型配置名，该配置须开启 `supports_vision` |
| `vision_max_pages_per_doc` | `50` | 每份 PDF 最多识别的图片页数 |
| `documents.exclude` | `[]` | 排除指定的 Markdown 文件 |
| `documents.classify.explanatory` / `documents.classify.generated` | `[]` | 手动指定说明文档或自动生成的文档，两组不能重叠 |
| `max_file_bytes` / `max_files` / `max_total_bytes` | 10 MiB / 10000 / 100 MiB | 单文件大小、文件数和总大小上限 |
| `compiler_max_tokens` / `max_wall_seconds` / `max_constraints` | 不另设上限 | 限制模型输出、整轮更新时间和提取的约定数量 |

知识库编译遵守模型与 `compiler_max_tokens` 中较小的输出上限。网页重编和扫描共用 `wiki_compiler_workers`。分块失败时可查看文档位置和剩余预算。更新超时或失败时，知识库保留上次成功生成的内容。

网页检索默认显示前 25 条，可点「加载更多」。副驾驶按 `total` 核对总数，原查询和筛选保持不变，下一次把 `next_offset` 传给 `offset`，直到没有下一页。每页可取 1 至 100 条。详见[项目知识库](docs/modules/wiki.md)。

</details>

<details>
<summary>误报记忆（project.review_memory）</summary>

新建工程默认开启，已有配置省略这一节时保持关闭。标记误报时，写清相关代码位置和判断依据，方便以后复查。

| 字段 | 默认值 | 说明 |
|---|---|---|
| `mode` | `off` | `off` 关闭，`archive` 只保存，`extract` 提取原因，`active` 在后续复核时参考 |
| `state_dir` | `.zscope/review-memory` | 保存位置，须在工程内 |
| `project_scope` | `project` | 记录只在当前工程内使用 |
| `extraction` | `auto_extract` | 后台自动整理，改为 `async_cli` 后由命令行触发 |
| `llm_enabled` | `true` | 允许模型参与整理 |
| `max_patterns_per_finding` | `3` | 每条问题最多参考几条相似记录 |
| `max_context_tokens` | `1200` | 用于提供误报历史的 token 上限 |
| `auto_fold_verified_matches` | `true` | 将经当前代码核实的匹配项折叠到「已抑制误报」 |
| `stale_on_source_drift` | `true` | 源码变化后重新核对 |
| `allow_direct_suppression` | `false` | 固定关闭。其他位置的历史记录不能直接排除当前问题 |

更多说明见[误报记忆](docs/modules/review-memory.md)。

</details>

### 3. 扫描和运行时间（`scan` / `execution`）

| 字段 | 默认值 | 说明 |
|---|---|---|
| `scan.preset` | `fast` | `fast`、`balanced`、`deep`。Java 只支持 `fast`。命令行的 `--scan-depth` 只覆盖本次选择 |
| `scan.task` | 空字符串 | 用文字说明本次关注的范围。留空时使用当前语言的全部适用检查 |
| `scan.llm_profiles` | `default` | 为 `modeling`、`analysis`、`validation` 以及可选 `wiki_compiler`、`review_memory` 分别指定模型配置 |
| `scan.reproduction` | `off` | 可选的动态复现功能目前仅适用于部分 Linux C/C++ 工程。未能复现的问题仍需核对 |
| `scan.focus` | 预留 | 当前不影响实际检查范围 |
| `execution.timezone` | 未指定 | 时区名，例如 `Asia/Taipei`。填写 `stop_at` 时必填 |
| `execution.stop_at` | 未指定 | 本轮的停止时间，使用当地时间 `HH:MM`。每天重复执行请用网页的「每日时段续扫」 |
| `execution.max_workers` | 自动 | 设置各阶段的默认并发数，单独填写的 `concurrency` 设置优先 |

### 4. 索引、并发和规则

**索引（`indexing`）** 控制工具如何读取工程。日常使用可以省略这一节。C/C++ 常规静态扫描未指定后端时，如果内存不足或缺少 SVF 工具，可能改用 `clang`。明确设置 `indexing.backend: unified` 后，会保留这一选择。

- `backend` 的可选值见[安装指南](#安装指南)。
- C/C++ 的 `clang.frontend` 支持 `auto`、`batch` 和 `lsp`。`compile_flags` 可以删除、替换或补充编译选项。`svf` 用来设置分析范围、内存和时间限制。
- Java 的 `java.structure_frontend` 选择源码解析工具，`java.signals` 默认使用 `joern`。
- `tools` 可以指定工具路径。省略时使用免安装包中的工具或系统 `PATH`。

<details>
<summary>展开查看索引选项</summary>

| 配置位置 | 常用字段 |
|---|---|
| `indexing.compile_flags` | `strip_flags` 删除单个参数，`strip_flag_pairs` 同时删除选项和它的值，`replace_flags` 替换参数，`extra_flags` 追加参数 |
| `indexing.clang.frontend` | `auto` 优先使用批量工具，需要时改用 clangd。`batch` 只用批量工具，`lsp` 只用 clangd |
| `indexing.svf` | `scope` 可选 `auto`、`entry`、`full`。`heap_limit_mb` 和 `timeout_seconds` 分别控制内存和时间上限 |
| `indexing.java.structure_frontend` | `auto`、`spoon`、`javaparser` 或 `builtin` |
| `indexing.java.signals` | 支持 `joern`、`sootup`、`wala` 和自备的 `codeql` |

</details>

**并发（`concurrency`）** 通常交给工具自动安排。手动设置时只填需要限制的项，值为正整数。

| 字段 | 控制什么 |
|---|---|
| `llm_max_inflight` | 整个进程同时发出的模型请求数 |
| `validator_workers` / `investigator_workers` | 同时验证问题、进一步查阅代码的线程数 |
| `entry_workers` / `index_workers` | 同时处理的入口数、索引任务数 |
| `evidence_completion_workers` / `wiki_compiler_workers` | 同时补充代码依据、整理项目文档的任务数 |
| `fast_static_workers` | 仅 C/C++。优先使用该项，其次继承 `execution.max_workers`，都没设置时自动上限为 16。未链接编译单元不足 8 个或设为 `1` 时串行，实际并发受 CPU 和可用内存限制 |
| `svf_workers` / `hierarchical_workers` | 仅 C/C++。分别限制 SVF 和深度档的并行任务数 |

常规静态扫描未指定 `llm_max_inflight` 和 `execution.max_workers` 时，每组可用的模型地址和密钥按 16 个并发请求计算，总上限为 64。没有可用的连接测试结果时，按已配置的组合数计算。实际并发还受每组限额和可用资源影响。

**规则（`rules`）** 支持通过 `packs` 加载 YAML 规则包，通过 `providers` 加载 Python 扩展。`enabled_ids` 和 `disabled_ids` 分别指定开启和关闭的规则，同时出现时以关闭为准。详见[规则开发指南](docs/development/rules.md)。

### 旧配置怎么迁移

从 v1.3.6 升级通常不需要迁移。如果还在用 v2 配置，或旧版 v3 中的 `quick`、`overnight` 档位，请在原工程根目录中另存一份新配置。

```bash
zscope-config migrate --input old-zscope.yaml --output zscope.yaml
zscope-config validate --config zscope.yaml
zscope-config prepare --config zscope.yaml
```

- v2 配置使用相对路径 `project.root` 时，迁移命令还需加上 `--legacy-working-directory` 和原来执行命令的目录。
- 旧版 v3 的 `quick`、`overnight` 分别转为 `fast`、`deep`。迁移后请核对工程目录、编译数据库和扫描档位。
- 更早或没有版本号的配置，请用 `zscope-init` 新建后对照移入所需设置。

---

## 开发与测试

在 Linux 或 WSL2 的 Python 3.13 虚拟环境中，进入 Z-SCOPE 源码目录。

```bash
python -m pip install -e ".[dev]"
python -m pytest -q tests/test_agent_docs.py tests/test_release_contract.py
python scripts/portable/web_assets.py
```

按改动范围选择测试。了解内部实现可从[总体架构](docs/architecture.md)、[模块导航](docs/modules/README.md)和[开发专题](docs/development/README.md)开始。评测步骤见 [Benchmark 文档](docs/benchmarks/README.md)，各版变化见[发布记录](docs/releases/README.md)。
