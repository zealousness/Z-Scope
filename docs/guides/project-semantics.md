# 自定义接口清单填写与审阅规范

`project.semantics_file` 指向的 `zscope.semantics.yaml` 是唯一人工语义配置。主配置使用 `config_version: 3`；语义文件使用 `schema_version: zscope.project-semantics.v1`，两个版本号属于不同文件，不能互换。审阅表、Markdown 导出和发现证据都是辅助材料，不是第二份可执行配置。

本规范适用于用户与协助填写的 Agent。目标是把“某个精确接口，在什么条件下，可能或必然影响哪个对象”写清楚，不以接口名字数量、YAML 能解析或全部标为 confirmed 代表完整覆盖。

## 先看发现结果

声明已知原语后运行发现。如果目前没有已知接口，可以先用 `--declare-none`。发现会读取完整编译实例的参数、返回来源、共享字段读写及直接调用。即使没有调用标准内存分配函数，也可以识别自研协议。

- **自动采用**要求同一构建中的获取和归还双方通过核验。当前支持单槽池、侵入式空闲链表和有限整数句柄表的受限实现。原样转发相同参数和结果的包装函数可继续推导。归还池对象不代表释放底层存储。
- **推荐配对**由模型从程序给出的候选关系中选择。每一端都有可定位的源码或使用样例。仅有声明时必须能看到对象从获取函数传到归还函数。库中可能没有成对调用者，这时展开可查看双方对同一存储、管理表或回调的操作。标记「待核实」的配对仅作说明，无需逐条确认。
- **需要审阅**包括有相反证据的结论、已变化的人工决定以及手工声明。页面可查看双方依据。确认或拒绝后，若证据仍有效且没有其他阻塞项，就绪状态自动更新。
- **可选线索**包括名称匹配、仅在函数内部使用资源和暂时无法核验的建议。它们不授权执行，也不会单独阻塞就绪。可按函数名查看来源及建议，再按需登记已知原语。

网页默认展示「主要接口」。每组优先展示常用入口，展开可查底层函数、宏、其他配对、成立条件、使用样例与证据缺口。「独立调用者」按静态调用函数去重，同一函数调用多次只计一次。「共同调用者」表示同一函数中出现了相关接口。「成对调用者」还要求看到对象从一端传入另一端。它们都不表示运行时调用频率。

例如初始化时用 `mmap` 建立全局池，业务代码使用 `XXALLOC()` 和 `XXFREE(ptr)`。目录会尝试按实际全局对象组织这两个接口，把初始化、销毁与底层映射调用放在展开详情中。对 Arena 会单独标出整池重置，避免将批量回收解释成单对象释放。

对于 `PoolAcquire(pool, &item)`，如果实现直接写入二级指针参数，且调用者把同一对象交给 `PoolRelease(pool, item)`，目录会列出取得对象的输出参数和接收它的归还参数。成功状态不会当成句柄。不同接收对象的反例在展开详情中单列，不计入成对调用者。

| 想看什么 | CLI 的 `--catalog` | Web / MCP 的 `semantics.entries` |
| --- | --- | --- |
| 主要接口与原有资源组 | `all` | `state=catalog` |
| 全部接口与通用关系 | `interfaces` | `state=interfaces` |
| 已核验结果 | `resources` | `state=resources` |
| 推荐配对 | `recommended` | `state=recommended` |
| 可选线索 | `optional` | `state=optional` |

用 `state=todo` 单独查待审条目。`review-semantics --json` 的 `resource_summary` 同时提供函数实例、推荐配对、调用覆盖、模型任务、实际请求、Token 和缓存统计。零争议不表示所有函数均能核验。

读统计时可参考以下口径。

- `caller_coverage`、`paired_caller_coverage`、`file_coverage` 和 `module_coverage` 在当前工程的可见资源组之间分别去重。模块按调用方所在目录计算。透明包装转发到实现的那一步不重复计数。
- `candidate_groups` 统计形成的候选组。`model_groups` 只计本轮实际请求了模型的组。过长的组会拆为多个保留配对的任务。`group_tasks`、`group_cache_hits` 和 `group_requests` 分别记录分组任务、命中缓存的分组任务和发出的分组请求。
- `requests` 包括分组请求、单函数提案、复核和接口目录说明。`total_tokens` 只累计本轮模型用量。`directory.model` 单列目录说明的任务、请求、缓存、错误与用量，已计入整体合计。复用本地缓存不会把历史消耗重复算入本轮。

升级前的发现收据不会凭空多出推荐项。需要新目录时，用同一份工程配置重新执行发现。[四个工程的实测记录](../reports/2026-12-13-resource-catalog.md)列出了直接调用、完整传递和仅有实现证据的例子。

## 查找函数式宏和项目接口

执行发现后，先在「全部接口」选类别和入口类型，再输入名称或文件名。既可查 `sx_malloc` 这样的公开别名，也可查没有底层函数的 `XXALLOC`。类型筛选保留关联组，便于一起查看配对端和实现。「主要接口」按使用覆盖精选，普通数据操作需有项目特有处理且至少有两个独立调用者才进入精选。没找到时可改查「全部接口」和「可选线索」。

```bash
zscope-config review-semantics --config zscope.yaml --catalog interfaces --category locks --kind macro
zscope-config review-semantics --config zscope.yaml --catalog interfaces --query sx_malloc --json
```

| 筛选项 | 可用值 |
| --- | --- |
| `--kind` 或 `kind` | `function` 函数与成员函数、`inline` 内联与包装、`macro` 函数式宏、`callback` 回调、`cpp` 构造析构等 C++ 接口 |
| `--category` 或 `category` | `memory` 内存、`objects` 对象、`handles` 句柄、`locks` 锁、`sync` 同步、`threads` 线程与任务、`callbacks` 回调与异步、`data` 数据、`system` 系统、`cpp` C++ 对象协议、`custom` 自定义 |
| `--query` 或 `q` | 名称、公开别名、文件、项目类别名或编译分支的一部分 |

展开一组接口，先核对关系，再打开「定义、调用样例与构建依据」。例如 `sx_mutex_lock` 在一个配置下同时调用进入和退出操作，另一配置下与 `sx_mutex_unlock` 配对。分支文字来自源文件，展开「查看完整构建标识」还可查编译单元及有关布尔开关。单独出现的 `#else` 不足以反推具体的命令行数值。附加实参按源码位置从 1 开始编号。调用来自嵌套宏时，页面会标注能还原的外层调用。

「独立宏」与「宏别名」按定义分别计数。「复合宏」是其中执行多个操作的宏。「折叠入口」包括宏别名和转发函数，这些数字不能相加作为总数。完整定义缺少调用样例时仍可查看。没有纳入编译的头文件、未激活分支和常量开关不提供独立入口。重定义无法消歧时查看可选线索。

### 登记目录关系

在同一页勾选需要记录的单项、配对或协作关系，填写条件与备注，点「确认并保存所选关系」。协作关系表示这些接口共同描述一种操作，不约定调用顺序。登记其中一条不会替你确认同组其他关系。模型建议的成员只包括已核对源码引用的接口。项目类别要由用户命名，之后可以在其他自定义关系里复用。忽略、更新和撤销都可通过登记状态筛选找回。宏定义或实际构建变化后重新核对，排序和模型措辞变化保留原决定。

编程助手使用 `zscope.semantics.entries`，传入 `state=interfaces`、`kind=macro` 和 `category=locks`。从 `relation_reviews` 获取选项和当前 `row_version`。通过 `zscope.semantics.review_recommendations` 提交建议，由用户在 `zscope.semantics.confirm_review` 的表单或网页中勾选一次。助手不得代选或默认全选。收到 `saved=true` 后直接使用回执，不能重复登记。

**通用关系的范围始终为 `catalog_only`。** 仅更新接口说明，不写入 `zscope.semantics.yaml`，不改变自动采用、扫描或就绪状态。旧推荐配对继续使用 `pair_reviews` 及其原有操作。不同功能的范围以确认表单为准。

可对照[真实工程的宏定义、用量与界面示例](../reports/2026-12-14-api-directory.md)查看效果。

## 登记推荐配对

在「项目原语 → 推荐配对」中展开资源组。核对一对接口的实现、适用构建、成立条件和证据缺口，然后点「确认登记」。使用「编辑后登记」可调整协议类别、成立条件和备注。协议类别可区分池内归还、整数句柄关闭、回调分配器、整池重置和整池销毁等操作。说明不准确时可忽略或撤销，筛选器能找回已处理项目。

**「已登记 · 仅目录」只保存对接口的说明。** 它不会增加自动采用数，不会向正式契约写入接口，也不改变就绪状态。重新发现后，只有配对双方和构建身份仍然一致才显示原来的登记。更改排序或模型解释不会覆盖人工备注。

## 批量声明已知接口

在同一工程中声明多个已知接口时，可使用 MCP 工具 `zscope.semantics.declare_primitives`。先从 `zscope.semantics.status` 取得文档的 `version` 和 `evidence_version`，再从 `zscope.semantics.search_symbols` 取得目录的 `version`（传为 `inventory_version`）和选定构建的符号 ID。

将 `project_id`、`version`、`inventory_version`、`evidence_version` 放在请求顶层。`items` 传入 1–100 个对象，每项至少有 `symbol_id` 和 `role`，其余字段与单条 `declare_primitive` 相同。只有待绑定、尚无变体的 pending 原语可用 `replace=true` 替换。

整批只保存一次 YAML。返回的 `declared` 是声明数，`interface_ids` 按输入顺序列出接口。版本冲突、重复接口或任一无效项都会取消整批写入。继续下一批时使用最新版本。声明保留为待审状态，仍需按流程完成发现与审阅。

## 通过编程助手确认

1. 助手先说明项目、接口、适用范围和变更。目录登记和正式审阅分别发起，页面与表单都会说明保存范围。同意执行原语发现不会自动勾选任何决定。
2. 支持 [MCP 表单](https://modelcontextprotocol.io/specification/2025-06-18/client/elicitation)的客户端会展示可选项。其他客户端由助手给出同一 `zscope-serve` 服务上的确认链接。只用其中一个入口，勾选希望保存的项目后提交一次。
3. 已保存的决定在本批次回执中列出，未勾选项保持原样。取消或拒绝不会写入。网页请求有效期为 30 分钟，客户端表单等待最多 5 分钟。服务重启会清空临时请求。若确认期间文档、构建或证据发生变化，请先查看最新状态。

助手只应读取回执，不应代操作表单或在确认后再次提交。若连接中断，先查询同一批次或查看已保存的登记，避免重复请求。

## 填写前先确定对象与边界

先读函数实现、声明、被调者和调用方式；名称或注释只能提供线索。确认目标平台、编译目标和实际编译数据库，尤其注意宏、同名静态函数和不同构建变体。

每条契约先用一句话描述：

> 在条件 G 下，接口 F 对调用者可见的对象 O 产生效果 E；强度为 may / must_under_guard；其余情况未知或另有已证明的分支。

网页预检会展示接口当前和提交后的条件。只有一条 `true / unknown` 占位条件时，直接确认会把它改成 `true / applies`。若只在成功时生效，请先保存正确的待审条件。通过 MCP 操作时先用 `zscope.semantics.review` 传入 `preview=true`，查看 `review_conditions` 的 `before`、`after` 和 `auto_promoted`，再由用户选择。去掉 preview 直接提交会被拒绝。备注按原文保存。

把分配、接收、复制、关闭、回调登记分别检查。一个接收函数可能同时返回新分配的内存和网络内容；分配契约不会自动提供输入来源契约。相反，普通参数被 memcpy 复制不等于它来自网络。临时分配、函数内部配对完成的锁和借用地址也不自动变成对外所有权。

## 用户字段与机器字段

| 字段 | 应检查的内容 | 维护方式 |
|---|---|---|
| `id` | 稳定且唯一，便于 review 和来源引用 | 保留生成 ID；人工添加时避免重名 |
| `primitive` / `basis` | 是否是人工声明的项目根；是外部假设还是已读实现的包装器 | 不为绕过检查把包装器改成根原语 |
| `selector` | kind、name、file、signature、USR 精确对应同一个实体 | 以当前 native 识别为准，不能凭同名合并 |
| `cases` / `otherwise` | 守卫与效果成立、无效果、未知的关系 | 人工按成功、失败、部分效果逐条核对 |
| `effects` | role、carrier、strength、资源族、前提及受支持 protocol | 按实际消费者能力填写 |
| `pairs` | 释放接口确实接受同种对象与资源族 | 不是“名字看起来成对” |
| `derived_from` | 包装器直接调用的已复核来源 | 普通包装器需要真实直接调用边 |
| `review_reason` | 实现位置、对象流、失败边界、未作出的保证 | 写简短可复查的证据，不写置信度口号 |
| `status` | pending / confirmed / rejected / stale | 有未决问题就保留 pending，不批量伪确认 |
| `variants`、构建 ID、证据哈希、`evidence_ref`、收据 | 当前构建身份与失效判断 | 由 discovery / 重新绑定生成；不要手工编造 |

`expected_contract` 是模型可提出的假设，不是自动证明；`external_model` 是明确人工外部假设，不应伪装成已读实现。`review_reason` 中提到的参数关系不会自动编译成可执行效果。接口扩展字段能被保留也不代表消费者使用它。

## 对象路径：最容易填错的部分

参数编号从 **0** 开始。`phase: pre` 指调用前的对象，`phase: post` 指返回或发布后的对象。`dereference` 是额外的指针加载，不是“这是一个指针参数”标记。

| C 接口中的含义 | carrier 示例 | 不要混淆 |
|---|---|---|
| `char *dst` 指向的既有缓冲区 | `root: argument, index: 1, phase: pre, dereference: 0` | 不额外写 dereference: 1 |
| 返回新分配指针 | `root: return, phase: post, dereference: 0` | 不把状态码当资源 |
| `void **out` 发布新指针 | `root: argument, index: 2, phase: post, dereference: 1` | `out` 槽与 `*out` 对象不同 |
| 返回结构中的成员 | `root: return, phase: post, members: [payload]` | 同时检查父指针与成员非空 |
| 全局锁对象 | `root: global, name: g_lock`，按实际语义保留 address_of | 全局对象地址和值不相同 |

对象阶段、取地址、成员和指针偏移必须与实际代码一致。当前格式不能忠实表示的内部偏移、动态索引或复杂对象关系应记录为边界，不能退化成根指针来“凑齐覆盖”。

## 条件、强度与失败路径

`pending` 表示尚待审阅，`may` 表示效果可能发生；它们不是同一维度。`confirmed + may` 可以是正确且保守的已审阅声明。

- `applies + may`：守卫满足时，效果可能发生，不保证字节数、成功次数或已完全初始化。
- `applies + must_under_guard`：每条满足守卫的支持路径都产生该效果。必须检查提前返回、分配失败、零长度及下层调用失败。
- `no_effect`：该分支确实不产生本条效果，是独立声明。负返回值之前可能已经读写了一部分数据，不能直接写 no_effect。
- `otherwise: unknown`：其他情况仍未知。未填写的失败行为不会自动变成安全。

条件必须用结构化谓词和可观察的参数/返回/支持的全局量表达；不要把局部变量、函数调用、sizeof 或任意算术字符串放进守卫。布尔操作符写字符串 `op: 'true'`，不能让 YAML 解析成布尔 `true`。存在相反效果的重叠条件时不能靠顺序决定哪条优先。

以下只是 `interfaces` 中的一条 **pending 行片段**，不是可直接扫描的完整配置。它描述 `int receive_packet(int fd, char *dst, size_t capacity)` 的可能输出来源，不保证完整接收、容量足够或错误后无写入：

```yaml
- id: project:receive_packet:recv
  primitive: false
  basis: derived_wrapper
  status: pending
  selector:
    kind: function
    name: receive_packet
    file: src/io.c
    signature: int (int, char *, unsigned long)
  cases:
    - when:
        op: all
        items:
          - op: compare
            left: {kind: argument, index: 1}
            operator: '!='
            right: {kind: literal, value: null}
          - op: compare
            left: {kind: argument, index: 2}
            operator: '>'
            right: {kind: literal, value: 0}
      effect: applies
  effects:
    - domain: taint
      role: recv_source
      operation: recv_source
      carrier: {root: argument, index: 1, phase: pre, dereference: 0, members: []}
      strength: may
      resource_family: ''
      protocol: {}
  otherwise: unknown
  pairs: []
  derived_from: [builtin:recv]
  review_reason: '待核查 src/io.c 的直接 recv 调用及写入对象；失败后的部分效果未知。'
  variants: []
```

示例的签名来自 Linux LP64，必须换成项目实际 native 签名；只有真实直接调用 recv 才能保留这条 derived_from。发现后由程序补充精确 USR 与变体，再核对语义，不要复制示例身份作为证据。

## 必须按角色单独检查的内容

| 角色 | 审阅问题 | 常见错误 |
|---|---|---|
| allocator / calloc / reallocator | 新所有权的对象、NULL 失败、旧对象是否保留、释放端 | 把借用、内部指针或状态整数当新分配 |
| deallocator / io_release | 消费的是哪一代对象；底层结果是否被丢弃 | 包装器固定返回 0 就认定必然关闭 |
| lock / unlock | 同一锁实例、共享/独占、成功条件、释放与重获 | 用读锁声明写保护；未知状态当成功 |
| recv_source | 来源确实是输入根；载体是出参还是返回对象 | 只有 allocator；或把普通 memcpy 当网络接收 |
| copy | 目的对象、实际源、长度、容量分别有哪些事实 | 只有目的 carrier 却声称完整边界约束 |
| callback_register | 函数指针位置、上下文位置、异步时机与生命周期 | 把 void* 数据当回调；把 detach 当完成 |

能力还要分四层核实：**schema 能表示 → proposal 能提出 → manifest 能发布 → 消费者实际生效**。第三层包含契约编译保留及当前 BuildContext/USR 发布；第二层需用独立发现验证，不能用手填清单代替。`EFFECT_CONSUMERS` 是角色级目录，不是每种 carrier / protocol 的完整支持证明。尤其是返回缓冲区 recv、复制多操作数关系、自定义线程包装器上下文，不应仅因角色存在就宣称覆盖。

## 用户或 Agent 的逐条检查流程

1. 记录实际主配置路径、工程根、平台、目标和语义文件路径；确认读的是待扫描版本。
2. 从源代码列出调用者可观察效果，同时列出“没有该效果”的反例：借用查询、空释放、内部偏移返回等。
3. 对每条效果核对精确实体、对象、守卫、强度、失败路径、资源族和来源边。不同条件或不同释放关系的效果用独立条目更容易审阅。
4. 对照实际编译器和消费者判断支持到哪层。不支持的声明写入 review_reason/开发差距记录；不要添加自创 executable 字段假装已经支持。
5. 通过项目正式 discovery 工作流生成/刷新机器证据。逐条确认或拒绝，保留理由；源码或构建变化后按 stale/重新发现提示处理。
6. 用只读命令核对状态。若直接编辑过 YAML 或仍使用旧版收据，按 `can_complete` 决定是否需要显式完成审阅。

```bash
zscope --config /absolute/project/zscope.yaml --discover-primitives
zscope-config review-semantics --config /absolute/project/zscope.yaml --json
zscope-config review-semantics --config /absolute/project/zscope.yaml --catalog recommended --json
# 仅当 can_complete 为 true 且已经核对完毕时执行
zscope-config review-semantics --config /absolute/project/zscope.yaml --complete
```

发现先根据命名、共享状态、回调与对象传递样例建立候选组。纯拷贝、格式化等操作不单独发给模型。每个任务可以包含一组接口，超出上下文时按完整配对拆分。独立的对外资源效果仍可单独提取。CLI 和网页显示队列任务进度，重试或复核会增加实际请求数。没有 200 或 500 项总量上限。

如果任务中断，在同一工程重新执行上面的 `--discover-primitives` 命令，或在网页再次点击“执行自动发现”。程序会校验并复用已完成的结果，重试失败和未完成的目标。源码、依赖证据或模型变化时，受影响的目标会重新提取。保留工程中的 `.zscope_snapshots/semantics/proposal-cache/` 目录即可跨次复用。

discovery 会调用模型并写入原语准备材料，应在项目准备阶段执行；正常扫描只读消费。不要在正在运行的基线共用输入上执行 discovery、完成审阅或编辑 YAML。不要用 `--declare-none` 隐藏已知自定义接口。

Agent 的交付应写清：检查了哪些实体和失败路径、每项实际消费到哪层、哪些仍 unknown、实际运行了哪些检查。不得仅输出“配置完整”或把未运行的发现准确率称为通过。

## Range 的额外约束

Range 的 `benchmark_review.sources` 绑定源文件原始字节，`decisions_digest` 绑定审阅决定，`scope_digest` 绑定范围及反例。换行差异要恢复受支持的 LF 输入；不能改 source 摘要绕过失配。真实改变审阅效果后才重算对应的决定摘要，并保留范围边界。每轮隔离工程仍需从真实 native 构建重新绑定，不能复用另一目录的构建收据。

首版清单包含保守接收角色，不包含完整复制长度关系、自定义异步上下文或所有函数指针绑定。三档基线比较的是这个共同支持范围；清单自比得分为 1 只证明评分器能识别相同输入，不是自动识别系统的召回率。

关联实现：[语义配置与编译](../../zscope/config/project_semantics.py)、[自动 native 推导](../../zscope/semantics/automatic.py)、[项目原语发现](../../zscope/orchestration/primitive_discovery.py)、[配置模块说明](../modules/configuration-state.md)。
