---
doc_contract: zscope-module-v1
covers:
  - zscope/wiki
sources:
  - zscope/wiki/models.py
  - zscope/wiki/discovery.py
  - zscope/wiki/classification.py
  - zscope/wiki/markdown_parser.py
  - zscope/wiki/source_manifest.py
  - zscope/wiki/source_index.py
  - zscope/wiki/maintenance.py
  - zscope/wiki/service.py
  - zscope/wiki/control.py
  - zscope/wiki/page_format.py
  - zscope/wiki/events.py
  - zscope/wiki/schema.py
  - zscope/wiki/lint.py
  - zscope/wiki/compiler/compiler.py
  - zscope/wiki/compiler/changeset.py
  - zscope/wiki/compiler/workset.py
  - zscope/wiki/compiler/llm_compiler.py
  - zscope/wiki/store/revision_store.py
  - zscope/cli/wiki.py
  - zscope/wiki/context/obligation.py
  - zscope/wiki/context/direct_documents.py
  - zscope/wiki/ingestion/registry.py
  - zscope/wiki/ingestion/converters.py
  - zscope/wiki/compiler/project_brief.py
  - zscope/wiki/schemas/project-brief.schema.json
  - zscope/wiki/schemas/schema-registry.json
  - zscope/agents/wiki_compiler/AGENT.md
  - zscope/tools/project_knowledge.py
  - zscope/tools/policy.py
  - zscope/tools/registry.py
  - zscope/mcp/provider.py
  - zscope/web/wiki_service.py
  - zscope/orchestration/hierarchical_discovery.py
  - zscope/orchestration/parallel_analyzer.py
tests:
  - tests/test_wiki_ingestion.py
  - tests/test_wiki_source_index.py
  - tests/test_wiki_maintenance.py
  - tests/test_wiki_compiler.py
  - tests/test_wiki_revision_store.py
  - tests/test_wiki_service.py
  - tests/test_wiki_cli.py
  - tests/test_validator_project_knowledge.py
  - tests/test_wiki_schema_contract.py
  - tests/test_wiki_schema_resolver.py
  - tests/test_wiki_lint.py
  - tests/test_wiki_control.py
  - tests/test_wiki_context_replay.py
  - tests/test_wiki_workflow.py
  - tests/test_wiki_ingestion_multiformat.py
  - tests/test_wiki_project_brief.py
  - tests/test_tool_project_knowledge.py
  - tests/test_wiki_llm_compiler.py
  - tests/test_wiki_chunker.py
  - tests/test_web_wiki_management_api.py
  - tests/test_wiki_constraint_relevance.py
  - tests/test_review_memory_promotion.py
---

# LLM Wiki

## 职责与边界

本模块从所加载 YAML 的父目录（唯一工程根）递归发现 Markdown，确定性地区分说明性文档、生成物、运行时指令、benchmark truth、敏感内容和未知文件。只有 explanatory 文档进入 source index 或 Wiki 编译输入；原始文档只读。

模块还负责按 heading 和行号建立稳定 source section、生成 manifest、执行无 LLM 的候选相关文档查询，并为后续 Wiki revision/compiler 提供版本化来源身份。它不负责漏洞证明、candidate 终态、Validator verdict 或修改原始项目文档。

## 托管资料与项目背景

`zscope-wiki -c <yaml> import <工程内相对路径...>` 支持 Markdown、纯文本、RST、AsciiDoc、DOCX、HTML、XLSX、CSV 和 PDF。每份资料在 `project.wiki.imports_dir` 有原件、归一化 Markdown 和收据。`imports` 可查看收据，`remove-import` 按 ID 移除。发现阶段单独读取已启用且摘要匹配的托管文档，沿用敏感内容过滤。检索结果携带原名、类型、作用域、页码和行号。PDF 的图像页仅在选定视觉 profile 后送去转写，缺少渲染依赖、超过上限或转写失败时，收据列出跳过的页码和原因。

启用编译与 `project_brief_enabled` 时，已接收资料可生成 `zscope.project-brief.v1` 背景卡。增量编译可调用编译 profile 总结文档，逐项核对引用，离线构建可摘取带出处的原文。人工钉选通过 `ProjectKnowledgeService.save_human_overrides(list[str])` 保存，下次编译写入新卡。卡片随 revision 写入 JSON 和 SQLite，由 lint 核对两份投影、摘要、预算与引用。活动会话固定自己的 revision；Validator 和 Deep 以卡片作为需要源码核对的全局前提。

`search_project_knowledge` 支持查询、类型和模块筛选，可同时返回文档章节与已有约束。`read_knowledge_section` 按 `docref_*` 分页读取固定索引中的章节。两工具只在 active 分析会话开放；文档查询不产生 Validator 代码事实。MCP 使用 `zscope.wiki.read_section` 读取当前工程中可解析的引用。

## L2 约束的适用范围

文档可直接写出 `module:src/net`、`topic:packet-life`、`type:net::Packet`、`config:queue.depth` 或 `project:alpha`。编译器从当前文档及分块的原文提取这些声明，和已有 API、符号一起校验模型提交的主体与引用。托管资料的 `scope_paths` 随引用写入约束的 `scope.path_globs`。读取较早 revision 时，查询从已固定的来源引用恢复其中保存的路径范围。

候选查询先核对工程、适用路径、约束状态和当前 revision 的来源引用，再按符号或结构体、模块目录层级、路径范围和缺陷族给约束排序。同一模块中更具体的目录有更高权重；通用主题可凭相关缺陷族入选。相同分数按约束 ID 排序。选择结果的 `ranking_version` 为 `documented-constraint-rank.v3`，每个候选最多 20 条，和全局背景卡片共用 4096 token 上限。

误报记忆页可将人工审阅的建议写成一份托管 Markdown。原文保留模式 ID、适用主体、核验条件和例外，再由当前工程增量维护。选择全局卡片时，简短约定和来源标记也写入人工钉选。Validator 可循引用查看原文，结论仍由当前源码证据决定。

## 主数据流

`YAML directory -> discovery -> classification -> Markdown sections -> source-manifest/source-index -> WikiStore/direct fallback -> session-pinned ProjectKnowledgeService -> entry analysis/Validator/Web/MCP`

扫描 workflow 将 Wiki 编译作为 session 级前置阶段：入口发现完成后执行一次 `wiki_compile`，等待编译、发布或 direct-source fallback 准备全部结束，再启动入口分析和验证。批量入口、辅助 Analyzer 与 scan-level Validator 共享同一个只读服务；单个入口结束不得释放共享资源，由 session 在扫描结束时统一关闭。

Analyzer preflight 和 Web rebuild 用内存中的 `WikiIngestPlan` 记录批次变更、基础 revision 和预算。Compiler 从 source index 逐篇读取新增或修改的文档，先规划分块，再为每个模型调用构建并校验有界的 `IngestWorkset`。`WikiStore.apply_changeset()` 校验合并后的 `WikiChangeSet`，经 staging 和 SQLite projection 发布一个不可变 revision，再原子切换 active pointer。

新 revision 不生成 LLM Wiki 页面或 edge；旧 revision 的页面仅为读取/回放兼容。新 Constraint 不包含 `normalized_value` 或 `page_refs`；旧 revision lint 时会剥离这两个历史字段。source index 必须独立于 Wiki store，使 Compiler 不可用或 Wiki 损坏时仍能返回带路径、标题、行号和 digest 的原文摘录。Schema `$ref` 只通过本地 registry 解析，不访问网络。

Compiler 终态工具 `emit_project_constraints` 只接受最小语义 proposal。程序生成稳定 constraint ID、scope、authority、status、revision/digest，并校验来源、去重和 stale 传播。`index.md` 保留为 revision metadata projection，不承载运行时页面知识；`audit-events.jsonl` 是 `log.md` 和 active transition replay 的唯一事件来源；`log.md` 可以从完整有效的事件链原子重建。

发送给 Compiler LLM 的 user 输入不是完整 `IngestWorkset`，而是每个 accepted Markdown 文档单独生成的四字段 JSON：`file_path`、`title`、`change` 和精简 `sections`。每个 section 只保留 `ref_id`、标题路径、行号和原文；`workset_id`、source ID、manifest digest、source catalog、subject ID allowlist、limits 等程序字段不会进入模型上下文。`removed`/`noop` 不进入 Compiler。程序可在 Workset 中设置 bootstrap 标记以稳定产生 `change=initial`，否则按 base revision 推导。投影拒绝多文档、缺失/越界 section 或无法解析的 source ref；终态 proposal 仍使用对应文档的完整 Workset 进行 allowlist、schema 和跨字段校验。

LLM Compiler 的稳定业务和安全规则唯一维护于 `zscope/agents/wiki_compiler/AGENT.md`；Provider 通过 `SpecRegistry` 将该 Agent 契约加载为 system prompt，不再在 Python 中复制硬编码业务提示。终态工具 schema 负责暴露 subject-kind enum 和最小 proposal 结构；每条 proposal 显式提交 `subject_kind`，而 `subject_id` 由模型生成并在程序侧按当前 Workset allowlist 校验；`schema_version` 不属于模型输出，由程序补充。`summary` 也不属于模型输出，由程序根据 outcome、proposal 数量和 source results 确定性生成。当前 Workset、工具 schema 和重试次数由程序作为运行时参数提供。Compiler 只能通过终态工具 `emit_project_constraints` 提交 constraint-only ChangeSet，正文 JSON 不作为成功输出。每次终态提交立即执行 Schema、workset allowlist 和跨字段不变量校验；失败原因作为 tool result 回送模型，最多进行五次受控尝试。多文档调用的 proposal 在程序侧合并后只发布一个 revision；summary 不参与 revision identity。

`project.wiki.compiler_max_tokens`、`max_wall_seconds` 和 `max_constraints` 默认均为 `null`，表示不施加对应的 Wiki 局部预算。`max_constraints` 同时限制单次 Compiler proposal 数量和每个 revision 最终保存的 constraints 总数；Validator 每个候选由程序最多选择 20 条匹配约束，未选择项记录在 `omitted_constraint_count`，该选择上限不依赖 schema 的数组上限。Direct source fallback 也由程序最多选择 20 条原文摘录，未选择项记录在 `omitted_source_excerpt_count`，不依赖 schema 的数组上限。Wiki 与 direct source fallback 共用 4096 token 的 `project_knowledge` 上限；调用方可传入更小的 `max_tokens`，但不能超过 4096。`compiler_max_tokens=null` 时 Compiler 不覆盖 `llms.<profile>.max_tokens`，通用 LLM Client 的物理请求 completion 上限保持有效。Markdown 文件大小只由 `project.wiki.max_file_bytes` 控制。大型文件由 Compiler 按 section 规划为不重叠的临时 chunk，未知模型上下文窗口按 32K token 保守规划。Schema 大小、ID allowlist、磁盘读取和 provider timeout 等结构性边界不属于这些可选预算。

Web 重编和扫描共用 `concurrency.wiki_compiler_workers`，还会继承 `execution.max_workers`，都省略时编译器默认使用 4 个线程，并支持跨文档并发分块编译。LLM Client 的 endpoint/global in-flight 限制仍会进一步收紧实际请求数。chunk 结果按稳定 ordinal 顺序聚合；若单块响应触发输出长度截断，编译器先追加收束提示重试，仍截断时最多折半拆分 3 层（`split_workset_in_half`），任一 chunk 最终失败都会使该文档整体编译失败并回退到 direct source。超长 Markdown section 不再静默截断，而是使用带字符偏移的 fragment 来源引用。

`zscope/wiki/control.py` 是 Web 与 MCP 共用的只读控制面，只暴露 active revision status 和候选相关 query。调用方不能传入任意 project root、state root 或写操作；Web 使用 `GET /api/wiki/status`、`GET /api/wiki/query`，MCP 使用 `zscope.wiki.status`、`zscope.wiki.query`。

项目知识库首页通过 `GET /api/wiki/dashboard` 在一次请求中复用来源清单，先展示资料、人工固定内容和当前可用的背景与约束。每次发现都重新读取正文并核对摘要，只有来源、文档元数据和人工覆盖内容一致时才复用本项目上次解析的清单。来源过期或尚未发布时，首页不构建回退检索索引。Web 原文检索直接在内存中按章节分页，沿用完整索引的匹配和排序规则。已发布版本的冲突通过 `/api/wiki/conflicts` 独立加载。文档、约束和冲突组分批显示。

模型分块先查首选模型的 `model_context_windows`，再查 `context_window`，两者都未知时按 32,768 token 规划。输出预算遵守 Wiki 与模型上限中的较小值，允许低于 256。背景卡片还受原有 1,000 token 上限约束。Web 和 MCP 重编任务在 `compiler_limits` 中列出生效值。分块放不下时，`stage=chunk_planning` 的失败信息包括文档、行号、预估 token 和可用预算。模型抽取失败单独标记为 `extraction`。

Web 检索与副驾驶 `zscope.wiki.search` 共用分页。正文处理 1 至 500 字查询中的全部去重词。默认每页 25 条，`limit` 范围为 1 至 100。检查 `total`、`returned`、`has_more`、`truncated` 和 `next_offset`，翻页时保留原查询及筛选。单条摘要最多 420 字符，`snippet_truncated` 标出节选。

## 必须保持的不变量

- 遍历不跟随目录 symlink；文件 symlink 解析后越出 root 必须拒绝。
- 配置解析后的 `project.wiki.state_dir` 以受验证的 project-relative 动态 prune root 传入 discovery、manifest 与 source index；该目录及其子树不会进入语料、digest 或索引，即使其名称不是默认 `.zscope_knowledge`。
- `.git`、`.zscope_knowledge`、`.zscope`/`.zscope_jobs`/`.zscope_bc`/`.zscope_svf_cache`/`.zscope_acceptance`/`.zscope-compile-commands`/`.zscope-link-targets` 等内部运行目录、项目根目录由 Z-SCOPE 生成的扫描报告 Markdown（`zscope_batch_report*.md`、`zscope_report.md`、`report*.md`）、Wiki 输出、`AGENTS.md`、`GROUND_TRUTH.md`、生成报告和敏感文件不得进入 explanatory corpus；用户 override 不能删除 mandatory exclusion。
- `project.wiki.documents.exclude` 是 fail-closed 的项目相对 corpus 过滤器，必须同时作用于 Analyzer、Web 和 MCP 的 manifest/source-index；命中项保留 `user_excluded_path` descriptor，且 override digest 进入 manifest identity。
- revision freshness digest 只纳入受支持的 Markdown 文档及其读取/分类结果；非 Markdown 文件和 `unsupported_extensions` 仅作为发现诊断元数据，不得因日志、报告、源码或其他生成物的增删改触发 Wiki maintenance。
- 不确定分类 fail closed 为 `unknown`；同一路径不能同时成为 accepted source 和 excluded descriptor。
- `source_id` 由 project identity、source kind 和相对路径稳定计算，content digest 单独表示版本。
- 新 revision 不生成页面或 edge；页面状态过滤只适用于旧 revision 读取兼容，页面不参与 digest、匹配或 Validator 注入。
- 纯 `removed_source_ids` delta 不调用 LLM，也不接受页面正文、约束或 edge proposal；RevisionStore 仅确定性传播 ref 不可解析和 constraint stale，再发布 current-manifest revision。只有包含 added/changed source 的 delta 才允许 Compiler 生成约束。
- removed-only 的 deterministic ChangeSet 使用 `zscope.wiki.removal.v1` provenance，并只记录受影响的 `docsrc` ID 和固定 reason；不得生成“源文档原内容”或“旧 Wiki 内容”的猜测性 Markdown。
- direct fallback 只返回有来源的原文摘录；没有命中返回 `none`，不能从文档猜测 constraint，也不能改变 Validator verdict。
- active Wiki context 只消费当前 manifest pin 下 status=active 或 status=conflicted、authority=documented_contract 且 source refs 可解析的 constraint；conflicted constraint 会连同有界的冲突摘要注入 Validator，供其结合源代码裁决，不能单独作为结论；背景页本身不计作 Wiki 注入证据。
- `ProjectKnowledgeService` 在扫描开始时快照一个 active revision；并发 Validator worker 不得重新读取 active pointer。Validator cache identity 必须包含 project knowledge schema、mode、revision、manifest、context digest 和 ranking version。
- 同一 scan session 不得由入口 Analyzer 重复执行 Wiki preflight/Compiler，也不得并发争抢 `compiler.lock`；共享服务的生命周期必须覆盖全部入口与最终验证队列。
- Wiki 编译块继承调用方的取消令牌和截止时间。配置 `max_wall_seconds` 后，同轮文档、分块和背景卡片共享编译时间预算。局部超时会停止后续模型调用，保留已发布的 revision，不取消外层扫描。已开始的调用按协作取消机制退出。
- candidate revision 在切换 active pointer 前必须完成 Constraint Schema 和完整 `lint_revision()`；lint 结果必须写回 revision metadata，不能预置固定 `passed`。lint、SQLite projection 或 active pointer 发布失败时将该 revision 标记为 failed、重建程序拥有的 `log.md`，并保留旧 active revision。
- Compiler provenance 是程序拥有的字段；无论模型是否提交 `compiler` metadata，发布前都必须以实际 adapter、prompt version 和 client model 无条件覆盖。Compiler unavailable 时同样不切换 active pointer；Validator 记录 fallback reason 并回到 source-index direct fallback。
- `build_only` 在 manifest 改变时也必须发布 current revision，但不向 Validator 暴露 context；`auto_maintain + compiler_enabled` 可对 deterministic revision 做一次 LLM enrichment，已经是 LLM/mixed revision 且 manifest 未变时不得产生 revision churn。
- 若 manifest 变化但 `compare_manifests()` 得到的 accepted Markdown delta 为空，Analyzer 发布不调用 LLM 的 manifest-only freshness revision，复用父 revision 的约束/来源投影；不得把空 delta 改写为全部 accepted 文档重新编译。仅当 active revision 没有已物化约束时，才允许按 accepted 文档执行 bootstrap。
- `audit-events.jsonl` 使用 `zscope.wiki-event.v1` 哈希链；每个事件的 `previous_event_digest` 必须连接前一事件，lint 必须检测断链。
- event replay 重建的 active revision 必须与 `active.json` 一致；`log.md` 必须与同一事件链的程序投影字节等价。
- `active.json`、revision metadata、source manifest、page/index/log 和 audit event 文件都按不可信磁盘输入处理：固定 revision ID、大小、UTF-8、symlink 和 state-root 路径边界，任何非法状态不得参与路径拼接。
- audit event replay 使用有界逐行读取；损坏链不能被下一次 append 重置为新链。lint 对 SQLite object 数量、JSON/Markdown 大小、错误输出和 disk/SQLite projection 执行固定上限。
- active/shadow 查询在运行时消费 revision 前必须通过完整 bounded lint；page/index/event 或 SQLite projection 被篡改时丢弃 Wiki snapshot，并保留 direct-source fallback。
- 编译分块的引用和主体必须在该 Workset 的允许范围内。合并后的 proposal 必须由每篇被引文档独立允许其主体，`source_result` 只能使用该条结果所属文档的引用。任一文档编译失败时隔离整个批次，保留原 active revision。
- Web/MCP Wiki query 必须服从配置中的 project root、state dir、分类覆盖和显式配置的资源/token 上限；默认 `null` 时不得自行恢复旧的 2000/3500 token 隐式上限，且不得暴露 build、rollback 或任意文件读取能力。
- Wiki state directory 必须是 project-root 内不经过 symlink 的相对目录；status 只返回 bounded metadata projection，不返回绝对路径或内部异常文本。

## 对应测试与验证命令

```bash
python -m pytest -q tests/test_wiki_ingestion.py tests/test_wiki_source_index.py
python -m pytest -q tests/test_wiki_schema_contract.py tests/test_agent_docs.py
python -m pytest -q tests/test_wiki_control.py tests/test_web_wiki_api.py tests/test_mcp_policy.py
python -m pytest -q tests/test_wiki_context_replay.py tests/test_wiki_maintenance.py
python -m pytest -q tests/test_wiki_compiler.py tests/test_wiki_revision_store.py tests/test_wiki_lint.py
python -m pytest -q tests/test_wiki_constraint_relevance.py tests/test_review_memory_promotion.py
```
