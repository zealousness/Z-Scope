---
doc_contract: zscope-module-v1
covers:
  - zscope/review_memory
sources:
  - zscope/review_memory/models.py
  - zscope/review_memory/schema.py
  - zscope/review_memory/schemas/schema-registry.json
  - zscope/review_memory/identity.py
  - zscope/review_memory/store.py
  - zscope/review_memory/extractor.py
  - zscope/review_memory/quality.py
  - zscope/review_memory/worker.py
  - zscope/review_memory/lifecycle.py
  - zscope/review_memory/matcher.py
  - zscope/review_memory/projector.py
  - zscope/review_memory/replay.py
  - zscope/cli/review_memory.py
  - zscope/web/services.py
  - zscope/core/validation/runner.py
  - zscope/config/config.py
  - zscope/config/support.py
  - zscope/web/review_memory_service.py
  - zscope/web/semantics_service.py
  - zscope/web/wiki_service.py
  - zscope/web/static/dashboard_review_memory.js
  - zscope/agents/review_memory/AGENT.md
  - zscope/agents/review_memory/agent.py
  - zscope/review_memory/schemas/false-positive-pattern-proposal.schema.json
  - zscope/core/validation/pipeline.py
  - zscope/common/validator_protocol.py
  - zscope/reporting/views.py
tests:
  - tests/test_review_bulk_io.py
  - tests/test_review_memory_acceptance_gaps.py
  - tests/test_review_memory_extractor_boundaries.py
  - tests/test_review_memory_lifecycle.py
  - tests/test_review_memory_replay.py
  - tests/test_validator_review_memory.py
  - tests/test_validator_replay.py
  - tests/test_validation_runner.py
  - tests/test_web_user_config_workbook_api.py
  - tests/test_config_options.py
  - tests/test_agent_docs.py
  - tests/test_review_memory_quality.py
  - tests/test_review_memory_suppression_levels.py
  - tests/test_report_suppressed_view.py
  - tests/test_review_memory_promotion.py
  - tests/test_web_review_memory_api.py
---

# Validator Review Memory

## 职责与非职责

`zscope/review_memory/` 保存人工拒绝 finding 的原始反馈，并将误报模式作为历史 advisory 上下文提供给 Validator。本文描述当前源码行为；设计目标与当前限制分开列出，不以实施记录中的阶段完成标记代替运行时事实。

三个相近模块的边界如下：

| 模块 | 所有权与用途 | 状态载体 |
|---|---|---|
| `zscope/review_memory/` | ReviewRecord、模式提议、历史提示、抽取任务和回放记录 | 独立项目级 `review-memory.db` 和 JSON/JSONL |
| `zscope/memory/review_memory.py` | 既有 baseline/suppression 反馈门面 | `UserConfigStore`；归属[配置、语义与状态](configuration-state.md) |
| `zscope/wiki/` | 项目说明文档与约束上下文，不承载误报模式 | Wiki revision；归属[LLM Wiki](wiki.md) |

本模块维护人工误报反馈及跨点复检线索。源码裁决归 Validator 和证据校验器，历史模式作为检查项提供给 Validator。Validator 用当前源码核验后，报告可以按策略折叠该 finding。

## 主入口和数据流

```text
Web save_validation_feedback
  └─ persist_validation_feedback
       ├─ 既有 baseline / suppression
       └─ rejected → ReviewRecord
       └─ auto_extract worker / CLI extract
                             └─ 程序型 proposal / LLM 语义提议
                                  └─ qualification → advisory
                                       └─ matcher → projector
                                            └─ Validator v3 evidence_slice.review_memory
```

- `ReportFeedbackService` 在 `project.review_memory.mode != off` 时尝试创建 Store。当前归档位于既有 user-config 反馈持久化分支内，没有 `user_config_store` 时会提前返回。
- 只有 rejected 更新生成 ReviewRecord。空白、纯结论、过短或缺少锚点的理由保存为 `local_only`，同时写同点基线。合格理由保存为 `pending_extraction`，后台执行抽取。质检返回中文提示和缺陷模板，草稿整理可标出待用户补充的位置。
- 归档分支异常进入 `review_memory.errors`，不回滚已执行的 baseline/suppression 写入。Store 初始化异常当前只使 Store 不可用，未逐条回传初始化错误。
- 批量导入复用基线库连接。每条复核独立提交，计算指纹和处理下一条时不持有上一条的数据库写锁。同一位置的多个构建分别落库，旧版删除链接仍须提供与原记录相符的构建身份。折叠项先恢复到待复核视图，再按刷新后的报告身份提交复核。
- `extraction=auto_extract` 时，`extract/active` 保存反馈后自动创建并消费后台任务；`async_cli` 保留手动 CLI 抽取。
- Validation runner 仅在 `mode=active` 时查询模式；查询异常记 debug 日志，继续原验证路径。

单条成功归档的反馈响应包含：

```json
{
  "review_memory": {
    "recorded": true,
    "records": 1,
    "review_id": "review_...",
    "extraction_status": "pending_extraction",
    "items": [{"review_id": "review_...", "extraction_status": "pending_extraction"}],
    "errors": []
  }
}
```

批量响应以 `items` 表达逐条结果；顶层 `review_id`、`extraction_status` 仅在成功归档一条时提供。

## 数据模型与源码所有权

| 对象 | 主要字段 | 边界 |
|---|---|---|
| ReviewRecord | `review_id`、`project_id`、`finding`、`candidate_snapshot`、`candidate_projection`、`user_rebuttal`、`source_context`、`evidence_refs`、`repository_identity`、`status`、`created_at` | Candidate 快照和人工说明不得被抽取器覆盖；projection 由程序按稳定字段契约生成 |
| PatternProposal | `pattern_id`、`scope`、`match_contract`、`contract_digest`、兼容的 `trigger_features`、`false_positive_reason`、`required_checks`、`counter_conditions`、引用、源指纹、来源 review IDs、`generator`、状态和时间 | match contract 由 Candidate 已有字段组成；LLM 只能选择程序提供的谓词，不能发明路径或值 |
| PatternMatch | pattern/scan/issue 身份、`match_basis`、`source_compatible`、`injected`、`validator_status`、成本、`overturned` | Store 可持久化；当前 CLI replay 写入的是投影记录，不是实际 Validator 调用回执 |
| extraction job | `job_id`、`review_ids`、`status`、`attempts`、`error`、时间 | 独立 SQLite 表，不属于 Wiki revision |

`identity.py` 用规范排序 JSON 的 SHA-256 前缀生成 review/pattern ID，时间采用 UTC。Web review ID 的输入含项目、issue ID、dedup key 和 rebuttal；pattern ID 由项目、scope 和规范化 match contract 派生，因此相同模式可合并不同 review event。当前 `project_id()` 优先使用配置 ID，否则回退项目路径，不等于完整 Git 仓库身份校验。

`save_record()` 对同一 review ID 禁止修改项目、finding、原始 rebuttal、源码上下文、引用、仓库身份和创建时间；抽取状态、错误等可更新。当前 Web 从 finding 现有字段复制 snippet/fingerprint/refs，`repository_identity` 写为空对象；它没有重新从源码文件读取、核验引用或自动补全 Git 身份。

## Store、Schema 与审计

默认目录相对 YAML 所在工程目录：

```text
.zscope/review-memory/
├── review-memory.db          # records / proposals / matches / extraction_jobs
├── active.json               # advisory pattern IDs、revision、digest、更新时间
├── records/<review_id>.json
├── proposals/<pattern_id>.json
├── audits/events.jsonl       # event、at、prev_hash、event_hash 与事件载荷
├── replays/<scan_id>.jsonl   # save_match 追加记录
└── exports/                 # 预建目录；CLI export 使用显式 --output
```

- Store 拒绝绝对 `state_dir`、`..`，并对解析后的状态根检查 project-root 包含关系。不要据此推断所有子路径都具备抗 symlink 竞态保护。
- records/proposals/active JSON 使用临时文件替换；SQLite 写入、JSON 发布、审计追加是分开的步骤，不构成跨介质事务。`active.json` 不是完整不可变 revision 快照。
- 每次保存 proposal 都重建 advisory 集合摘要并递增 active revision；非 advisory proposal 保存也会触发 revision 变化。
- Schema registry 独立于 Wiki，登记 review record、pattern proposal、pattern match 和 operation 四份 schema。`validate_registered()` 检查 schema ID 与文件 `$id`；安装 `jsonschema` 时执行 Draft 2020-12 校验，未安装时只保留手写校验，不能宣称完整 schema 校验始终启用。
- `append_audit()`、`verify_audit_integrity()` 位于 `store.py`；`audit.py` 目前只是说明入口。hash chain 可检查事件链一致性，但不是签名或可信时间证明。事件未保存全部对象快照，不能单凭事件链重建完整状态。
- `export_json()` 返回 records、proposals、matches、jobs、active 与 audit integrity；应连同原始数据库和 JSON 状态备份，而不是将摘要当作恢复机制。

Web 侧栏和 `/api/review_memory/summary` 使用 SQLite 分组计数。待完善记录、冲突、误报基线、模式摘要和升级建议分开读取，每批 30 条。升级建议先按目标筛选再分页，只取本页对应的升级收据。与当前报告关联的抑制和推翻数量由 `/api/review_memory/report_counts` 独立读取，按报告版本复用统计结果。大报告仍在建立索引时，用户可以浏览和编辑记忆记录。

CLI `list` 和 `export` 在同一 SQLite 读事务中逐行输出各表，`export` 在完成后原子替换目标文件。活动提案清单和提案摘要按原有排序及 JSON 编码逐项计算。Linux 追加审计事件时持有文件锁并从尾部读取上一条摘要，`verify_audit_integrity()` 仍从头核验整条链。

批量回写与单条确认优先通过 SQLite `review_record_keys` 按构建身份和原始匹配字段索引候选记录（历史未建索引行或直接 SQL 写入行在观察到 `data_version` 变化时按需增量回填）。命中记录后才按来源记录和复核主题建立提案索引。每次命中仍检查原记录、匹配优先级和当前状态。同一连接观察到 SQLite `data_version` 变化时重新校验增量行与提案，避免遗漏其他写入者新增的记录或提案。

## 抽取与生命周期

`proposal_from_record()` 从 Candidate JSON 的程序稳定字段投影生成 `match_contract`。支持函数名、history/candidate identity、root cause、source/sink/resource identity、candidate kind/source 和其他已注册枚举字段。contract 的 groups 为 OR，每组的 all 谓词为 AND；函数名可以产生函数级命中，root-cause/语义字段可以跨函数复用。`candidate_id`、位置、代码片段和自由文本只用于审计。旧的 `trigger_features` proposal 仍按旧逻辑读取。

`extract_with_llm()` 使用 `LLMClient.chat_completion` 请求 JSON，补充原因、检查条件、反例条件和候选特征。LLM 引入原记录之外的 evidence ref 会被拒绝；不在程序特征白名单中的 `(kind, value)` 被标成 `matchable=false`。CLI 使用 `llms.default`，模型和 extractor version 写入 `generator`。原始 rebuttal 保留在 ReviewRecord 中。

当前 qualification 要求：项目非空、状态为 `proposed/advisory`、至少一个非空 matchable feature、非空 evidence refs，以及 required checks 或 counter conditions 至少一项非空。它尚不核验引用是否可解析、规则版本或特征真实性；不要把它等同于完整设计门禁。

- 同一问题和构建重复提交相同误报理由时复用有效记录及已有抽取任务。撤销后再次提交相同理由会创建新事件，旧记录保留为 `superseded`。后台和 CLI 提交抽取结果时都核对原复核记录，迟到的成功或失败不会覆盖撤销决定。
- 后台保存 `rebuttal_quality`、追问、带来源的冲突告警和可选的升级草案。只有 `actionable` 且通过 qualification 的提议可成为 `advisory`。追问保存为 `needs_clarification`，源码冲突保存为 `conflict_warning`，提取失败保存为 `proposal_failed`。
- `--retry-failed` 重试失败记录，`--retry-all` 重新处理符合条件的记录。所有抽取入口排除 `local_only` 和 `superseded`。
- Pattern schema 接受 `pending_extraction`、`proposal_failed`、`proposed`、`semantic_only`、`advisory`、`stale`、`disabled`、`deprecated`，但 Store 尚非严格的状态迁移图。
- `enable` 会重新检查模式能否成为 advisory。Web 管理页允许审阅后重新启用 `disabled` 或 `stale` 模式，资格检查通过后才恢复为 advisory。后台和 CLI 抽取会保留停用状态。
- `stale` 显式修改一个模式；`refresh-stale --fingerprint` 将源指纹与给定全集无交集的 advisory 模式标为 stale。不要只传单个 finding 的指纹冒充项目当前完整集合。
- jobs 使用 `pending/running/completed/failed`。当前没有 worker lease、并发领取和崩溃自动恢复；不要并行执行同一 job。客户端初始化失败和尝试次数回写等路径仍需更完整的治理。

## Validator 匹配、预算与缓存

runner 读取同项目、同构建的 advisory 模式，先匹配规则、类别和 contract。组间取 OR，组内取 AND。规则目录版本及摘要、规则 revision 和 Candidate Schema 版本用于审计。同类候选还可按 FTS5 和符号重叠召回，缺少 FTS5 时使用 Python 词条重叠。

每个 finding 默认最多 3 条模式，按 `match_tier` 标记为 `contract` 或 `semantic_recall`。projector 保留检查项、反例和来源 review IDs，受独立预算限制。

`project_hints()` 输出 `zscope.validator-review-memory.v1`，含 `authority: advisory`、`hints` 与候选/选中/省略数量、token budget。当前固定最多 3 条，按 JSON 字符数除以 4 估算单条成本；超预算停止选择。该估算不是模型 tokenizer 计数，也未包含完整封套开销。

runner 在整体证据拟合后记录本次实际注入列表。默认 hint 预算 1200，`max_patterns_per_finding=0` 关闭模式召回。

命中模式和同点漂移复检均使用当次请求的证据和核验结果。

同点、同构建、未漂移的基线进入 `suppressed_by_human_baseline`。内容或依赖哈希发生漂移时，Validator 会收到 `prior_human_rejection`，原前提失效或结论不确定时重新浮出。只有本次注入的模式或历史基线通过 Validator 核验、反例未触发且引用当前构建的源码事实时，才会进入 `suppressed_by_review_memory`。

报告通过 `report_views.suppressed` 展示这两类折叠记录。人工推翻时，Store 清理同点误报基线、更新匹配回执并记审计。同一模式累计被推翻两次后自动停用，推翻可发生在不同位置。

## 人工升级知识

在「误报记忆 → 知识升级建议」审阅草稿及反例后，可将可用模式的 `actionable` 建议写入当前工程。Wiki 目标写入有 `promoted_from_review_memory:<pattern_id>` 标记的托管文档并启动增量维护，也可将简短条目钉选到全局背景卡片。C/C++ 的原语目标在项目语义 YAML 中追加 `pending` 接口，后续绑定、审阅和生效沿用项目原语流程。Java 工程拒绝原语目标。

服务按模式和用途保存升级收据，重复点击返回原收据。模式建议变化后，已有目标由审阅者在目标页面维护。抽取 worker 只产出建议，人工点击升级才会跨库写入。审计事件为 `review_pattern_promoted`。

## 配置与 CLI

以下是合并到现有 `config_version: 3` YAML 的项目配置片段，不是完整配置文件：

```yaml
project:
  review_memory:
    mode: off
    state_dir: .zscope/review-memory
    project_scope: project
    extraction: auto_extract
    llm_enabled: true
    max_patterns_per_finding: 3
    max_context_tokens: 1200
    auto_fold_verified_matches: true
    stale_on_source_drift: true
    allow_direct_suppression: false
```

`off` 关闭 Web 归档和 Validator 注入；`archive` 只归档；`extract` 自动抽取但不注入；`active` 自动抽取并增加 advisory 注入。`extraction=async_cli` 时不自动消费任务。数量/token 非负，scope/extraction 固定取值，direct suppression 永远不得开启。

实际命令入口是 `zscope-review-memory`，不是 `zscope review-memory`。以下占位 ID 需替换为 list/proposals/jobs 返回值：

```bash
zscope-review-memory -c zscope.yaml list
zscope-review-memory -c zscope.yaml show REVIEW_ID
zscope-review-memory -c zscope.yaml extract --review-id REVIEW_ID
zscope-review-memory -c zscope.yaml extract --review-id REVIEW_ID --retry-failed
zscope-review-memory -c zscope.yaml extract --review-id REVIEW_ID --retry-all
zscope-review-memory -c zscope.yaml extract --enqueue
zscope-review-memory -c zscope.yaml jobs
zscope-review-memory -c zscope.yaml extract --job-id JOB_ID
zscope-review-memory -c zscope.yaml proposals
zscope-review-memory -c zscope.yaml enable PATTERN_ID
zscope-review-memory -c zscope.yaml disable PATTERN_ID
zscope-review-memory -c zscope.yaml stale PATTERN_ID
zscope-review-memory -c zscope.yaml replay PATTERN_ID --input report.json --output replay.json
zscope-review-memory -c zscope.yaml export --output review-memory.json
```

所有命令显式指定配置。YAML 父目录是唯一工程根，跨目录执行宜使用绝对配置路径；工程内相对路径从该目录解析，不再填写独立根目录字段。`--enqueue` 只存任务，需另行执行 `--job-id`；没有自动消费。`extract` 可能向配置模型服务发送完整 ReviewRecord（含 snippet 和人工说明），并非所有源码都只留本机。导出文件同样可能包含敏感源码，应在发送、共享或提交前审查。

## Replay 与测量边界

`review_memory.replay.paired_replay()` 读取报告 `issues/findings`，比较历史状态与假想 hint 投影，输出 `mode=offline_paired_projection`、`validator_invoked=false`、`verdict_changed=false`。CLI 经统一报告读取层支持传统 JSON 和共享对象存储封套，可写 JSON 结果，并保存命中 PatternMatch。

`potential_false_suppression` 统计命中且历史状态为 validated/confirmed/true_positive 的项，不是实测误抑制；`pattern_overturn_count` 当前按命中且 rejected/false_positive、有 rebuttal 的项计数，不等于模式被人工推翻。CLI match 的 `injected/overturned` 也来自投影/历史状态，不能作为实际 Validator 遥测。该回放不验证输入报告项目身份，运行前必须人工确认项目归属。

另有 `zscope/benchmarking/replay_bundle.py` 的构建期 `review_memory` 可选字段，参与 group/bundle hash，并由 `validator_replay.py` 投影给 executor。当前它把同一 projection 复制到各 group，不执行逐 finding 匹配或完整 advisory 校验；哈希绑定不代表内容获得 proof 权限。Review Memory CLI 尚未串联该 executor 做 baseline/advisory 成对执行，不能把离线投影称为真实 Validator paired replay。相关独立执行协议见[Benchmark 模块](benchmarking.md)。

## 常见变更应落到哪里

- 数据契约与身份：`models.py`、`schemas/`、`schema.py`、`identity.py`。
- 模式、任务、升级收据和审计归 `store.py`。显式升级由 Web 服务调用所选知识库或项目原语的写入入口。
- LLM 语义抽取与激活门禁：`extractor.py`、`lifecycle.py`。
- 模式选择与上下文预算：`matcher.py`、`projector.py`；接入点在 validation runner。
- 反馈 API：`web/services.py`；CLI 命令：`cli/review_memory.py`。
- 抽取 Agent 契约位于 `zscope/agents/review_memory/AGENT.md`；CLI 使用 compact extraction projection，并通过 `emit_review_pattern` final tool 提交。final tool/schema 校验失败最多重试两次，LLM 网络重试仍由共享 `LLMClient` 管理。
- CLI 抽取通过共享 conversation recorder 将完整 LLM 会话归档到
  `<YAML 所在工程目录>/.zscope_conversations/`，与其他 Agent 使用相同的 JSONL/Markdown
  格式；`records/` 和 `proposals/` 仍分别保存原始反馈与结构化抽取结果。
- 公共配置：`config/config.py`、`config/v3.py`、`config/support.py`；不要向用户 YAML 暴露 RuntimeSpec 私有字段。
- 运行时能力变化同步本文及对应跨模块文档；本次文档建立不修复上述实现限制。

## 对应测试与验证命令

```bash
python -m pytest -q tests/test_agent_docs.py
python -m pytest -q tests/test_review_memory_acceptance_gaps.py tests/test_review_memory_extractor_boundaries.py tests/test_review_memory_lifecycle.py tests/test_review_memory_replay.py tests/test_validator_review_memory.py
python -m pytest -q tests/test_config_options.py tests/test_web_user_config_workbook_api.py tests/test_validation_runner.py tests/test_validator_evidence_slice.py tests/test_validator_replay.py
```

这些测试是定向契约/回归入口，不代表所有设计门禁或生产安全已验收；不需要启动 benchmark 扫描。

## 权威源码和关联文档

- 稳定入口见本文 frontmatter 的 `sources`；架构位置见[架构文档](../architecture.md)。
- 反馈接口见[接口与报告](interfaces-reporting.md)，Validator 决策边界见[分析流水线](analysis-pipeline.md)。
- 既有 baseline/suppression 见[配置、语义与状态](configuration-state.md)；Wiki 语义见[LLM Wiki](wiki.md)。
- [实施记录](../archive/implementation/review-memory.md)保留历史阶段，本模块文档以当前源码为准。
