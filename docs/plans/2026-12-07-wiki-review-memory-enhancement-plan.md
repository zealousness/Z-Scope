# LLM Wiki 与 Review Memory 深度增强开发规范

本文档是面向开发实施方（Astra）的详细工程规范与验收基准，对应以下 3 个核心产品目标：

1. **误报闭环抑制**：用户将 issue 标记为误报并填写理由后，下次扫描按同点精确抑制、代码漂移复检、跨点同类核验折叠三级机制生效，默认不打扰且可审计、可一键恢复。
2. **低质量理由治理**：用户误报理由写得敷衍或不可验证时，通过“提交前实时软提醒 + 模板分流为单点抑制（不学习模式）”与“后台 LLM 深度质检追问 / 源码冲突预警 / AI 整理草稿”引导修正。
3. **多格式领域知识导入与全链路消费**：支持 PDF / DOCX / HTML / XLSX / CSV / MD / TXT 等多格式资料离线导入（扫描版 PDF 在配置多模态模型时视觉转写，否则跳过并提示），通过 L1 项目全局卡片、L2 强化约束与 L3 Agent 主动查文档工具，在 Validator 与 Deep Discovery 中真正用上领域知识。

> 说明：本文件为待实施开发规划，不代表当前源码已具备所述新增接口；各 Phase 完成后须同步更新对应模块文档与根配置说明。

---

## 1. 已拍板的产品决策（不可擅自更改）

| 编号 | 决策项 | 最终结论 |
|---|---|---|
| D1 | 跨点 Review Memory 抑制力度 | Validator 结合当前源码核实满足历史 `required_checks` 且未触发 `counter_conditions` 后，自动归入独立折叠视图 `report_views.suppressed`（默认视图与待复核视图不展示，可审计、可一键恢复/推翻） |
| D2 | 烂理由拦截策略 | **软提醒 + 自动分流**：不阻断用户保存；低质量理由默认仅写同点基线（`local_only`，不入 LLM 抽取队列），同时提供按缺陷大类定制的快捷模板与后续补全入口 |
| D3 | WebUI 形态与默认配置 | **LLM Wiki（项目知识库）** 与 **Review Memory（误报记忆库）** 均为 WebUI 左侧主导航的一等页面；新工程（`zscope-init` / Web 创建向导）默认开启两者；已有未声明这两区块的老 `zscope.yaml` 解析默认保持 `off`（不破坏老流程/Benchmark），WebUI 顶部提供「一键启用」写回配置 |
| D4 | 多格式文档依赖与扫描版 PDF | 允许引入轻量离线解析依赖（`pypdf`、`python-docx`、`beautifulsoup4`、`openpyxl`，扫描页渲染按需/可选 `pypdfium2`）；扫描版 PDF 页在用户显式配置多模态模型（`supports_vision: true` + `vision_llm_ref`）时视觉转写，否则安全跳过并输出可读诊断 |
| D5 | 消费范围与实施顺序 | 严格按 **Phase 1 → Phase 2 → Phase 3 → Phase 4** 推进：先落多格式导入 + L1 全局卡片 + L3 Agent 查文档工具，再落 Review Memory 质检与三级抑制，再落 WebUI 一等页面，最后强化 L2 约束与知识向上升级 |

---

## 2. 不可违背的架构红线（验收一票否决项）

1. **源码事实优先**：Wiki 文档与 Review Memory 均不得生成 deterministic proof，不得篡改代码事实，不得让跨点误报模式跳过 Validator（`allow_direct_suppression` 保持恒为 `false`）。文档或历史理由与源码冲突时，以当前源码为准并显式标注冲突。
2. **构建身份严格隔离**：`build_context_id` 必须贯穿同点基线抑制、代码漂移复检和报告视图；未知构建不是通配符，不得跨不兼容编译变体静默抑制（遵守 `docs/agent-rules/build-identity/AGENTS.md`）。
3. **Config v3 单源边界**：严格维护 `zscope/config/v3.py` 与 `zscope/config/support.py` 单源字段表；禁止新增顶层键，禁止恢复 `project.root` / `source_root`，禁止把 RuntimeSpec 私有字段暴露到用户 YAML；所有状态/导入目录必须相对 YAML 父目录且拒绝绝对路径、`..` 与越界 symlink。
4. **报告视图向后兼容**：保持 `report_views.default` 与 `report_views.with_needs_review` 的既有字段和统计不变量不被破坏；新增折叠视图 `report_views.suppressed`（不污染默认 `issue_count`）。
5. **WebUI 工程隔离与离线自洽**：所有新增 HTTP API 必须通过 `X-ZScope-Project` 绑定到具体 `ProjectContext`（复用 `zscope/web/projects.py` 隔离模型，禁止全局可变当前工程状态）；前端严禁引入外部 CDN 资源，全部沿用本地静态资源与 Alpine/CSS 体系。
6. **最小改动与测试纪律**：不重写无关文件，不引入无关审批流或防御壳；所有 Python 测试与质量检查**必须在 WSL Linux 虚拟环境执行**，不得以 Windows 原生解释器形成测试结论。

---

## 3. 公共配置 v3 增量规范

涉及锚点：`zscope/config/config.py`、`zscope/config/support.py`、`zscope/config/v3.py`、`zscope/cli/init.py`、`zscope/web/projects.py`、`zscope/web/static/dashboard_config.js`。

### 3.1 新增字段表

| 路径 | 类型 | 默认值 | 校验与语义 |
|---|---|---|---|
| `llms.<profile>.supports_vision` | `bool` | `false` | 显式声明该模型 profile 支持 OpenAI 兼容多模态图像输入 |
| `project.wiki.imports_dir` | `str` | `".zscope_knowledge/imports"` | 相对 YAML 所在工程根，拒绝绝对路径与 `..`，不得越出工程根 |
| `project.wiki.project_brief_enabled` | `bool` | `true` | 是否在 Wiki 编译阶段产出/维护 L1 项目全局背景卡片 |
| `project.wiki.vision_llm_ref` | `str \| null` | `null` | 可选；若非空，必须指向 `llms` 中已声明且 `supports_vision: true` 的 profile，否则配置加载 fail-closed 报错 |
| `project.wiki.vision_max_pages_per_doc` | `int` | `50` | 正整数；单份扫描版 PDF 允许视觉转写的页数上限，超出页跳过并记录诊断 |
| `project.review_memory.auto_fold_verified_matches` | `bool` | `true` | 为 `true` 时，Validator 核实命中历史模式的候选自动归入 `report_views.suppressed`；为 `false` 时保留既有 `needs_review` 行为 |

### 3.2 新旧项目默认值
- **解析默认（兼容老 YAML）**：未配置 `project.wiki` / `project.review_memory` 时，`mode` 解析默认仍为 `"off"`（保证既有测试与 Benchmark 零回归）。
- **新建项目默认（开箱即用）**：`zscope-init`（`zscope/cli/init.py`）与 Web 项目创建向导（`zscope/web/projects.py`）生成的新 YAML 默认包含：
  - `project.wiki`: `mode: active`, `auto_maintain: true`, `compiler_enabled: true`, `project_brief_enabled: true`
  - `project.review_memory`: `mode: active`, `extraction: auto_extract`, `auto_fold_verified_matches: true`

---

## 4. 分阶段工程规格

---

### Phase 1：配置底座 + 多格式领域文档导入 + L1 全局卡片 + L3 Agent 查文档工具

#### 目标
让用户能方便导入 PDF/Word/HTML/Excel/MD/TXT 资料（含可选多模态扫描页转写），并让 Validator 与 Deep Discovery 立刻通过 L1 全局卡片与 L3 只读工具把文档用起来。

#### 1.1 配置与 LLMClient 多模态支持
- 更新 `zscope/config/config.py`、`zscope/config/support.py`、`zscope/config/v3.py`，完成第 3 节全部字段解析与 `public_json_schema()` 同步。
- 扩展 `zscope/framework/llm_client.py`：
  - `chat_completion()` 支持 OpenAI 标准多模态 `messages`（当 `content` 为 `list[dict]`，含 `{"type": "text", ...}` 与 `{"type": "image_url", "image_url": {"url": "data:image/png;base64,..."}}` 时原样透传给 provider）；
  - token 估算与日志摘要对 `image_url` 安全脱敏：绝不把 base64 数据写入日志、conversation trace 或异常文本；token 计量继续纳入 `ScanTokenUsageLedger`（或独立 `wiki_vision_ocr` 归因）。

#### 1.2 托管导入区与多格式离线归一化管道
新建包 `zscope/wiki/ingestion/`（属于既有顶层包 `zscope/wiki`，不新增顶层包，满足 `tests/test_agent_docs.py` 包覆盖不变量）：
- `zscope/wiki/ingestion/registry.py`：管理 `<imports_dir>/registry.json`、`raw/<import_id>/`、`normalized/<import_id>.md`。
  - 每条导入记录字段：`import_id`（稳定哈希）、`original_filename`、`source_ext`、`raw_sha256`、`size_bytes`、`doc_kind`（`architecture | api_manual | protocol_spec | security_policy | deployment_assumption | general`）、`title`、`scope_paths: list[str]`（可选相对目录/glob）、`enabled: bool`、`normalized_relpath`、`conversion_status`（`ok | partial_scanned_skipped | failed`）、`page_count`、`vision_transcribed_pages: list[int]`、`skipped_scanned_pages: list[int]`、`warnings: list[str]`、`imported_at`、`updated_at`。
  - 安全边界：拒绝路径穿越、拒绝 symlink 越出工程根、单文件与总大小复用 `project.wiki.max_file_bytes` / `max_total_bytes`。
- `zscope/wiki/ingestion/converters.py`：确定性离线转 Markdown 转换器：
  - `.md` / `.markdown`：规范 UTF-8 + 写入托管 metadata frontmatter；
  - `.txt` / `.rst` / `.adoc`：UTF-8 / GB18030 自动解码，轻量保留段落与标题；
  - `.docx`：使用 `python-docx` 提取标题层级（`Heading 1..6` → `#`）、正文段落与 Markdown 表格；
  - `.html` / `.htm`：使用 `beautifulsoup4` 剔除 `<script>/<style>/<nav>/<footer>`，保留标题、列表、代码块与表格转为 Markdown；
  - `.xlsx` / `.csv`：使用 `openpyxl` / `csv`，每个 Sheet 转为二级标题 + Markdown 表格（超宽/超长表格分块并保留行号范围注释）；
  - `.pdf`：使用 `pypdf` 逐页提取文本，每页写入 `<!-- page: N -->` 锚点；
    - **扫描页判定**：当某页有效非空白文本字符 `< 40` 且该页存在嵌入图像对象时判定为扫描页；
    - 若配置了有效的 `vision_llm_ref`（`supports_vision=true`）且已转写页数未超过 `vision_max_pages_per_doc`：使用 `pypdfium2` 将该页渲染为 PNG（若未安装 `pypdfium2` 则记录清晰提示 `vision_renderer_unavailable` 并跳过），调用视觉模型按保守转写 prompt（忠实转写文字/表格/图注，不臆造代码事实）生成 Markdown，标注 `<!-- page: N provenance: vision_ocr model: ... -->`；
    - 若未配置 `vision_llm_ref`：直接跳过该页，将页码记入 `skipped_scanned_pages`，`conversion_status` 置为 `partial_scanned_skipped`，并在 `warnings` 写明中文提示（“第 X 页为扫描图像页，未配置多模态模型已跳过；可在 llms 配置 supports_vision: true 并设置 project.wiki.vision_llm_ref 开启视觉转写”）。
- 依赖更新：`pyproject.toml` 核心或明确可选依赖组中纳入 `pypdf`、`python-docx`、`beautifulsoup4`、`openpyxl`（`pypdfium2` 可纳入或做延迟导入 + 清晰降级错误，保证 Linux portable 打包与无图形库环境可正常安装运行）。

#### 1.3 合并进现有 Discovery / Manifest / SourceIndex & CLI
- 更新 `zscope/wiki/discovery.py`、`zscope/wiki/source_manifest.py`、`zscope/wiki/source_index.py`、`zscope/wiki/maintenance.py`：
  - 将 `<imports_dir>/normalized/*.md` 中 `enabled=true` 的文档作为合法托管来源合并入 `discover_markdown()` / `SourceManifest`（同时继续把 `<imports_dir>/raw/` 与 `registry.json` 从普通自动扫描中 prune，避免重复扫描或误报 unsupported）；
  - `SourceIndex` 的 `sections` / `documents` 保留原始来源名（`original_filename`）、`doc_kind`、`scope_paths` 以及从 `<!-- page: N -->` 解析出的 `page_start` / `page_end`（便于引用时精准显示“手册名 第 N 页”）；
  - 现有敏感内容检测（`_SECRET_PATTERNS`）对导入文档同样生效（fail-closed）。
- 扩展 `zscope/cli/wiki.py`：新增子命令：
  - `zscope-wiki -c zscope.yaml import <paths...> [--doc-kind ...] [--scope ...]`
  - `zscope-wiki -c zscope.yaml imports`
  - `zscope-wiki -c zscope.yaml remove-import <import_id>`

#### 1.4 L1 项目全局背景卡片（Project Brief）
- 新增 Schema：`zscope/wiki/schemas/project-brief.schema.json`（`$id: "zscope.project-brief.v1"`），登记入 `zscope/wiki/schemas/schema-registry.json`：
  - 字段：`schema_version`、`wiki_revision_id`、`source_manifest_digest`、`system_overview`、`trust_boundaries[]`、`concurrency_model[]`、`lifecycle_conventions[]`、`deployment_assumptions[]`、`key_terms[]`、`human_overrides[]`、`estimated_tokens`、`updated_at`；
  - 每条非人工条目必须带 `source_refs: list[str]`（全部属于当前 revision 可解析 `docref_*`）；整份卡片投影预算严格控制在 `<= 1000` tokens。
- 编译与持久化：
  - 在 `zscope/wiki/compiler/` 中新增 `project_brief` 编译器（受 `project.wiki.project_brief_enabled` 控制，仅当 accepted 文档存在且 `compiler_enabled=true` 时运行；无 LLM 时可基于显式人工钉选条目保留或置空）；
  - 存入 `WikiStore` 对应 revision（`project_brief.json` + SQLite 投影），支持用户通过服务层保存 `human_overrides`（人工钉选条跨增量编译保留）。
- 消费注入：
  - `ProjectKnowledgeService`（`zscope/wiki/service.py`）在 `resolve_for_candidate()` 返回的 `project_knowledge` 中附带紧凑 `project_brief`（或在 `ProjectKnowledgeService.get_project_brief()` 独立暴露）；
  - 注入到 **Validator**（`zscope/core/validation/runner.py`、`evidence.py`）的 `evidence_slice.project_knowledge.project_brief`，并在 `zscope/agents/validator_agent/AGENT.md` 说明其定位（全局前提参考，代码事实仍优先）；
  - 注入到 **Deep 分层摘要与主动发现**（`zscope/orchestration/hierarchical_discovery.py`、`parallel_analyzer.py`），降低脱离业务边界的无效 hypothesis 并引导发现违背文档契约的缺陷。

#### 1.5 L3 Agent 主动查文档只读工具（On-Demand Knowledge Tools）
- 在 `zscope/tools/` 新增 `project_knowledge.py`，使用 `ToolContract`（`zscope/tools/contracts.py`）定义 2 个只读工具：
  1. `search_project_knowledge`：
     - 入参：`query: str`（必填，非空）、`doc_kind?: str`、`module_hint?: str`、`include_constraints?: bool = true`、`offset?: int = 0`、`limit?: int = 6`（上限 15）；
     - 行为：检索当前 session pinned `ProjectKnowledgeService` 的 `SourceIndex`（FTS5 + 标题 + 符号）与 `constraints`，返回统一工具信封（`status`、`coverage`、`page`、`data.items[]` 含 `ref_id`、`source_name`、`relative_path`、`heading_path`、`page_range`、`line_range`、`snippet`、`match_reasons`、`item_type`）。
  2. `read_knowledge_section`：
     - 入参：`ref_id: str`（必填，`docref_*` 格式）、`char_offset?: int = 0`、`max_chars?: int = 2400`（上限 4000）；
     - 行为：严格按 `ref_id` 读取当前 pinned `SourceIndex` 中的章节正文，禁止路径参数，支持有界分页（`next_char_offset` / `has_more`）。
- 接入位置：
  - `zscope/tools/registry.py`（`build_tool_registry` 接收可选 `project_knowledge_service`；当服务为空或 `mode=off` 时，工具仍可安全返回 `status="unavailable"` 与清晰 coverage 说明，或按策略不暴露）；
  - `zscope/tools/policy.py`（加入只读白名单）；
  - `zscope/agents/validator_agent/AGENT.md`（V3 调查阶段开放）与 `zscope/orchestration/hierarchical_discovery.py`（Deep 主动发现阶段开放）；
  - `zscope/mcp/provider.py`（按统一 namespaced 约定暴露 `zscope.wiki.read_section`，与既有 `zscope.wiki.status` / `zscope.wiki.query` 协同）。

#### Phase 1 验收测试要求（WSL 执行）
- 新增测试：`tests/test_wiki_ingestion_multiformat.py`、`tests/test_wiki_project_brief.py`、`tests/test_tool_project_knowledge.py`；
- 覆盖正反例：
  - 真实生成/fixture 的 `.pdf`（文本页 + 模拟扫描页）、`.docx`、`.html`、`.xlsx`、`.csv`、`.txt` 导入与归一化验证；
  - 无多模态配置时扫描页跳过并产出明确 `skipped_scanned_pages`；配置 `supports_vision: true` + mock 视觉 client 时正确调用多模态消息并标注 `vision_ocr`，且日志不含 base64；
  - `vision_llm_ref` 指向 `supports_vision: false` 或不存在 profile 时配置校验报错；
  - 越界路径、symlink 逃逸、含敏感密钥导入文档被 fail-closed 拦截；
  - `search_project_knowledge` 与 `read_knowledge_section` 正常检索、分页、非法 `ref_id` 拒绝、未启用 Wiki 时返回 `unavailable`；
  - 相关回归：`tests/test_config_options.py`、`tests/test_wiki_discovery.py`、`tests/test_wiki_source_index.py`、`tests/test_wiki_service.py`、`tests/test_wiki_cli.py`、`tests/test_validator_project_knowledge.py`、`tests/test_mcp_policy.py`。

---

### Phase 2：Review Memory 烂理由质检 + 三级误报抑制与独立折叠终态

#### 目标
彻底打通“标误报 → 质检引导 → 下次扫描同点抑制 / 漂移复检 / 跨点核验折叠 → 一键推翻”完整闭环。

#### 2.1 烂理由实时质检与模板服务
新增 `zscope/review_memory/quality.py`：
- `evaluate_rebuttal_quality(rebuttal: str, finding: Mapping[str, Any]) -> Dict[str, Any]`：
  - 返回：`{tier: "ok" | "low_quality", reasons: list[str], warning_message: str, suggested_templates: list[dict], allow_local_only: true}`；
  - 检测规则：
    1. 空白或过短（有效中文 `< 8` 字且有效英文/标识符 `< 15` 字符）；
    2. 命中纯结论水词表（中英文常见水词，去除标点空白后全词匹配，如“误报”“不是问题”“安全”“无风险”“正常”“已确认”“忽略”“不修”“ok”“fp”“safe”“false positive”“wontfix”及纯数字/重复字符）；
    3. 缺少可验证锚点（既无代码符号/路径/宏形态，也无边界/锁/生命周期/条件说明词）；
  - 按 `finding` 的 `defect_class` / `category_family` 返回 2~4 条可点击填充模板（覆盖内存生命周期、越界/整数、并发/锁、空指针/逻辑、输入/协议 5 大类）。
- `refine_rebuttal_with_llm(finding: Mapping[str, Any], draft: str, llm_client: Any) -> Dict[str, Any]`：
  - 结合当前 finding 的代码片段与证据，将用户口语化草稿整理为带准确符号名和可核查前提的中文理由草稿（不臆造源码中不存在的函数/检查，标出待用户补充的空位）。

#### 2.2 反馈持久化分流与后台 LLM 深度质检
- 更新 `zscope/web/services.py`（`ReportFeedbackService.persist_validation_feedback`）：
  - 调用 `evaluate_rebuttal_quality()`；
  - 若 `tier == "low_quality"`（用户选择软确认保存「仅抑制本条」或离线导入低质量理由）：
    - 写入 `UserConfigStore.finding_baselines`（带 `rebuttal_quality: "local_only"`），保证 Level 1 同点未漂移抑制立即生效；
    - 写入 `ReviewMemoryStore` 的 `ReviewRecord` 时，`status = "local_only"`、`rebuttal_quality = "local_only"`、记录 `quality_warnings`，**不创建 LLM 抽取任务**；
  - 若 `tier == "ok"`：写入 `finding_baselines`（`rebuttal_quality: "pending_audit"`），在 `ReviewMemoryStore` 写 `status = "pending_extraction"` 并入队后台 `ReviewMemoryWorker`。
- 升级 `zscope/agents/review_memory/AGENT.md`、`zscope/agents/review_memory/agent.py`、`zscope/review_memory/extractor.py`、`zscope/review_memory/schemas/` 与 `zscope/review_memory/worker.py`：
  - `emit_review_pattern` 新增输出字段：
    - `rebuttal_quality`: `"actionable" | "needs_clarification" | "contradicts_code"`
    - `clarification_questions`: `list[str]`（最多 3 条）
    - `code_contradiction`: `dict | null`（含 `summary` 与引用的 `evidence_refs`）
    - `promotion_suggestion`: `dict | null`（`target: "none" | "wiki_constraint" | "project_semantics"`, `reason`, `draft_payload`）
  - Worker 根据 `rebuttal_quality` 分流状态：
    - `actionable` → 执行 `qualify_and_activate()`，激活为 `status="advisory"`；
    - `needs_clarification` → 保存为 `status="needs_clarification"`（不激活跨点匹配），回写 record 状态与追问列表；
    - `contradicts_code` → 保存为 `status="conflict_warning"`（不激活跨点匹配），回写 record 冲突告警。

#### 2.3 匹配器解耦与混合召回
- 更新 `zscope/review_memory/identity.py`：
  - 从 `CANDIDATE_SCOPE_FIELDS` 中移除 `rule_catalog_sha256`、`rule_revision`、`candidate_schema_version`（改放到 `CANDIDATE_AUDIT_ONLY_FIELDS` 或单独 `audit_provenance`，不阻断跨版本规则库匹配）；
  - 新增 `category_family` 到 `CANDIDATE_MATCHABLE_FIELDS` 与投影。
- 更新 `zscope/review_memory/store.py` 与 `zscope/review_memory/matcher.py`：
  - 在 `review-memory.db` 增加 `patterns_fts` 虚表（SQLite FTS5，降级兼容无 FTS5 环境时的纯 Python token 匹配），索引 `pattern_id`、`false_positive_reason`、`required_checks`、相关符号与函数/API 词条；
  - `match_patterns()` 升级为两阶段召回：
    - Stage 1：既有 `match_contract` 精确谓词匹配（优先级最高，标 `match_tier="contract"`）；
    - Stage 2：同 `project_id` 且同 `category_family`（或兼容 `defect_class`）下的 FTS5 / 符号重叠召回（标 `match_tier="semantic_recall"`），按相关性排序返回 Top-K（默认 3 条），并携带 `false_positive_reason`、`required_checks`、`counter_conditions`、`origin_review_ids`。

#### 2.4 三级抑制与代码漂移复检 + 独立折叠视图 `report_views.suppressed`
- **Level 1 与 Level 2 区分**（`zscope/config/user_config_store.py` & `zscope/core/validation/pipeline.py` & `runner.py`）：
  - 在 `UserConfigStore.get_finding_baseline_for_issue()` 增强返回值：当 `dedup_key` 或 `stable_fingerprint`（且同 `build_context_id`）命中历史 `false_positive` 基线，但 `source_context_fingerprints_compatible()` 为 `False` 或 `dependency_code_hash` 发生变化时，**不要静默返回 `None`**，而是返回带 `drift_detected: True`（及原 `user_rebuttal`、`baseline_id`）的漂移基线对象；
  - **Level 1（`drift_detected=False`）**：`apply_pre_validation_feedback()` 保持 Pre-validation 拦截，设置 `candidate_disposition="suppressed_by_human_baseline"`、`finding_kind="suppressed_baseline"`、`suppression_metadata={level: "same_site_baseline", ...}`，进入折叠收纳桶 `suppressed`（不进入 `issues` / `needs_review`）；
  - **Level 2（`drift_detected=True`）**：不拦截，将 `prior_human_rejection`（原理由、关联模式 `required_checks`/`counter_conditions`、`code_drifted: true`）附加到 Validator 的 `evidence_slice.review_memory`，放行进入 Validator 专项复检：
    - 若 Validator 确认原前提仍成立 → 落入 `suppressed_by_review_memory`（并标 `baseline_refresh_suggested: true`）；
    - 若 Validator 确认原前提不再成立（`verified` 或 `uncertain`）→ 正常进入 `issues` / `needs_review`，并设置 `reopened_after_code_drift: true` 与 `prior_human_rejection_summary`（供 UI 醒目预警）。
- **Level 3（跨点模式经 Validator 核验后自动折叠）**：
  - 扩展 `zscope/common/validator_protocol.py` 与 `zscope/agents/validator_agent/AGENT.md`：
    - 允许 Validator 输出可选字段 `review_memory_check: {matched_pattern_id: str, checks_verified: bool, counter_conditions_triggered: bool, verification_summary: str, supporting_refs: list[str]}`；
  - 在 `zscope/core/validation/pipeline.py`（处理 `verdict == "rejected"` 分支，当 `auto_fold_verified_matches=true` 且本候选实际注入了匹配模式时）：
    - 校验条件（必须全部满足，防止模型幻觉误杀）：
      1. `review_memory_check.matched_pattern_id` 确实在本次注入给 Validator 的 `review_memory.hints`（或 Level 2 `prior_human_rejection`）中；
      2. `checks_verified is True` 且 `counter_conditions_triggered is False`；
      3. `supporting_refs`（或主结论引用的事实）包含至少 1 条当前可解析的代码证据（来自当前 `evidence_ref_catalog` 且符合当前 `build_context_id`）；
    - 全部满足 → 落入终态 `validation_status="rejected"`、`candidate_disposition="suppressed_by_review_memory"`、`finding_kind="suppressed_review_memory"`、`rejection_source="review_memory_verified"`，记录完整 `suppression_metadata` 与 `PatternMatch` 遥测，归入 `suppressed` 桶；
    - 任一不满足 → 回落既有 `needs_review`（`rejected_unproven`）策略。
- **报告视图与一键推翻**（`zscope/reporting/views.py`、`assembler.py`、`zscope/review_memory/store.py`）：
  - `build_report_views()` 保持 `default` 与 `with_needs_review` 不变，新增 `suppressed` 视图：
    ```json
    "suppressed": {
      "label": "Suppressed by review memory",
      "description": "Findings suppressed by exact human baseline or verified against historical review memory patterns.",
      "issue_count": 12,
      "same_site_baseline_count": 7,
      "review_memory_verified_count": 5,
      "issues": [...]
    }
    ```
  - 在 `ReviewMemoryStore` 新增 `record_overturn(finding, *, pattern_id, new_status, reason)`：将历史 `PatternMatch` 标为 `overturned=True`、对对应 pattern 累加 `overturn_count` 并按策略自动降级/停用（显式推翻模式或单点累计推翻 `>= 2` 次自动置 `status="disabled"` 并写审计事件），同时调用 `supersede_for_finding()` / 清理同点 `false_positive` 基线。

#### Phase 2 验收测试要求（WSL 执行）
- 新增测试：`tests/test_review_memory_quality.py`、`tests/test_review_memory_suppression_levels.py`、`tests/test_report_suppressed_view.py`；
- 覆盖正反例：
  - 低质量理由（空、`"误报"`、`"safe"`、`"111"`）触发 `low_quality`，保存后写 `local_only` 基线且**不入队 LLM 抽取**；高质量理由入队抽取；
  - 后台抽取分别产出 `actionable` / `needs_clarification` / `contradicts_code` 时状态流转正确；
  - Level 1 同点未漂移直接拦截进 `report_views.suppressed`（不耗 Validator）；跨 `build_context_id` 不误拦截；
  - Level 2 同点代码漂移后**不静默拦截**，送入 Validator；前提失效时重新浮出并带 `reopened_after_code_drift: true`；
  - Level 3 跨函数同类候选命中模式（即使 `rule_catalog_sha256` 变化），Validator 给出可解析代码引用 + `checks_verified=true` 时归入 `report_views.suppressed`；缺少可解析引用或 `counter_conditions_triggered=true` 时**不得折叠**，退回 `needs_review`；
  - 推翻（overturn）后立即从基线移除并记录 `overturned`，达到阈值自动停用对应模式；
  - 相关回归：`tests/test_review_memory_acceptance_gaps.py`、`tests/test_review_memory_extractor_boundaries.py`、`tests/test_review_memory_lifecycle.py`、`tests/test_validator_review_memory.py`、`tests/test_validation_runner.py`、`tests/test_candidate_build_identity.py`。

---

### Phase 3：WebUI 两大一等页面与问题工作台联动

#### 目标
让 LLM Wiki 与 Review Memory 成为 WebUI 的一等工作流，用户无需碰 CLI 即可完成资料上传、卡片管理、误报质检修正、折叠视图审阅与一键推翻。

#### 3.1 后端项目隔离服务与 HTTP API
- 新增 `zscope/web/wiki_service.py`（扩展既有 `WikiControlService`）与 `zscope/web/review_memory_service.py`，接入 `ProjectContext`（`zscope/web/projects.py`）和路由（`zscope/web/server.py`），**所有请求强制按 `X-ZScope-Project` 路由**：
  - **Wiki API**：
    - `GET /api/wiki/overview`（模式、revision、文档统计、导入台账、视觉模型是否就绪、后台重编任务状态）
    - `POST /api/wiki/enable`（一键启用，安全写回当前项目 YAML 的 `project.wiki.mode=active`、`auto_maintain=true` 并刷新上下文）
    - `POST /api/wiki/imports/upload`（支持 multipart 或 JSON base64 多文件上传，执行离线转换并返回含扫描页跳过提示的完整收据）
    - `PATCH /api/wiki/imports/<import_id>`、`DELETE /api/wiki/imports/<import_id>`、`GET /api/wiki/imports/<import_id>/preview`
    - `POST /api/wiki/rebuild`（后台线程异步编译 + 进度/结果轮询，复用 `WikiWriterLock`）
    - `GET /api/wiki/brief`、`PUT /api/wiki/brief`（读取/保存人工钉选覆盖）
    - `GET /api/wiki/constraints`、`POST /api/wiki/search`
  - **Review Memory API**：
    - `GET /api/review_memory/overview`（模式数、待完善数、冲突预警数、升级建议数、最近扫描抑制/推翻统计）
    - `POST /api/review_memory/enable`（一键启用写回 YAML 并热启 `ProjectContext._worker`）
    - `POST /api/review_memory/evaluate_rebuttal`（前端实时/保存前调用或兜底校验）
    - `POST /api/review_memory/refine_rebuttal`（AI 协助整理口语草稿）
    - `GET /api/review_memory/records`、`POST /api/review_memory/records/<review_id>/clarify`（补充/修正理由并触发重新抽取）
    - `GET /api/review_memory/patterns`、`POST /api/review_memory/patterns/<pattern_id>/state`（`enable | disable | stale`）
    - `POST /api/review_memory/overturn`（在问题工作台折叠视图一键推翻误报抑制并恢复到报告视图）
    - `GET /api/review_memory/baselines`、`DELETE /api/review_memory/baselines/<dedup_key>`

#### 3.2 前端页面与交互
在 `zscope/web/static/` 新增：
- `dashboard_wiki.js` + `dashboard_wiki.css`：「项目知识库」一等页（拖拽上传区、扫描页跳过提示与跳转多模态配置引导、导入与仓库文档统一台账表、归一化 Markdown 预览抽屉、L1 项目全局卡片查看/人工钉选编辑、L2 约束/冲突列表、在线检索测试框）。
- `dashboard_review_memory.js` + `dashboard_review_memory.css`：「误报记忆」一等页（待完善烂理由/LLM 追问队列、源码冲突红标预警卡片、知识升级建议卡片、跨点模式库管理、同点基线台账）。
- 改造 `index.html`、`dashboard_navigation.js`、`dashboard_reports.js`、`dashboard_config.js`：
  - 侧边栏新增「项目知识库」「误报记忆」（含待处理/冲突角标）；
  - 问题工作台新增第三视图切换：**「已抑制误报 (N)」**（展示抑制级别、原人工理由、Validator 核验依据、**一键恢复/推翻**）；
  - 问题工作台误报输入框联动：低质量实时软提醒条 + 按缺陷大类动态模板按钮 + **「AI 整理理由」**按钮；
  - Finding 详情区展示引用的 Wiki 章节/页码摘录，以及 `reopened_after_code_drift` 代码漂移重开预警条；
  - 「项目设置」页补齐多模态 `supports_vision`、`vision_llm_ref`、`vision_max_pages_per_doc`、Wiki/Review Memory 开关编辑。

#### Phase 3 验收测试要求（WSL 执行）
- 新增 API 测试：`tests/test_web_wiki_management_api.py`、`tests/test_web_review_memory_api.py`；
- 校验项：
  - 多工程切换（`ProjectLibrary` + `X-ZScope-Project`）严格隔离，A 工程上传的 PDF 与标过的误报绝不泄漏到 B 工程；
  - 完整走通上传 PDF/DOCX → 预览 → 重编 → 检索 API；
  - 完整走通低质量理由软保存 → 待完善队列 → 补全重抽 → 折叠视图一键推翻 API；
  - 若环境具备 Playwright，补充前端关键交互冒烟测试；至少验证静态资源完整性（无外链 CDN、HTML/JS 无语法错误）。

---

### Phase 4：L2 结构化约束强化 + 知识向上升级 + 文档同步

#### 目标
提升 Wiki 约束对非精确符号场景的命中率，打通 Review Memory 到 Wiki / 原语的知识升级闭环，并同步全仓文档。

#### 4.1 L2 约束范围扩展与相关性匹配升级
- 更新 `zscope/wiki/compiler/workset.py`：`_allowed_subject_ids()` 除反引号符号外，纳入文档显式声明的 `module:<path>`、`topic:<slug>`、`type:<struct>`、`config:<name>` 与 `project:<id>`；
- 更新 `zscope/wiki/service.py`：`_constraint_matches()` 改为多维相关性打分（路径/模块层级匹配 + 符号/结构体/API 匹配 + 缺陷族相关性），不再因单字段 `obligation_kind` 不完全一致或文档未写出精确 C 函数名而零命中；保留 20 条上限与 4096 token 预算不变量。

#### 4.2 Review Memory 知识向上升级（Knowledge Promotion）
- 实现 `POST /api/review_memory/patterns/<pattern_id>/promote`：
  - `target == "wiki_constraint"`：将审核后的领域假设写入托管知识区一条结构化约束文档（或 `project_brief.human_overrides`），标记来源为 `promoted_from_review_memory:<pattern_id>`，触发增量 Wiki 刷新；
  - `target == "project_semantics"`（仅 C/C++ 项目）：生成标准 `status: pending` 候选条目提示/追加到原语审阅流程（**绝不自动设 `confirmed`**，严格遵守项目原语须人工审阅生效的铁律！）。

#### 4.3 文档与模板同步
- 更新模块文档：`docs/modules/wiki.md`、`docs/modules/review-memory.md`、`docs/modules/interfaces-reporting.md`、`docs/modules/configuration-state.md`；
- 更新 `docs/architecture.md` 与 `README.md` 配置字段参考（确保新字段与默认值完全一致）；
- 运行 `python -m pytest -q tests/test_agent_docs.py` 及受影响模块测试套件。

---

### Phase 5：Coding Agent 副驾驶平滑接入 + `zscope-serve` 修复 + 参考模板同步

#### 目标
让 Windows/本地 Coding Agent 通过 `zscope-serve` 副驾驶（`AssistantProvider` + `zscope-assistant` Skill）在对话中直接平滑完成“导入/录入项目知识库 → 查看与补全烂理由 → 审阅/推翻已抑制误报 → 人工确认后升级知识”，同时补齐 `zscope-serve` 同端口 WebUI 的 `PUT/PATCH` 转发缺陷与根目录参考模板默认配置。

#### 5.1 修复 `zscope-serve` 同端口 WebUI 漏转发 `PUT` / `PATCH`
- 更新 `zscope/cli/serve.py` 的 `AssistantHandler`：补齐 `do_PUT` 与 `do_PATCH`（命中 MCP endpoint 时返回 HTTP 405，其余走 `_web()`，沿用 `client_allowlist` 与 `auth_token` 鉴权并委托 `ZScopeHandler`），使 `zscope-serve` 启动的 WebUI 中 `PATCH /api/wiki/imports/<id>` 与 `PUT /api/wiki/brief` 正常工作。

#### 5.2 副驾驶 Assistant MCP 接入项目知识库（`zscope.wiki.*`）
- 在 `zscope/mcp/assistant.py`（可拆分 `zscope/mcp/assistant_knowledge.py` 保持清晰）复用 `self.library.context(project_id).wiki` 与 `self.library.enable_knowledge(project_id, "wiki")`，严禁复制业务逻辑，新增严格绑定 `project_id` 的副驾驶工具：
  - `zscope.wiki.overview(project_id)`：返回模式、文档/导入台账、视觉模型是否就绪与后台重编状态；
  - `zscope.wiki.enable(project_id)`：老工程一键启用 `project.wiki`；
  - `zscope.wiki.import_files(project_id, paths, ?doc_kind, ?scope_paths)`：从 Linux 工程内导入多格式文件（PDF/DOCX/XLSX/HTML/CSV/MD/TXT），在 `WikiService` 提供共享 `import_paths(...)` 入口，复用视觉模型配置、相对路径/符号链接防越界校验与完整收据（含 `skipped_scanned_pages`）；
  - `zscope.wiki.import_markdown(project_id, filename, markdown, ?doc_kind, ?scope_paths)`：供副驾驶将用户对话口述或 Windows 端提炼的架构/协议/部署文档以纯 UTF-8 Markdown 直接写入托管区（经 `ImportRegistry.import_bytes` 校验文件名、体积与敏感内容）；
  - `zscope.wiki.update_import(project_id, import_id, ?enabled, ?title)`、`zscope.wiki.remove_import(project_id, import_id)`：启停、重命名或移除托管文档；
  - `zscope.wiki.brief(project_id)`、`zscope.wiki.set_brief_overrides(project_id, human_overrides)`：查看 L1 全局背景卡片与人工钉选，或更新钉选并触发增量重编；
  - `zscope.wiki.rebuild(project_id)`、`zscope.wiki.rebuild_status(project_id)`：启动异步增量重编与查询任务进度；
  - `zscope.wiki.search(project_id, query, ?doc_kind, ?module_hint)`：检索当前工程知识库章节与约束（同步在 `zscope/web/wiki_service.py` 的 `POST /api/wiki/search` 透传可选 `doc_kind`、`module_hint` 至 `ProjectKnowledgeService.search_sections`）。

#### 5.3 副驾驶 Assistant MCP 接入误报记忆与折叠视图（`zscope.findings.*` 扩展 + `zscope.review_memory.*`）
- 扩展 `zscope.findings.list`（`zscope/mcp/assistant.py` & `zscope/mcp/assistant_findings.py`）：
  - `view` 枚举扩展为 `["with_needs_review", "default", "suppressed"]`；
  - `view == "suppressed"` 时卡片携带 `build_context_id`、`candidate_disposition`、`suppression_metadata` 与 `origin_rebuttals`（与 Web `/api/findings?view=suppressed` 对齐），便于副驾驶解释抑制来源与一键推翻。
- 扩展 `zscope.findings.feedback`：`items` 允许可选 `build_context_id` 字段（向后兼容），在多构建同 `issue_id` 报告下可精确回写。
- 新增 `zscope.review_memory.*` 副驾驶工具（复用 `ctx.review_memory` 与 `enable_knowledge(project_id, "review_memory")`）：
  - `zscope.review_memory.overview(project_id)`、`zscope.review_memory.enable(project_id)`；
  - `zscope.review_memory.records(project_id, ?status)`：查看待完善（`local_only` / `needs_clarification` / `proposal_failed`）或源码冲突（`conflict_warning`）记录及其追问/冲突证据；
  - `zscope.review_memory.clarify(project_id, review_id, rebuttal)`：对话中补充可验证依据并重新触发后台抽取；
  - `zscope.review_memory.overturn(project_id, report_id, issue_id, build_context_id, ?reason)`：推翻折叠误报并恢复到 `with_needs_review`；
  - `zscope.review_memory.patterns(project_id)` 与 `zscope.review_memory.promote(project_id, pattern_id, target, ?destination, ?suggestion_version)`：展示升级建议并在用户明确同意后执行受控升级（C/C++ 原语升级只能创建 `status: pending` 候选、Java 拒绝原语升级）。

#### 5.4 副驾驶 Skill 引导与根目录参考模板同步
- 更新 `zscope/mcp/skills/zscope-assistant/SKILL.md`：
  - 建项与配置步骤：提醒 `config.apply` 保留 `project.wiki` 与 `project.review_memory`；扫描前主动询问用户是否有设计文档、协议规范、部署前提或人工约定可导入知识库（工程内文件用 `wiki.import_files`，对话摘要/Windows 端整理用 `wiki.import_markdown` 或 `wiki.set_brief_overrides`）；
  - 复核步骤：调用 `findings.feedback` 标误报时提醒写清代码锚点与前置前提，若返回 `local_only` / `quality_warnings` 主动向用户追问补全并调 `review_memory.clarify`；按需支持查阅 `findings.list(view="suppressed")`、`review_memory.overturn`，以及在用户明确确认后调 `review_memory.promote`（并提醒 C/C++ 原语候选须经 `semantics.review` 人工确认）。
- 同步根目录参考模板 `zscope.c_cpp.yaml` 与 `zscope.java.yaml`：在 `project:` 下补齐带中文注释的 `wiki:` 与 `review_memory:` 默认开启配置块（与 `zscope-init` 一致，不破坏 v3 校验）。
- 同步更新 `docs/modules/interfaces-reporting.md` 与 `README.md` 中的 Assistant 副驾驶工具说明。

#### Phase 5 验收测试要求（WSL 执行）
- 在 `tests/test_assistant_server.py` 或新增 `tests/test_assistant_knowledge.py` 覆盖：
  - `zscope-serve` 下经认证的 `PUT /api/wiki/brief`、`PATCH /api/wiki/imports/<id>` 返回 200；对 MCP endpoint 的 `PUT`/`PATCH` 返回 405；未带凭据返回 401；
  - `zscope.wiki.*` 全链路：`overview` → 老配置 `enable` → `import_files`（含 PDF 扫描页提示 + 路径穿越/符号链接越界拒绝）→ `import_markdown`（含敏感内容拒绝）→ `set_brief_overrides` → `rebuild`/`rebuild_status` → `search`（含 `doc_kind`/`module_hint`）→ `update_import`/`remove_import`，以及 A/B 工程严格隔离；
  - `zscope.findings.list(view="suppressed")` + `findings.feedback`（烂理由返回 `local_only`）→ `review_memory.records` → `clarify` → `overturn` → `patterns` → `promote`（Wiki 约束 + C++ `pending` 原语 + Java 拒绝原语升级）；
  - `zscope.c_cpp.yaml` 与 `zscope.java.yaml` 通过 v3 解析校验且默认 `wiki.mode == review_memory.mode == "active"`；
  - 运行 `tests/test_agent_docs.py`、`tests/test_assistant_server.py`、`tests/test_web_wiki_management_api.py`、`tests/test_web_review_memory_api.py`、`tests/test_review_memory_promotion.py` 及相关 `compileall` / `mypy`。

---

## 5. Astra 每阶段交付与验收提交流程

Astra 完成每个 Phase 后，必须按以下固定模板输出**阶段交付报告**，交由验收方核查：

1. **变更清单**：新增/修改文件列表及每文件职责摘要。
2. **契约与配置核对**：新增 Schema / Config 字段 / API 端点一览。
3. **自测证据（必须为 WSL Linux 环境真实执行结果）**：列出实际执行的 `pytest` / `compileall` / `mypy` 命令与完整通过结果。
4. **已知限制与遗留项**：如实说明任何未覆盖边界、降级路径或后续 Phase 依赖。

验收方将对照本规范第 2 节红线、各 Phase 正反例与真实代码 diff 逐项复核，通过后再启动下一 Phase。
