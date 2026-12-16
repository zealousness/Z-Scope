# Markdown 报告与离线复核

在「问题工作台」保存复核草稿。如果正在查看某次任务，先点「返回项目报告」，再选「导入与导出 → 离线导出」。实时结果只供查看，请等正式报告生成后再导出。

点击后，工具栏下方会显示已处理的问题数和分册进度。大包生成后交给浏览器下载，请到下载列表确认 `zscope-report.zip` 是否已保存。如果下载未启动或链接已过期，可重新点击「离线导出」。已折叠的误报不在离线包中，需要复核时请先在网页里恢复。

解压后打开 `zscope-report/index.html`。同目录的 `issues/` 中每个 Markdown 文件对应一条问题。**如果还有 `zscope-report-002/`、`zscope-report-003/` 等目录，说明报告已自动分册。** 每册都有自己的 `index.html` 和 `issues/`，阅读器顶部会显示册号。请按册打开和导入，或使用「下载修改包」只提交改过的条目。

## 离线操作

1. 双击 `index.html`，点击“打开报告目录”，选择包含 `issues/` 的解压目录。Chrome/Edge 支持时会请求目录读写授权。
2. 不支持目录写入、授权被拒绝或取消时，可以使用“选择 Markdown / ZIP”。此模式通过下载修改包保存副本，不会声称已写入原文件。
3. 阅读器每页显示 100 条，搜索覆盖当前打开的全部问题。编辑验证状态和本次说明时可预览 Markdown。切换问题或翻页会保留草稿，关闭页面时提示未保存修改。
4. 直接保存会先比较文件当前内容与读取时的内容。发现外部修改或写入失败时保留草稿，可以下载修改包；成功关闭文件写入流后才显示“已保存”。
5. 回到网页，打开「导入与导出」，选择「导入 Markdown / ZIP」或「导入目录」。如果同一条问题已被其他人修改，逐条选择保留线上版本或采用离线修改。

**本次说明缺失、为空或只有空白时，整条跳过，即使状态不同或历史说明非空，也不会修改报告、snapshot、baseline 或 suppression。** 已经应用的相同复核不重复写入。旧版单 HTML 导入已停止，请重新导出 Markdown 包。

复核大量问题时，优先使用「下载修改包」。每次打包只包含点击时已修改的文档，打包期间的新编辑仍留在阅读器中。导入整册时，网页按批读取，向服务器提交版本信息和本次复核内容。工具栏下方会显示当前阶段，核对版本、同步快照和保存复核记录各自计数。等待最终导入结果后再关闭页面。遇到格式错误或同一问题出现多次时，请查看导入结果。

单 `.md` 上限 16 MiB，每次导入最多 10,000 条，Markdown 合计上限 128 MiB。网页导出时，每册达到 10,000 条或再放一条就会超过 120 MiB 时自动换册，为复核说明预留空间。报告总数可超过 10,000 条。多册 ZIP 请先解压，再用「导入目录」选择其中一册。目录、ZIP 中的不安全路径和重复 issue 不会自动应用。无需启动本地服务器或连接外网。

## Markdown 契约

`schema_version: zscope.issue-markdown.v1` 使用 YAML frontmatter。以下字段均为字符串：

| 字段 | 含义 |
| --- | --- |
| `schema_version` | Markdown 协议版本，与分析结果主 schema 独立 |
| `report_id` | 服务端报告作用域身份的 SHA-256 |
| `issue_id` | 根据完整稳定身份与发生位置生成的 SHA-256；不依赖文件名或列表序号 |
| `base_revision` | 导出时状态、历史人工说明与上下文摘要的版本 |
| `base_context` | Validator、证据及分析上下文摘要 |
| `base_status` | 导出时验证状态，只读 |
| `base_user_rebuttal` | 导出时人工说明，只读 |
| `validation_status` | 本次验证状态，可编辑 |

保留现有状态枚举：`pending`、`needs_review`、`validated`、`rejected`、`uncertain`、`unvalidated`。未知元数据字段、重复 YAML 键、身份歧义、基线不一致或非法状态不会自动回写。

报告正文顺序为问题概述、代码证据与路径、正反证据、分析说明、根因与影响、修复建议、Validator 验证结果，随后附结构化证据及历史人工说明。缺失字段明确标注。源码补充读取复用 Dashboard 的目录限制，并标记为查看/导出时的当前源码摘录；原始报告片段单独保留。

代码围栏的 `zscope:` JSON 附带文件位置、真实行号、关键行及来源。无法可靠定位的片段使用片段内行号；`ir_path_slices:149` 之类的记录编号显示未定位。

### 结构化证据和复核说明

如果问题附带结构化证据，Markdown 的「结构化证据」一节会列出原始 JSON。复核时只需修改验证状态和本次说明，保留历史说明、代码摘录和原始证据。

直接编辑 Markdown 时，请把本次说明写在下面两行注释之间，保留两行注释。

```markdown
## 本次人工反驳 / 复核说明

<!-- zscope-review:start -->

<!-- zscope-review:end -->
```

只有围栏之外的独立边界行具有协议含义；代码示例内的同名注释不是边界。不要删除边界或留下未闭合的人工说明代码围栏。服务端重新解析 Markdown，只使用状态和本次说明，忽略正文编辑；Validator 原文取线上报告。

## HTTP 接口

- `GET /api/findings`：每条 finding 增加 `report_id`、`issue_id`；压缩列表不用于完整正文。
- `GET /api/issue_report?issue_id=<id>`：返回 `report_id`、`issue_id`、`base_revision`、`markdown` 和 `review`（当前 `validation_status` / `user_rebuttal`）。
- `GET /api/offline_report` 返回 `application/zip`，下载名称 `zscope-report.zip`。默认生成单册，超过 10,000 条或 Markdown 合计超过 128 MiB 时返回错误。`?split=1` 允许按数量和体积自动分册，响应头 `X-ZScope-Report-Parts` 给出册数。
- 网页额外指定 `delivery=browser`。当 ZIP 达到 64 MiB 时，接口可先返回含 `download_id`、`bytes` 和 `parts` 的 JSON，网页随后在同一工程请求 `GET /api/offline_report?download_id=<id>`。标识仅能使用一次，待领取文件保留 120 秒，失效时返回 410。每个工程最多暂存两份待领取文件，其余导出直接返回 ZIP。脚本可省略 `delivery`，始终通过原请求接收 ZIP。
- 导出请求可同时带上唯一的 `export_id`。使用相同工程的 `GET /api/report_progress?export_id=<id>` 查看进度。`export` 对象包含已生成条数 `processed`、总条数 `total` 和当前册号 `parts`。未开始生成、已结束或标识不匹配时该值为空，成功与否以下载请求为准。
- `POST /api/import_reviews` 接收下面的 JSON。浏览器将目录或 ZIP 解包为文档，服务端独立校验路径、元数据、当前说明及线上版本。
- 请求体可额外携带不超过 128 个字符的唯一 `import_id`。同一工程的 `GET /api/report_progress?import_id=<id>` 返回 `import` 对象。`stage` 按需经过 `parse`、`load`、`compare`、`merge`、`snapshots`、`feedback` 和 `report`。`processed` 与 `total` 只描述当前阶段，`total=0` 表示该阶段不按条计数。请求结束后进度即清除。

```json
{"documents":[{"path":"issues/<issue-id>.md","content":"完整 Markdown 文本"}]}
```

响应包含 `success`、`results`、`counts` 和 `persistence`。逐条结果含输入 `index`、可解析时的 `issue_id`、`status` 和说明 `message`：

| `status` | 行为 |
| --- | --- |
| `updated` | 已通过既有反馈链路回写 |
| `skipped_empty` | 本次说明为空，零持久化副作用 |
| `unchanged` | 相同状态与本次说明已存在，不重复写入 |
| `conflict` | 基线与当前不同，线上保持不变 |
| `invalid` | 格式、路径、状态或重复身份无效 |
| `unmatched` | 报告或 issue 身份不符/歧义 |

冲突返回 `baseline`、`current`、`incoming` 三组状态/说明，以及 `expected_revision`、`context_changed`、当前 `validation_reasoning`。选择“保留线上”无需写入；“采用离线复核”提交：

```text
POST /api/import_reviews/resolve
{"documents":[{"path":"issues/<issue-id>.md","content":"原离线 Markdown","expected_revision":"冲突响应中的最新版本"}]}
```

确认接口重新读取线上报告并检查版本；变化后继续返回冲突。空说明在确认接口同样跳过。普通在线保存仍使用 `/api/save_findings`；新 UI 的保存只采用状态和人工说明，避免压缩字段覆盖完整报告。

## 开发验证

在 Linux 或 WSL2 的开发环境中，可用以下命令检查报告导入、导出及网页资源。

```bash
python -m pytest -q tests/test_issue_markdown.py tests/test_web_large_report.py tests/test_large_report_consumers.py
python scripts/portable/web_assets.py
```
