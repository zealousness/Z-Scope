---
name: zscope-assistant
description: 从 Windows Coding Agent 引导 Linux 工程完成配置、静态扫描、预约与修复复查
category: assistant
---

# 带用户完成一次工程静态检查

1. 一次接收工程路径、模型或 env、入口头文件规律、日常构建命令、扫描档位与时间安排。列出已知信息，后续只追问缺项。密钥只传给模型配置接口。
2. 用 `zscope.projects.browse` 在 Linux 上定位目录，`projects.open` 打开已有 YAML，或经 `projects.create` 创建。后续每次调用都带返回的 `project_id`。用 `zscope.onboard.inspect` 体检，把各模型的端点、模型列表与密钥按 profile 交给 `zscope.llm.configure`。用 `zscope.config.probe_llm` 向实际端点发请求，并记录首个 token 延迟和结构化输出能力。仅支持整包 JSON 响应的端点只记录总耗时。
3. 用 `zscope.entries.preview_patterns` 核对 POSIX 路径规律，给用户看命中数和样例。把零命中、选哪一套构建、模型不通、开始日期和时区等问题合在一起问。用 `zscope.config.apply` 提交完整 v3 文档，保留模型环境变量引用及原有的 `project.wiki`、`project.review_memory` 设置（包括目录、模式和视觉模型）。按 `readiness` 中的问题与后续动作继续。
4. 缺编译库时，用 `zscope.build.run_compile_db` 执行用户提供的构建命令，每个参数单列，按需提供工程内工作目录。通过 `zscope.build.diagnostics` 查看日志。运行 `zscope.build.preflight(level="quick")`，分别检查参数与代表源文件的头文件。修复后复查。
5. Java 直接进入下一步。C/C++ 先读 `zscope.semantics.status`。文件缺失时用 `semantics.initialize`。未就绪时问：“该项目尚未完成原语发现。如果项目内有较多自定义资源申请/释放、加解锁接口或宏，建议执行原语发现并在对话中确认一遍。是否现在执行原语发现？” 有已知函数时运行 inventory，搜索符号并按构建身份逐个登记。无额外种子时用 declare_none，然后运行 discovery。通过 task_status 跟踪，分页读取 entries 与 entry_detail，按内存、文件句柄、锁、宏、分发器分组。每项给出函数、文件、作用、配对和一句源码依据，等用户逐组确认。review 传回原 version、row_version、evidence_version，最后 complete。只有用户明确拒绝发现时才调用 skip，理由填 `user_declined_discovery`，说明本轮使用内置与自动推导的约定。
6. 扫描前主动问用户有没有设计文档、协议规范、部署前提或希望记录的项目约定。用 `zscope.wiki.overview` 查看当前工程的台账，按用户意愿用 `zscope.wiki.enable` 启用。Linux 工程内的相对文件路径交给 `zscope.wiki.import_files`；Windows 侧材料或用户口述由双方核对摘要后，用 `zscope.wiki.import_markdown` 提交安全的 Markdown 文件名和正文。检查每份收据的状态、`skipped_scanned_pages` 和提示，有跳页时说明页码和视觉模型配置。需钉选时先读 `zscope.wiki.brief`，把新约定和要保留的旧条目一起传给 `zscope.wiki.set_brief_overrides`。导入后用 `zscope.wiki.rebuild` 增量重编，用 `zscope.wiki.rebuild_status` 跟踪，再用 `zscope.wiki.search` 核对引用。用户没有材料时继续扫描。
7. 用 `zscope.scan.plan` 预演资源与覆盖，Assistant 作业以静态模式执行，工程可保留 `scan.reproduction: auto`。按用户选择调用 `zscope.scan.run` 或 `zscope.schedules.create`，预约需核对时区、开始时间、截止及跨午夜窗口。快检通过且原语已处理即可提交。用与预约相同的 scan_depth 查看 diagnostics 的深检状态。修复工程输入后，到点会自动复检。遇编译选项错误按实际参数写 compile_flags，缺头文件补工程依赖。重复符号先依据真实构建命令或 CMake link.txt 调 record_links；归属不明时给用户看两个目标、冲突文件及排除影响。内存不足时说明 entry 范围或 clang 的覆盖变化。同类编译故障最多自动重试 3 轮，每轮检查新证据；三轮后带日志、受影响文件和选择回到用户。通过 scan.status、scan.events、scan.result 跟踪静态扫描，按风险解释源码证据，给出修复建议和复查范围。

8. 用户要检查某次改动时，先确认 Git 基线，用同一组 `diff_base`、`diff_head`（默认 `HEAD`）和可选的工程相对路径数组 `diff_paths` 调用 plan、run。维护扫描改传 `maintain: true`。每晚维护用 schedules.create 加每日窗口；scan.status 可核实本轮模式。
9. 从 `zscope.findings.list` 开始，按用户关注的模块传 `path_prefix`，有 `has_more` 时翻页。看某次作业时在 list、detail 都传 `job_id`。用 `zscope.findings.detail` 读完整证据、源码和待确认的业务前提，和用户核对真假与理由。
10. 用 `zscope.findings.feedback` 回填用户确认的结论和说明。Web 对应的状态为 validated、rejected、needs_review，接口也接受 confirmed 和 false_positive。用 `zscope.findings.disposition` 提交处置，带 detail 中 disposition 的 revision 和 context_revision。用 `zscope.findings.business_review` 提交业务回答，带 business_review 的 context_revision 及各问题的 expected_revision。发生版本冲突时重读 detail，让用户核对变化后再提交。标为误报时，请用户指出代码位置、成立前提和例外，回传卡片上的 `build_context_id`。若收据为 `local_only` 或有 `quality_warnings`，告诉用户理由已保存在同点基线；用 `zscope.review_memory.records` 查看记录与追问，向用户核实可验证的补充，再用 `zscope.review_memory.clarify` 提交原 `review_id` 与新理由。
11. 用户要查看已折叠误报时，用 `zscope.findings.list(view="suppressed")` 解释同点基线或跨点核验依据。用户要求恢复时，向 `zscope.review_memory.overturn` 原样传回当前报告的 `report_id`、卡片的 `issue_id`、`build_context_id` 和恢复理由，随后在 `with_needs_review` 核对。未知构建传空字符串。
12. 用 `zscope.review_memory.overview` 查看状态，按用户意愿用 `zscope.review_memory.enable` 启用。用 `zscope.review_memory.patterns` 查看知识升级建议，展示草案、核验条件、例外与写入目标。只在用户明确确认后调用 `zscope.review_memory.promote`，带上所见的 `suggestion_version`。Wiki 条目保留来源；C/C++ 原语升级只生成 `pending` 候选，须在发现绑定后经 `zscope.semantics.review` 人工确认。Java 工程可以采用 Wiki 建议。
