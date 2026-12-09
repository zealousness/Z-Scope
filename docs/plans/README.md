# 开发规划

[Agent 与专业扫描实施计划](agent-scanning/README.md)是当前后续开发的统一规划入口，涵盖专业扫描、项目理解、Agent 调查、执行与用户体验。

- [实施任务与依赖](agent-scanning/11_IMPLEMENTATION_BACKLOG.md)
- [实际实施记录与剩余边界](agent-scanning/21_IMPLEMENTATION_STATUS.md)
- [后续开发接手说明](agent-scanning/17_CODING_AGENT_HANDOFF.md)
- [专业扫描设计](agent-scanning/19_PROFESSIONAL_SCANNING.md)
- [增量扫描误报治理与实验计划](2026-12-02-incremental-scan-fp-optimization-plan.md)
- [过度防御实现清理与整改方案](2026-12-03-over-defensive-remediation-plan.md)
- [`fast` 模式低成本提精确率实施计划](2026-12-05-fast-precision-optimization-plan.md)
- [Windows Coding Agent 副驾驶与自适应极速扫描方案（定稿 v4）](2026-12-05-zero-friction-adaptive-scan-and-agent-integration-design.md)
- [LLM Wiki 与 Review Memory 深度增强开发规范](2026-12-07-wiki-review-memory-enhancement-plan.md)
- [`deep` 档有界 Active Discovery 二期优化实施方案（v2）](2026-12-07-deep-active-discovery-optimization-plan.md)
- [百万行级 C/C++ 仓库 `unified` 全仓索引性能优化技术方案（v2 评审修订版）](2026-12-08-large-repo-unified-indexing-optimization-plan.md)

规划目标不代表已经实现；当前接口以[使用指南](../guides/README.md)、[模块文档](../modules/README.md)及源码为准。clangd 优化的剩余真实规模验收见[专题说明](../development/clangd-derived-index.md)。

早期替代方案见[历史设计归档](../archive/design-plans/README.md)（原内部实施协调产物 `coordination/` 已在开源清理阶段移出主仓库）。历史调度脚本、回执和执行数据库不作为新任务的启动流程。
