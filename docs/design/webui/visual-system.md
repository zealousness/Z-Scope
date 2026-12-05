# Dashboard 第四档实装

## 文案对照

| 位置 | 原文或数据值 | 用户看到的文字 |
|---|---|---|
| 项目概览 | PROJECT OVERVIEW | 直接显示页面标题 |
| 原语发现 | 复用 CLI 的 native 发现核心 | 自动找出封装了基础操作的接口，并列出源码和生效条件。你可以参考模型建议，逐项确认。 |
| 工程准备与配置 | 声明的工作数、max_workers | 默认并行任务数 |
| 扫描安排 | 业务未知会保留为待验收问题 | 需要你确认的业务前提会列在扫描结果里。其他检查会继续运行。 |
| 规则目录 | Effective、enabled、disabled、unavailable | 启用情况、已启用、已停用、不可用 |
| 规则引擎 | cpp_clang_cfg | C/C++ 控制流分析 |
| 扩展规则引擎 | yaml_pack、python_provider | YAML 规则包、Python 规则提供器 |
| 问题类别 | command_injection、use_after_free | 命令注入、释放后使用 |
| 规则检索 | 搜索 ID / CWE / 标题 / defect class | 搜索 ID / CWE / 标题 |
| 工程路径 | 反复显示完整工程目录 | 概览显示工程根，列表和详情显示相对位置；路径按钮可复制完整值。 |
| 业务模型 | sheets、rows、pointer_targets | 工作表、数据行、函数指针目标 |

规则 ID、CWE、函数名和用户输入的配置值保留原文。内置类别、分析引擎和工作表的中文名称只用于显示。自定义类别可悬停查看原始键。

## 实装截图

下表使用同一个本地 HTTP 合成工程。规则目录对照取自第三档工作区及本次第四档复验。首次全站走查的总览图还包含工程选择、创建向导、问题复核、技术详情、扫描任务、覆盖与诊断及设置页面。

| 视口 | 改动前的规则目录 | 改动后的规则目录 | 全站走查 |
|---|---|---|---|
| 1440 × 900 | [改动前](assets/tier4/before-rules-1440.png) | [桌面双栏](assets/tier4/rules-1440.png) | [页面总览](assets/tier4/pages-1440.png) |
| 1280 × 900 | [改动前](assets/tier4/before-rules-1280.png) | [双栏临界宽度](assets/tier4/rules-1280.png) | [页面总览](assets/tier4/pages-1280.png) |
| 1024 × 900 | [改动前](assets/tier4/before-rules-1024.png) | [规则表](assets/tier4/rules-1024.png) · [详情抽屉](assets/tier4/rule-detail-1024.png) | [页面总览](assets/tier4/pages-1024.png) |
| 390 × 844 | [改动前](assets/tier4/before-rules-390.png) | [规则表](assets/tier4/rules-390.png) · [详情抽屉](assets/tier4/rule-detail-390.png) | [页面总览](assets/tier4/pages-390.png) |

设置 Linux Playwright 模块路径 `ZSCOPE_UI_PLAYWRIGHT_MODULE` 后，运行 `node tests/fixtures/dashboard_components.cjs` 可复查四种视口下的页面宽度、组件类、键盘操作和路径复制。规则目录用例还检查刷新时的加载状态、扩展引擎筛选和状态标签是否单行。指定 `ZSCOPE_UI_CAPTURE_DIR` 可导出各页的原尺寸截图。传入 `ZSCOPE_UI_BASELINE_STATIC` 可从已有的静态资源目录生成改动前的规则目录对照。
