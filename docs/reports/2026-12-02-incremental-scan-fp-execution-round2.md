# 增量扫描误报治理第 2 轮执行回执

2026-12-02 · `development_only=true` · `formal_eligible=false` · 模型 `deepseek-v4.1-flash`

**本轮未达到签收条件。** 无入口候选的标记已修正，真实内部根切片已取得，完整 Range 的三组对照均已落盘。紧凑矩阵 36 格中，33 格有可用于质量对照的实测，1 格有报告但验证出错，2 格缺少终态报告。完整 Range 的两处新增清理缺陷都进入了待复核视图，确认视图检出 0/2。[第 1 轮验收要求](2026-12-02-incremental-scan-fp-acceptance-round1.md) · [第 2 轮指标总表](../../artifacts/incremental-fp-exp-20261202/round2/metrics-summary.json)

## 补丁和真实切片

批量候选没有绑定入口且没有显式结构化暴露度时，证据包现在输出 `entry_exposure="unknown"`、`entry_origin="unreached"`。新增 4 个参数组合覆盖 unknown、unreachable 和已有显式暴露度。S4/E2 的实际 `main` 切片也记录了空入口身份和这两个新值。[产品代码](../../zscope/core/validation/evidence.py) · [测试](../../tests/test_parallel_shared_semantics.py) · [修复后的真实切片](../../artifacts/incremental-fp-exp-20261202/round2/runs/S4/E2/validator-slices-sample/1.json)

S5 含 10 个公开 wrapper。每个 wrapper 都检查槽位、取得 gate，再调用同一个内部 helper。B0 把 helper 选作根，并在切片里保留了公开触发入口的验证文案。E2 的 `finish_sample` 切片记录 `is_internal_diff_root=true`、`entry_is_external_root=false`、8 个上游调用者和实际的 `sizeof` 修改。该切片要求检查上游约束，同一候选身份可在 Validator 的 4 条实际 provider 调用中查到。[B0 切片](../../artifacts/incremental-fp-exp-20261202/round2/runs/S5/B0/validator-slices-sample/1.json) · [E2 切片原件](../../artifacts/incremental-fp-exp-20261202/round2/runs/S5/E2/validator-slices-sample/3.json) · [账本交叉核对](../../artifacts/incremental-fp-exp-20261202/round2/internal-root-check.json)

## 层 1 · 紧凑多文件工程

表中数字是**确认视图的误报数**。S3 的真阳性召回单列在下一节。各组均在 WSL 原生文件系统中构建并链接，扫描使用 native Clang 与 SVF/Saber。S1、S2、S3、S4、S5 的全项目候选队列分别观察到 3、3、5、2、9 组。S4 低于要求的 3 组下限，但产生了验收所需的同函数未改动行告警。S6 沿用已接受的首轮六组数据。[源码与 Git 变更](../../artifacts/incremental-fp-exp-20261202/round2/scenario-manifest.json)

| 场景 | F 全量 | B0 原增量 | E1 仅改提示词 | E2 完整 P0 | E3 基线差分 | E4 队列过滤 |
|---|---:|---:|---:|---:|---:|---:|
| S1 内部注释 | 0 | 0 | 0 | 0 | 0 | 0 |
| S2 跨函数解锁 | 0 | 0 | 0 | 0 | 0 | 0 |
| S3 新增两处清理缺陷 | 0 | 0 | 0 | 0 | 缺测 | 0 |
| S4 存量告警函数内的无关行修改 | 1 | 1 | 1 | 1 | 0 | 1 |
| S5 高扇出内部 helper | 缺测 | 验证出错 | 0 | 0 | 0 | 0 |
| S6 安全重构 | 1 | 1 | 1 | 1 | 0 | 1 |

S5/B0 有 44 条成功调用、9 个候选和一份报告，但其中 2 个候选以 `investigation_error` 进入待复核。原因是实验记账器早期只用了进程内请求编号，并行扫描时编号碰撞。修正后使用进程与请求的组合身份。该格保留原始报告、调用数与错误候选，不参与质量比较。S3/E3 缺少完整的 Base 全量报告；S5/F 缺少完整的 Head 全量报告。两处均按预算停止。[S5/B0 原报告](../../artifacts/incremental-fp-exp-20261202/round2/runs/S5/B0/report.json) · [S3/Base 停止记录](../../artifacts/incremental-fp-exp-20261202/round2/runs/S3/BASE/budget-stop.json) · [S5/F 停止记录](../../artifacts/incremental-fp-exp-20261202/round2/runs/S5/F/budget-stop.json)

### 四个研究问题

1. **RQ1 · 增量是否多报。** S1、S2、S3、S4、S6 均有可用的 F 与 B0。按文件、行、函数和规则对齐，这五对的 `extra_fp_vs_full` 合计为 0。S4、S6 都出现了全量扫描也会确认的存量误报。S5 尚无有效 F/B0 配对，无法判断高扇出场景的增量误报差值。
2. **RQ2 · 提示词的贡献。** 在上述五个场景，仅改提示词后额外确认误报仍为 0。B0 的额外确认误报分母为零，无法估计提示词消除了多少比例。若把待复核也纳入，S6/E1 比 F 多 1 条。
3. **RQ3 · P0 的收益与召回。** S1 的 B0 选中 1 个入口，用了 17 次调用、190,017 Token；E2 识别出纯注释改动，0 入口、0 调用、0 误报。紧凑 S3 的 F、B0、E1、E2 均确认 1/2，加上待复核均覆盖 2/2。该正例上 E2 与 F/B0 持平。五个可比较场景都没有观察到由 P0 消除的额外确认误报。
4. **RQ4 · E3 与 E4。** S4/E2 将存量告警正确标为 `changed_function_untouched_line`；E3 依据 Base 的未变行、函数和规则匹配，将确认误报从 1 减到 0。S6 得到相同结果。E3 的质量收益伴随 Base 冷启动成本，S4/E3 共 226,960 Token，S4/E2 为 115,660。E4 在 S4 将 2 组缩到 1 组，仅用 578 Token，仍保留该存量误报。紧凑 S3 的 E4 放行全部 5 组，最终确认 0/2，含待复核为 2/2；与 F 的差异无法归因于队列漏选。[S4 基线匹配原件](../../artifacts/incremental-fp-exp-20261202/round2/runs/S4/E3/report.json) · [S3 准入记录](../../artifacts/incremental-fp-exp-20261202/round2/runs/S3/E4/admission.json)

逐条归因表按场景、组、视图与候选留证，共 31 行，使用 LF 换行。R2 有 20 行，涉及缺少调用方的边界信息；R3 有 8 行，涉及跨函数清理或解锁；R6 有 3 行，涉及规则前提和实际代码不符。同一候选出现在不同组或两个视图时会重复计行。这些计数不能直接换算成独立缺陷比例。[逐条误报与源码依据](../../artifacts/incremental-fp-exp-20261202/round2/fp-attribution.csv)

## 层 2 · 完整 Range

| 场景 | 冻结队列 → 准入 | 队列缩减 | 调用 | Token | 扫描耗时 | 结果 |
|---|---:|---:|---:|---:|---:|---|
| Range-S1/E2 注释 | 0 → 0 | 在建队前结束 | 0 | 0 | 5.9 秒 | 0 入口，0 告警 |
| Range-S2/E4 生命周期等价修改 | 610 → 15 | 97.5% | 149 | 3,970,725 | 592.3 秒 | 4 条确认，经源码复核确认误报 0；其中存在对同一清理遗漏的重复描述 |
| Range-S3/E4 独立公开 API | 614 → 5 | 99.2% | 28 | 413,617 | 381.2 秒 | 新增缺陷确认 0/2，含待复核 2/2 |

Range-S2 的 `_service_alloc_child` 告警在最终推理中明确追到了调用方释放父节点却留下子对象的路径；按完整推理和源码计为存量真问题。含待复核视图另有 2 条可反证的告警，还有 1 条并发对象生命周期待定。没有将所有位于未改动行的告警一律判为误报。[Range-S2 准入清单](../../artifacts/incremental-fp-exp-20261202/round2/runs/Range-S2/E4/admission.json) · [原报告](../../artifacts/incremental-fp-exp-20261202/round2/runs/Range-S2/E4/report.json)

Range-S3 的两处新增缺陷分别遗漏了提前返回时的 `free` 与 `fclose`。它们都通过队列过滤，模型都给出 `verified`。程序复核模型引用的证据时，堆对象缺少可重放的退出路径，文件流还缺少所有权证据，最终都停在 `needs_review`。这解释了 0/2 到底丢在哪一步。本轮保留了原有确认标准。[Range-S3 原报告](../../artifacts/incremental-fp-exp-20261202/round2/runs/Range-S3/E4/report.json) · [准入清单](../../artifacts/incremental-fp-exp-20261202/round2/runs/Range-S3/E4/admission.json) · [调用账本](../../artifacts/incremental-fp-exp-20261202/round2/runs/Range-S3/E4/usage.jsonl)

## 架构结论

**现阶段保留 E2 作为默认增量流程，E4 适合先作为可选的实例模式准入策略；已有同配置、同构建语义 Base 报告时，再叠加 E3 展示本次新增告警。** E4 对完整 Range 的队列缩减已得到实测，但一个候选可以触发多轮模型调用，15 个准入组仍花了近 397 万 Token。过滤也不能解决已放行候选的证据重放缺口。当前证据不足以把 E4 直接设为所有 `--diff-base` 扫描的默认行为。E3 适合减少存量告警干扰，紧凑 S3 缺测使其对新增缺陷的召回仍待验证。

## 预算、验证和复核入口

- 层 1 上限为 **8,000,000 Token**，仅用于本次评估。实际 provider 账本合计 **7,929,306 Token，617 次调用**，含沿用的 S6、场景预试、中断与重跑。停止时有一笔请求缺少最终 provider 回执，保留其 **54,692 Token** 预留；按最保守口径合计 **7,983,998**。S1 和 S2 复用同一 Git 提交的 Base，E3 派生组不重复计入物理成本。完整 Range 层另计 **4,384,342 Token，177 次调用**。首轮已暂停的全 Range pilot 未恢复。[物理账本调节表](../../artifacts/incremental-fp-exp-20261202/round2/cost-reconciliation.json)
- WSL 针对性测试 **306 passed**，启用了原生 Clang indexer。11 个指定产品模块通过 `compileall` 和默认 `mypy`。首次默认类型检查曾报 3 个工作区依赖错误，保留原日志；交付前默认命令复核通过。源码修复涉及证据构造，实验预算只位于评估脚本。Git 对 `test/range/` 的状态检查为空。[测试日志](../../artifacts/incremental-fp-exp-20261202/round2/pytest.log) · [类型检查终态](../../artifacts/incremental-fp-exp-20261202/round2/mypy-default.log)
- 全部扫描在独立 WSL 工程运行，评分在报告落盘后离线完成。Range 的大报告从原生输出恢复归档；此次恢复未重新调用模型。每份完整对照均可按原始 usage 行核对调用数和 Token，两个缺测格没有补入推算值。[实验入口与复核命令](../../artifacts/incremental-fp-exp-20261202/round2/README.md)
