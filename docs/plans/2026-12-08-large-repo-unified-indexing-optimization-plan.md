# 百万行级 C/C++ 仓库 `unified` 全仓索引性能优化技术方案（v2 评审修订版）

> **文档状态**：评审修订版 v2（已吸收源码核对与同行评审意见，待最终拍板启动实施，**尚未实现**）。当前产品行为以源码及[代码检索与后端](../modules/retrieval-backends.md)为准。
>
> **日期**：2026-12-08（v2 修订：2026-12-09）
> **适用范围**：Z-SCOPE C/C++ `indexing.backend: unified`（原生 Clang Batch + KnowledgeDB + Bitcode/SVF）全仓扫描的索引环节，同时覆盖**全新冷扫**与**有文件变更（零改动 / 单 `.c` 变更 / 中影响面 `.h` 变更 / `compile_commands.json` 增删 TU）**两类场景。

---

## 1. 背景、已敲定决策与分阶段验收口径

### 1.1 问题背景

既有 Range Benchmark 扫描集仅 **14 个文件 / 10 个 TU / 6,093 行**，掩盖了百万行级仓库（约 100 万行代码、~1,800–2,000 个 TU）在索引阶段的磁盘爆炸、单线程写放大、缓存雪崩与 SVF OOM 问题。

我们在 WSL（32 核 / 31 GiB RAM / 125 GB ext4 可用空间）上选用 **`FFmpeg/FFmpeg` 7.1.1** 作为百万行对照基准（**1,906 个唯一编译 TU**、编译 `.c` 源码 **927,548 行**、含项目头文件 **1,166,828 行**，单可执行目标 `ffmpeg`），对当前 `unified` 索引主链路完成实测与剖析，定位出 **12 项可复现瓶颈**（4 项 P0、5 项 P1、3 项 P2）。其中单文件修改慢的核心根因已明确落在 **Phase 2 的发布环节**：改 1 个 `.c` 时 1,905/1,906 个 TU 直接复用，抽取仅 **8.73s**，但发布代码仍会整库备份、删除全部编译实例事实并双遍全量重导。

### 1.2 已敲定的架构决策（含评审定稿 Q1–Q5）

| 议题 | 敲定结论 |
| --- | --- |
| **Q1（Bitcode `__has_include` 缓存证明）** | 采用**补强版 Option A**：仅在能证明 Bitcode 与 Clang Batch 两侧实际预处理条件严格一致时复用 native probe 收据；其余情况使用 Bitcode 自有的查找/依赖证据，保持对宏别名（如 `#define EXACT_HAS_INCLUDE __has_include`）的完整敏感性，证据不足一律保守重编。 |
| **Q2（`fact_blobs` 字典归属与去重）** | 采用**完整语义内容去重版 Option A**：大事实自带局部最小子字典，所有字典表（`targets` / `record_layouts` / `value_table`）按**完整规范化语义内容**去重，绝不用部分字段近似键。 |
| **Q3（`compilation_facts` 细粒度事实存储）** | 采用 **Option A**：保持全量逐条事实入 `compilation_facts`（通过 `fact_blobs` 压缩去重），同时让导航投影表 `function_program_facts` 复用同一 `fact_blobs`，优先打通增量发布并保持全下游兼容。 |
| **Q4（`frontend: auto` 未编译文件策略）** | 采用 **Option A**：存在 `compile_commands.json` 时，默认仅索引编译数据库覆盖的 TU 及其实际包含头文件；仅对编译数据库内失败/PCH/Modules 受限 TU 回退 LSP，不新增 YAML 配置字段。 |
| **Q5（SVF 8 GiB 堆下分簇与验收）** | 采用 **Option A**：按 `.bc` 字节预算动态分簇并实测校准，同时验收每组峰值 RSS、成功/跳过入口及惰性编译后的缺失项目符号覆盖，绝不单凭“没有 OOM”判通过。 |

### 1.3 分阶段实验目标与验收口径（Clang 与完整 `unified` 分开计时）

> 注：现有基线在 Clang 发布阶段爆盘，尚未跑通入口发现与 SVF；表中所有优化后耗时与磁盘数值均为**待实现实测校准的实验目标**，不作预先承诺。默认配置 `concurrency.index_workers=4`（放宽内存预留后默认上限仍为 **4 worker**），调优的 **8 worker** 成绩单列对照。

| 验收维度（FFmpeg 7.1.1，1,906 TU） | 当前实测基线 | Phase 1 验收项 | Phase 2 验收项 | Phase 3 验收项 |
| --- | --- | --- | --- | --- |
| **Clang 抽取（冷，默认 `w=4` / 调优 `w=8`）** | `794s`（被压至 `w=2`） | `w=4`: 目标 ~350–420s<br>`w=8`: 目标 ~180–240s | 压缩写盘后复测 `w=4` / `w=8` | 沿用 Phase 2 |
| **Clang 导入与发布（冷）** | `2,403s` + **爆盘失败（>106 GB）** | 不作主验收（仍受大载荷制约） | 实验目标 **30 – 90s**（无爆盘） | 沿用 Phase 2 |
| **Clang 增量（改 1 个 `.c`）** | 抽取 `8.7s` + 重导 `~2,400s`（爆盘） | 仅验收抽取（`~8s`）与缓存稳定 | 实验目标 **端到端 < 15s** | 沿用 Phase 2 |
| **Clang 增量（改 106-TU `.h`）** | 抽取 `47.3s`（w=2）+ 重导 `~2,400s` | `w=4`/`w=8` 抽取提速 | 实验目标 **端到端 < 45s** | 沿用 Phase 2 |
| **Clang 增量（`compile_commands.json` 增删 1 TU）** | 整库重建 + 旧实例过期风险 | — | 旧 1,905 实例正文零重写且 `current` | 沿用 Phase 2 |
| **Clang 零改动热扫** | `7.1s`（换 SVF 环境即 `768s` 雪崩） | 跨环境稳定 `< 8s` | 实验目标 **`< 3s`** | 沿用 Phase 2 |
| **Clang + DB 瞬态峰值磁盘** | **> 125 GB（崩溃）** | 不变 | 先在中型代表样本实测 `.jsonl.gz` + 实例表 + 投影表 + 索引 + WAL 合计峰值，再校准全仓目标（初步实验目标 **~1.5 – 3.5 GB**） | 沿用 Phase 2 |
| **Bitcode 编译（冷 / 零改动）** | `156s` / `160.6s`（99.6% 失效） | 冷 `~110s`（w=4）/ 零改动高复用 | 沿用 Phase 1 | `lazy_bitcode` 下按聚类所需编译并测缺符号覆盖 |
| **`llvm-nm` 符号扫描（1,906 `.bc`）** | `43.41s`（串行 3 遍） | **冷 ~2.4s / 增量 < 0.2s** + 1,906 `.bc` 三集合逐项等价 | 沿用 Phase 1 | 沿用 Phase 1 |
| **完整 `unified`（含入口发现 + SVF `wpa`/`saber`）** | 200-TU Saber OOM / 全量双 OOM | — | — | 分簇峰值 RSS、成功/跳过入口数、缺失符号数及总墙钟全面验收 |

---

## 2. 实测证据与问题清单

### 2.1 FFmpeg 7.1.1（1,906 TU）实测原始数据

#### A. Clang Batch 全仓冷索引（默认 `index_workers=4`, `Z_SCOPE_CLANG_BATCH_MEMORY_MB=8192`）

| 子阶段 | 实测耗时 | 占比 / 备注 |
| --- | ---: | --- |
| `compile_prepare`（1,906 条 → 30 预检组） | `2.40s` | 正常 |
| `_collect_source_files` × 2 + `_jobs` | `0.44s` | 连续扫目录两次 |
| `extract`（1,906 TU，`workers=2` 被 8 GiB 预留截断） | **`794.0s`** | 0 失败；子进程总墙钟 `1,457.3s`，单 TU 中位 `0.51s`，最大 `26.1s` |
| Pass 1：全量 JSONL → 磁盘 TEMP 表 `native_facts` | **`225.1s`** | 单线程读 17.73 GB JSONL |
| `_publish_base` | `78.8s` | 单线程 |
| `_publish_references` | `51.3s` | 单线程，`identity_queries=9,404` |
| `_publish_program_facts` | **`229.4s`** | 逐行 `INSERT OR REPLACE` + 逐行 `digest_json` + 另存完整 JSON |
| `_publish_compilation_instances` | **`1,501.3s`** | **占总时间 47%**；二遍读 17.73 GB 写入带 6 索引的 `compilation_facts` |
| 发布前全量重算哈希 + `stage.commit()` | **`259.4s`** | 单线程重算源码/依赖/搜索目录摘要 |
| `_commit_publish_staged_db`（15 表写入 WAL 主库） | `55.8s` → **崩溃** | **`OperationalError: database or disk is full`（瞬态占用 > 106 GB）** |
| **合计（崩溃前）** | **`3,197.4s`（53.3 分钟）** | 尚未进入 `_build_index` / `EntryDiscovery` / `SVF` |

#### B. 17.73 GB `.jsonl` 载荷剖面与子进程真实 RSS

- **子进程峰值 RSS（1,906 个 TU 全量统计）**：中位数 **`656.1 MB`**，p95 **`1,226.9 MB`**，最大 **`1,402.6 MB`**（对比默认预留 `8,192 MB`，过度预留 **6× – 12.5×**）。
- **磁盘占比（39 文件分层抽样 + 最大单文件全扫）**：
  - `clang_batch_cache/*.jsonl`：**17.73 GB**（对比全部 1,906 个 `.bc` 合计仅 **173.9 MB**，大了 **104 倍**）；单文件最大 `cbs_h2645.c` 达 **397.1 MB**（其中 379.6 MB 来自包含文件），单个函数 `cbs_h266_read_sps` 达 **14.65 MB**。
  - **主 `.c` 仅占 `21.1%`，包含的头文件占 `77.8%`（~13.8 GB）**。仅抽查 50 个 TU，`program_function` 就出现 **5.5×** 重复（如 `bytestream.h:bytestream_get_be16` 35.1 KB 在 50 个 TU 中重复 64 次；`libavutil/common.h` 等被 1,731/1,906 TU 包含）。
  - **记录类型分布**：`program_function` **73.0%（12.95 GB）**、`call` 5.6%（0.99 GB）、`type_reference` 5.3%（0.95 GB）、`program_access` 4.8%（0.84 GB）、`macro` 3.4%（0.61 GB）、`macro_reference` 3.4%（0.60 GB）。
  - **单条载荷冗余**：
    - `call` 行（~8.8 KB）：`target.record_layouts` 独占 **90.5%**（7,959 B），每次调用都递归内嵌参数/返回类型的完整结构体布局（深至 4 层、多达 32 个结构体）。
    - `program_function.events` 单条调用事件高达 **69.7 KB**：其中 `ev.callee` 占 **42.7 KB**（同样重复内嵌 `record_layouts`）；`uses`（9.3 KB）、`argument_uses`（9.3 KB）、`argument_objects`（5.2 KB）、`defs`（1.0 KB）、`object`（1.0 KB）在同一事件内将同一变量对象与绝对路径重复 3–4 遍。
  - **单大行压缩比（仅供参考，不直接外推整仓）**：14.65 MB 单行经 `zlib-1` 压至 **0.87 MB（15.0×）**，经 `zlib-6` 压至 **0.44 MB（29.5×）**；全仓压缩率与最终峰值磁盘需在 Phase 2 实测代表样本（含投影表、索引与 WAL）后校准。

#### C. 1,906 TU 增量抽取与环境变量雪崩实测

| 场景 | 并发配置 | `reused` / `compiled` | 抽取阶段耗时 | 关键现象 |
| --- | --- | --- | ---: | --- |
| 零改动（未设 `LLVM_COMPILER` 等） | `w=2`（默认 8G） | `0 / 1,906` | **`767.69s`** | SVF 环境变量污染 Clang 缓存键导致全量 miss |
| 零改动（环境一致） | `w=8`（mem=2G） | `1,906 / 0` | `7.07s` | 仅重算 17.73 GB `.jsonl` SHA-256 + 依赖校验 |
| 改 1 个 `.c`（`libavutil/eval.c`） | `w=2`（默认 8G） | `1,905 / 1` | `8.73s` | 抽取仅多 ~1.7s，但发布阶段仍被迫全量重导 |
| 改 1 个 `.h`（`libavformat/mux.h`，106 TU） | `w=2` / `w=8` | `1,800 / 106` | `47.27s` / `27.68s` | 释放并发立减 41% |

#### D. 1,906 TU Bitcode 与 SVF 实测

| 阶段 / 场景 | 实测结果 | 关键现象 |
| --- | --- | --- |
| Bitcode 冷编译（1,906 TU，`w=4`） | `155.98s`（编译 ~109s + `llvm-nm` `43.4s`） | `.bc` 合计仅 **173.9 MB**；1 个重复强符号 `ff_init_half2float_tables` 拒链 |
| Bitcode 零改动二次运行（`w=4`） | **`160.63s`（仅 `reused=7`，`compiled=1,899`）** | **99.6% 缓存失效**：LLVM 18 系统头 `<stdint.h>`/`<limits.h>` 含 `__has_include_next` 命中 `b"__has_include"` 子串检查 |
| `llvm-nm` 扫描对比（1,906 `.bc`） | 串行 3 遍 **`43.41s`** vs 并行 1 遍（w=16） **`2.38s`** | **18.2×** 提速（注意：单遍实现必须把小写 `w`/`v` 归入 `undefined`） |
| `llvm-link`（200 TU / 1,905 TU） | `1.92s`（15.0 MB）/ `27.46s`（135.0 MB） | 链接本身很快 |
| `wpa -ander`（200 TU，15.0 MB `.bc`，8 GiB 堆） | 成功：`162.44s`，峰值 RSS **`7,741 MB`** | **实测 `516 MB / MB .bc`**，默认预检系数 `25` 低估 **20.6×** |
| `saber`（200 TU，15.0 MB `.bc`，8 GiB 堆） | **失败（SIGKILL）**：`116.0s`，峰值 **`8,195 MB`** | `-leak` 阶段即 OOM，`-dfree`/`-fileck` 未执行 |
| `wpa` & `saber`（全量 1,905 TU，135.0 MB `.bc`） | **双双 OOM（SIGKILL）**：`54.3s` & `52.1s` | 预检误估 `3,376 MB < 8,192 MB` 放行后白烧 CPU |

### 2.2 全部 12 项问题编号与源码定位

| 编号 | 级别 | 问题摘要 | 涉及文件 | 归属 Phase |
| --- | :---: | --- | --- | :---: |
| **P0-1** | P0 | JSONL 17.73 GB 膨胀（77.8% 头文件重复 + `record_layouts`/事件值重复）+ 双遍读 + 6 索引 + 投影表另存完整 JSON + WAL 搬运致 >106 GB 爆盘与 35 分钟导入 | `native/clang-indexer/main.cpp`, `ProgramEvents.h`, `zscope/retrieval/clang_batch.py`, `knowledge_db.py` | Phase 2 |
| **P0-2** | P0 | Clang Batch 变更任意 1 个 TU 即整库 `backup` + 全量重导 15 张表，无增量发布 | `zscope/retrieval/clang_batch.py` | Phase 2 |
| **P0-3** | P0 | `bitcode_compile.py:288` `b"__has_include"` 误杀 LLVM 18 资源头，导致 99.6% Bitcode 缓存永久失效且无跨 TU 缓存 | `zscope/retrieval/bitcode_compile.py` | Phase 1 |
| **P0-4** | P0 | SVF `25 × bc_MB` 预检低估内存 ~20×，`saber` 无预检且串行跑 3 遍，默认 8 GiB 堆下 200-TU 聚类即 OOM | `zscope/retrieval/svf_analyzer.py`, `bitcode_scope.py`, `svf_runner.py`, `config/v3.py` | Phase 3 |
| **P1-1** | P1 | `frontend: auto` 把 1,482 个未编译平台/测试文件丢入 `clangd` LSP 回退 | `zscope/retrieval/clang_batch.py` | Phase 1 |
| **P1-2** | P1 | Clang Batch 8 GiB/worker 单字段兼作准入预留与 OOM 杀进程阈值，在 31 GiB 机上把 `index_workers=4` 压成 2 | `zscope/retrieval/clang_batch.py`, `indexing_runtime.py` | Phase 1 |
| **P1-3** | P1 | `ENVIRONMENT_KEYS` 把 SVF/gllvm 变量混入 Clang `command_identity`，触发全量缓存雪崩 | `zscope/retrieval/indexing_identity.py` | Phase 1 |
| **P1-4** | P1 | `LlvmNmSymbolReader` 串行且每 `.bc` 启 3 次 `llvm-nm`（5,718 进程，43.4s），未持久化符号表 | `zscope/retrieval/bitcode_scope.py`, `build_llvm.py` | Phase 1 |
| **P1-5** | P1 | `Z_SCOPE_SVF_LAZY_BITCODE` 默认关闭白编全部 TU；单重复强符号直接否决整组链接且缺少作用域指引 | `zscope/retrieval/svf_analyzer.py`, `build_llvm.py` | Phase 3 |
| **P2-1** | P2 | `KnowledgeDB._create_tables()` 每次开库无条件全表 `UPDATE macro_definitions` | `zscope/retrieval/knowledge_db.py` | Phase 1 |
| **P2-2** | P2 | 热扫全量重算 17.73 GB `.jsonl` SHA-256；连续两次 `_collect_source_files()` | `zscope/retrieval/clang_batch.py` | Phase 1 + 2 |
| **P2-3** | P2 | `BitcodeBuilder.build()` 末尾重读/重算全部 1,906 个 checkpoint；递归 Make 预检按目录分组粒度偏细 | `zscope/retrieval/build_llvm.py`, `compile_commands_prepare.py` | Phase 3 |

---

## 3. 总体优化架构与分阶段路线

```mermaid
flowchart LR
    subgraph Before["现状（1,906 TU 冷扫 >53min + >106GB 爆盘）"]
        B1["Clang Batch<br/>2 workers / 8GiB 预留"] --> B2["17.73 GB 未压缩 JSONL<br/>(77.8% 头文件重复 + 内嵌 layout)"]
        B2 --> B3["Pass 1 写 25GB TEMP 表<br/>+ Pass 2 重读 18GB 写 6 索引"]
        B3 --> B4["WAL 全量复制 15 表<br/>瞬态 >106GB 崩溃"]
        B5["Bitcode 全编 1,906 TU<br/>99.6% 缓存失效"] --> B6["串行 3 遍 llvm-nm (43s)<br/>+ 误判预检 → SVF OOM"]
    end

    subgraph After["改造后（Phase 1 → Phase 2 优先增量发布 → Phase 3）"]
        A1["Clang Batch v3<br/>预留/上限解耦 (2GiB/8GiB)<br/>隔离环境 + 仅编 DB 覆盖集"] --> A2["压缩 .jsonl.gz<br/>(TU 字典 + 完整内容去重值表)"]
        A2 --> A3["单遍流式真增量发布<br/>fact_blobs 共享(实例+投影)<br/>独立并行最终校验"]
        A3 --> A4["KnowledgeDB v20<br/>原位原子事务 + 清单收据更新<br/>读时水合 + 正文完整性校验"]
        A5["Bitcode 自有查找证明<br/>+ 惰性按需编译"] --> A6["并行 1 遍 llvm-nm (含 w/v)<br/>+ 持久化符号 + 字节分簇与覆盖审计"]
    end
```

三个阶段各自独立闭环、按顺序推进，**核心投入重点为 Phase 2 的协议瘦身与真增量发布**：
- **Phase 1（止血与快赢）**：纯 Python 改动，**不改 native 二进制与 DB schema**，验收 Clang 抽取并发、Bitcode 缓存复用与单遍并行 `llvm-nm` 三集合等价。
- **Phase 2（协议 v3 + 压缩去重存储 + 真增量发布）**：升级 `zscope.clang-facts.v3` 与 KnowledgeDB schema v20，验收 v2↔v3 逐条语义等价、Clang 冷建/增量发布（含 `compile_commands.json` 增删 TU 复用）及代表样本真实磁盘峰值。
- **Phase 3（SVF 百万行内存治理与惰性构建）**：重构内存预检、字节预算分簇、默认 `lazy_bitcode` 与并发调度，验收完整 `unified` 端到端耗时、每组峰值 RSS 与入口/符号覆盖。

---

## 4. Phase 1 详细设计：止血与快赢（纯 Python）

### 4.1 修复 Bitcode 99.6% 增量缓存失效（P0-3，按评审意见补强）

- **现状与评审约束**：
  1. [bitcode_compile.py](../../zscope/retrieval/bitcode_compile.py#L288) 对全部 `-MD` 依赖执行 `any(b"__has_include" in p.read_bytes() for p in paths)`，被 LLVM 18 资源目录内的 `/usr/lib/llvm-18/lib/clang/18/include/stdint.h` 与 `limits.h` 中的 `#if __STDC_HOSTED__ && __has_include_next(<stdint.h>)` 命中，导致 1,899/1,906 TU 永远 `dependencies_complete=False`。
  2. **关键约束 1（预处理分支不可混用）**：[build_llvm.py](../../zscope/retrieval/build_llvm.py#L1980-L1999) 的 `_inject_flags()` 会移除 `-O*` 改注 `-O0`、并注入 `-include stddef.h`（改变 `__OPTIMIZE__` 与预包含序列），因此同一个 `command_id`、同一组搜索目录，Bitcode 与 Clang Batch 仍可能走**不同的预处理分支**。
  3. **关键约束 2（宏别名探针不可漏判）**：仓库已有测试（[test_job_runtime_footprint_r34.py](../../tests/test_job_runtime_footprint_r34.py#L1139-L1180)）覆盖 `#define EXACT_HAS_INCLUDE __has_include` 和 `#define EXACT_PROBE_RESULT __has_include(<macro-body.lookup>)`，不能用简化的 `#if ... __has_include` 正则替代子串检查！

- **补强后的 v2 方案设计（两层严格证明，绝不伪造完整性）**：
  1. **层 1（受限复用 Clang native 收据 — 严格等价前置）**：仅当满足**全部**以下条件时，才允许为该 TU 复用同代 native `include_probes` / `include_lookups`：
     - 同一 `command_id`，且 Bitcode 实际传给编译器的预处理相关参数（`-D`/`-U`/`-O` 级别是否引发 `__OPTIMIZE__` 变化、`-include`/`-imacros`、`-I`/`-isystem`/`-iquote`/`-idirafter`/`-nostdinc*`、`-std`、`-target`）与 Clang Batch 有效参数**完全一致**（即 `_inject_flags` 未改写原 `-O*` 且未额外新注入 `-include stddef.h`）；
     - 两侧实际搜索目录列表一致，且 native `include_lookups.complete is True`、`include_probes_current(...)` 为真。
  2. **层 2（Bitcode 自身查找记录 — 适用于 `-O0` / `-include stddef.h` 改写后的常规路径）**：
     - 保留对全部依赖文件的**完整原始字节子串检测 `b"__has_include"`**（100% 捕获 `#define ALIAS __has_include` 与宏体探针，绝不漏判！），并将每文件的检测结果放入会话级 `InputValidator` 缓存（全轮每个头文件只读 1 次，消除 22.8 万次重复 `read_bytes`）。
     - 对命中 `b"__has_include"` 的文件 `p`，**仅在以下严格可证的“正向转发”场景下允许判为已证明**，其余一律判 `dependencies_complete=False`（保守重编）：
       1. `p` 位于当前已绑定编译器（SHA-256 已入 `toolchain` 指纹）的**真实 Clang resource include 目录**内（例如 `/usr/lib/llvm-18/lib/clang/18/include/stdint.h`、`limits.h`，通过编译器 `-print-resource-dir` + `realpath` 核实，且目录归属只读系统根）；
       2. `p` 中**每一处**出现 `b"__has_include"` 的位置，经精确行级解析后**全部**为固定形态的 `__has_include_next(<H>)`（不允许出现宏别名、普通 `__has_include` 或其他无法静态核实的形式）；
       3. 对每一处 `<H>`，核验 Bitcode 本次编译实际产出的 `-MD` 依赖集合 `paths` 中**确实包含**来自 `compiler_search_directories` 中**位于 `p` 所在目录之后**的同名目标头文件 `H`（即该 `__has_include_next(<H>)` 在本次 Bitcode 实际预处理中已被证实求值为 **true** 且其真实读取目标已受 `dependencies` 哈希保护；而 `p` 之前及 `p` 与目标之间所有搜索目录均已受 `search_directories` 成员快照保护，任何新增影子头都会立即使快照失效！）。
     - 若上述任意一条不满足（包括任意项目头文件含 `__has_include`、宏别名、或求值为 false 的否定探针），直接保持 `dependencies_complete=False` → 下次重新编译，**零伪证风险**。

### 4.2 收敛 `frontend: auto` 未编译文件回退边界（P1-1，已敲定 Q4）

- **方案设计**：
  1. 在 [clang_batch.py](../../zscope/retrieval/clang_batch.py#L639-L644) 明确拆分三类文件：
     - `covered`：成功批量抽取的 TU 及其受允许依赖头文件；
     - `failed_sources`：`compile_commands.json` 选中上下文中抽取失败或因 `-include-pch`/`-fmodule`/`-include-pth` 需回退的 TU 源码；
     - `uncompiled_files`：`set(hashes) - covered - failed_sources`（不在编译数据库覆盖范围内的其他架构/测试/示例源码与未被任何 TU 包含的头文件）。
  2. `frontend: auto` 模式下，**`fallback = failed_sources`**（仅回退失败/受限的编译数据库 TU）；`uncompiled_files` 不启动 `clangd`、不触发同步 `rebuild_function_symbol_refs` 与后台 `type_refs`。
  3. 可观测性与历史清理：
     - `latest_run.json` 单列 `uncompiled_files_count` 与前若干样例路径（不伪装为已覆盖），`complete` 判定基于 `selected_compile_contexts`；
     - `_publish_base` 仅同步 `covered | fallback`，并移除旧库中残留的未编译文件导航行；
     - `_run()` 将 `_collect_source_files()` 的结果直接传给 `_jobs()`，消除连续两次全仓目录扫描（P2-2）。
  4. 无 `compile_commands.json` 或无 `zscope-clang-indexer` 时，原有纯 LSP 路径保持不变。

### 4.3 解耦 Clang Batch 并发预留与单进程 OOM 上限（P1-2）

- **方案设计**：
  1. 将 [clang_batch.py](../../zscope/retrieval/clang_batch.py#L165) 的单一 `memory_mb=8192` 拆分为两个独立参数：
     - `worker_reservation_mb`（环境变量 `Z_SCOPE_CLANG_BATCH_RESERVATION_MB`，默认 **`2048`**）：传给 `admitted_workers()` 控制并发准入。在 31 GiB 宿主（可用预算 ~16.5 GiB）下，默认 `concurrency.index_workers=4` 可满额跑 **4 worker**（不再被截断为 2）；若用户显式调大 `index_workers=8`，可放开至 **8 worker**。
     - `process_memory_limit_mb`（环境变量 `Z_SCOPE_CLANG_BATCH_MEMORY_MB`，默认保持 **`8192`**）：仅传给 `run_process(memory_limit_mb=...)` 作为单进程采样硬杀阈值，避免个别重模板 C++ TU 被误杀。
     - 向后兼容：若用户显式设置了 `Z_SCOPE_CLANG_BATCH_MEMORY_MB` 且未设置 `Z_SCOPE_CLANG_BATCH_RESERVATION_MB`，沿用旧语义（两者同取该值，不破坏已有测试与运维脚本）。
  2. 性能报告中严格区分 **默认 `index_workers=4`** 与 **调优 `index_workers=8`** 两组实测数据。

### 4.4 隔离 Clang 与 Bitcode/SVF 环境变量（P1-3）

- **方案设计**：
  1. 在 [indexing_identity.py](../../zscope/retrieval/indexing_identity.py#L22-L39) 拆分环境变量白名单：
     - `CLANG_ENVIRONMENT_KEYS`：`CPATH`、`C_INCLUDE_PATH`、`CPLUS_INCLUDE_PATH`、`OBJC_INCLUDE_PATH`、`SDKROOT`、`INCLUDE`、`MACOSX_DEPLOYMENT_TARGET`、`GCC_EXEC_PREFIX`、`COMPILER_PATH`。
     - `BITCODE_EXTRA_ENVIRONMENT_KEYS`：`LIBRARY_PATH`、`LLVM_COMPILER_PATH`、`LLVM_CC_NAME`、`LLVM_CXX_NAME`、`LLVM_COMPILER`、`GLLVM_OPTIONS`。
     - `SVF_EXTAPI` 保留在 SVF 分析指纹层，不再混入编译命令身份。
  2. **守住 `command_id` 跨后端对齐不变量**：
     - `command_identity()` 默认仅包含 `CLANG_ENVIRONMENT_KEYS`，确保 `BuildContext.command_id` 与 `BitcodeBuilder.group_tu_identities()` 产出 **100% 相同的 `command_id`**，SVF/Saber 信号归属零退化；
     - `bitcode_compile.py` 的 `.bc` 编译缓存 `fingerprint` 额外单独并入 `bitcode_environment=environment_identity("bitcode")`，使切换 `LLVM_CC_NAME`/`GLLVM_OPTIONS` 只失效 `.bc` 缓存而不污染 Clang 缓存、不改变逻辑 `command_id`。

### 4.5 `LlvmNmSymbolReader` 单遍并行 + 持久化符号摘要（P1-4，修正弱符号反例）

- **现状与评审反例修正**：
  - [bitcode_scope.py](../../zscope/retrieval/bitcode_scope.py#L244-L258) 原先对每个 `.bc` 串行启 3 次 `llvm-nm`（`--defined-only`、`--undefined-only`、`--defined-only --extern-only`）。
  - **评审实测反例**：在 LLVM 18 上，弱未定义引用经 `llvm-nm --undefined-only` 返回小写 **`w`**（以及弱未定义对象 **`v`**），不能仅用 `U`/`u` 判断未定义，否则弱引用会被错放进 `defined`，导致链接时漏选实现 `.bc`！
- **修正后的分类规则与实现**：
  1. 单次调用 `llvm-nm --no-sort <bc>`，解析 `(symbol_type, symbol_name)`：
     - `symbol_type in {"U", "w", "v"}` → 归入 **`undefined`**（注：GNU/LLVM `nm` 中小写 `u` 为 ELF `STB_GNU_UNIQUE` 已定义唯一全局符号，**属于 `defined`** 而非 `undefined`）；
     - 其余所有有效类型码（`T`/`t`/`D`/`d`/`B`/`b`/`R`/`r`/`S`/`s`/`G`/`g`/`W`/`V`/`C`/`A`/`i`/`I`/`u` 等）→ 归入 **`defined`**；
     - `symbol_type in {"T", "D", "B", "R", "S", "G"}` → 同时归入 **`external_defined`**（与原 `_STRONG_EXTERNAL_TYPES` 完全一致）。
  2. 新增 `read_symbols_batch(bc_paths, workers=...)`，以有界线程池并行扫描未命中缓存的 `.bc`（`max_workers=min(cpu_count, 16)`）。
  3. **启用持久缓存前的强制等价性门禁**：
     - 单元测试构造含 **弱未定义 (`w`/`v`)、弱定义 (`W`/`V`)、局部静态 (`t`/`d`/`b`)、common (`C`)、强外部 (`T`/`D`/`B`/`R`/`S`/`G`)** 的真实 `.bc`，逐一比对新单遍与旧三遍的三组集合 100% 相等；
     - 在 FFmpeg 全部 **1,906 个 `.bc`** 上执行新旧三集合全量比对（0 差异）后再合入并启用 `tu-checkpoints/*.json` 中的按 `(bitcode_hash, llvm_nm_identity)` 符号表持久化。

### 4.6 轻量热路径清理（P2-1 / P2-2）

1. **`KnowledgeDB._create_tables()` 跳过无条件全表宏更新**（[knowledge_db.py](../../zscope/retrieval/knowledge_db.py#L1044-L1066)）：先执行 `SELECT 1 FROM macro_definitions WHERE macro_index_name = '' OR start_line <= 0 LIMIT 1`；无待迁移行时直接跳过，避免每次开库（含主库与 staging）全表 `UPDATE`。
2. **`_publish_program_facts()` 改批量 `executemany`**（[clang_batch.py](../../zscope/retrieval/clang_batch.py#L1215-L1237)）：每 1,000 行提交一批（Phase 2 中进一步复用 `fact_blobs`）。

---

## 5. Phase 2 详细设计：协议 `v3` 载荷瘦身 + 内容寻址存储 + 真增量发布（P0-1 / P0-2）

Phase 2 是解决**冷扫爆盘（>106 GB）**与**单文件增量耗时 35 分钟**的核心投入项。

### 5.1 原生协议 `zscope.clang-facts.v3`（`native/clang-indexer/`）

#### 设计原则与完整性要求
- **完整语义内容去重（落实评审第 5 点与 Q2）**：[ProgramEvents.h](../../native/clang-indexer/ProgramEvents.h#L620-L632) 的 `objectIdentity()` 包含 `expression`、`base_expression`、`identity_complete`、`value_kind`、`construction` 等全部语义字段。**所有字典表（`files`、`record_layouts`、`targets`、`value_table`）均必须以完整规范化序列化 JSON 字节为去重键**，严禁使用部分字段子集作为近似键，保证任意不同对象绝不误合。
- **跨协议逐条等价性强验证**：不靠“v3 增量 vs v3 冷建”自证；验收必须对同一测试集同时跑 **v2 原始输出** 与 **v3 压缩 → 解压水合还原结果**，断言**逐条记录、逐个字段完全相等**（仅排除协议版本号与运行耗时）。
- **零新增外部库依赖**：复用 LLVM 18 已链接的 `zlib`（portable 构建链自带），`zscope-clang-indexer` 支持 `--compress gzip`（默认 `level=1` 快速压缩）流式写出 `.jsonl.gz`；同步更新 [scripts/portable/clang_indexer.py](../../scripts/portable/clang_indexer.py#L39-L52) 的源码指纹清单与协议检查（L118）。

#### 协议 v3 载荷结构

1. **TU 级共享字典（`FactDictionary.h`，输出为 `kind: "dictionary"` 记录）**：
   - `files`：`file_id (uint32) -> canonical_path (string)`；所有位置对象中 `"file"` 编码为整数 `"f": file_id`。
   - `record_layouts`：`layout_id (uint32) -> {usr, size, alignment, union, fields}`（按完整规范化布局内容去重，确保同一 TU 中每个结构体布局仅序列化一次）；`target` / `callee` 仅存 `"record_layout_refs": [layout_id, ...]` + `"record_layouts_complete": bool`。
   - `targets`：`target_id (uint32) -> canonical_target_object`（按完整规范化目标内容去重，不含内嵌 `record_layouts` 正文、仅含 `record_layout_refs`）；`call.target` 与 `events[].callee` 引用 `"target_ref": target_id`。
2. **函数级局部值字典（`program_function.value_table`）**：
   - 每个 `program_function` 维护 `"value_table": [value_0, value_1, ...]`，去重键为**每个值对象完整的规范化 JSON 字符串**（包含 `usr`、`expression`、`base_expression`、`identity_complete`、`value_kind`、`declaration`、`qualifiers`、`construction` 等全部字段，一字不丢）；
   - `events[]` 内的 `object`、`defs[]`、`uses[]`、`argument_objects[]`、`argument_uses[][]` 全部存整型索引 `val_id`；空对象 `{}` 固定不入表（保留空值语义）。
3. **版本声明与严格门禁**：
   - `zscope-clang-indexer --version` 上报 `protocol: "zscope.clang-facts.v3"`、`compression: ["none", "gzip"]`、`dictionary_version: 1`；
   - `find_indexer()` 要求 `zscope.clang-facts.v3`（显式拒绝不兼容的旧 v2 工具，避免静默混用协议）。

### 5.2 内容寻址压缩存储（同时覆盖 `compilation_facts` 与投影表 `function_program_facts`，Schema v20）

#### 解决两大存储放大源
1. **77.8% 跨 TU 头文件重复**：相同宏/ABI/布局下编译出的头文件事实（如 1,906 个 TU 中的 `bytestream_get_be16`）物理只存 **1 份**压缩 BLOB；不同宏/ABI/布局下的变体规范化内容不同 → 不同 `blob_id` → **100% 保持 BuildContext 隔离**。
2. **导航投影表 `function_program_facts` 重复存完整 JSON（落实评审性能口径意见）**：当前 [clang_batch.py](../../zscope/retrieval/clang_batch.py#L1215-L1237) 在 `function_program_facts(data TEXT)` 中另存了一份未压缩完整 JSON。Schema v20 中让 **`function_program_facts` 同样引用 `fact_blobs(blob_id)`**，与 `compilation_facts` 共享同一份物理压缩 BLOB，彻底消除投影层的重复存储！

#### Schema v20 表结构设计（`zscope/retrieval/knowledge_db.py`）

```sql
-- 1. 内容寻址事实正文表（compilation_facts 与 function_program_facts 共用）
CREATE TABLE IF NOT EXISTS fact_blobs (
    blob_id     TEXT PRIMARY KEY,          -- sha256(canonical_self_contained_v3_bytes)
    encoding    TEXT NOT NULL,             -- 'zlib' | 'raw'
    raw_bytes   INTEGER NOT NULL,
    payload     BLOB NOT NULL              -- zlib(canonical_self_contained_v3_bytes)
);

-- 2. 编译实例表（新增列）
-- compilation_instances 新增列：
--   protocol     TEXT NOT NULL DEFAULT 'v2'
--   artifact_sha TEXT NOT NULL DEFAULT ''
--   facts_digest TEXT NOT NULL DEFAULT '' -- 绑定 (sequence, kind, file_path, symbol, owner_usr, blob_id)

-- 3. 编译实例事实路由表（保留逐条事实，正文外置到 fact_blobs）
CREATE TABLE IF NOT EXISTS compilation_facts (
    context_id  TEXT NOT NULL REFERENCES compilation_instances(context_id),
    sequence    INTEGER NOT NULL,
    kind        TEXT NOT NULL,
    file_path   TEXT NOT NULL,
    symbol      TEXT NOT NULL,
    owner_usr   TEXT NOT NULL DEFAULT '',
    blob_id     TEXT NOT NULL DEFAULT '',  -- v3 非空，关联 fact_blobs(blob_id)
    data        TEXT NOT NULL DEFAULT '',  -- 仅历史 v2 兼容；v3 写 ''
    PRIMARY KEY(context_id, sequence)
);

-- 4. 导航投影程序事实表（新增 blob_id 复用同一 fact_blobs）
-- function_program_facts 新增列：
--   blob_id     TEXT NOT NULL DEFAULT ''  -- v3 非空，data 写 ''；v2 旧行读 data
```

#### 局部自包含规范化 Blob 机制
- 导入阶段从 TU 流读取一条事实并结合当前 TU 字典提取该行实际引用的最小子集（`files`、`record_layouts`、`targets`），按规范化键排序重编号为局部 `0..k-1`，编码为紧凑规范 JSON 字节 `canonical_bytes`；
- 计算 `blob_id = sha256(canonical_bytes)`：
  - 若 `blob_id` 已在进程内 `known_blob_ids`（启动时可从库已有键集合按需探测或维护 `INSERT OR IGNORE`）中命中，**跳过 `zlib.compress` 与磁盘写入**；
  - 否则 `zlib.compress(canonical_bytes, level=1)` 并批量写入 `fact_blobs`。
- **精简 `compilation_facts` 索引**（6 个 → 4 个，核实全部查询路径均有覆盖）：
  1. `PRIMARY KEY(context_id, sequence)`
  2. `idx_cf_context_kind_seq ON compilation_facts(context_id, kind, sequence)`
  3. `idx_cf_context_usr_kind ON compilation_facts(context_id, owner_usr, kind, sequence)`
  4. `idx_cf_sym_kind_ctx ON compilation_facts(symbol, kind, file_path, context_id)`
  - 冷建空库时采用“先批量写入数据 → 事务内再建二级索引”，消除百万行随机 B-Tree 写放大。

### 5.3 单遍流式导入 + 原位原子真增量发布（落实评审第 3、4 点）

#### 完整流程（冷扫与增量统一路径）

1. **增量 Diff 规划**：
   - 从主库 `compilation_instances` 读出已有实例集合 `{context_id: (source, artifact_sha, manifest)}`；
   - 对比本轮 `jobs` & `packages`，精准划分为三类：
     - `removed_contexts`：旧库有、本轮已移除或命令改变的旧实例；
     - `changed_contexts`：新增或 `artifact_sha` 变化的实例；
     - `unchanged_contexts`：本轮仍入选且 `artifact_sha` 完全未变的实例（**不重读其 `.jsonl.gz`、不重写其 `compilation_facts` 行！**）。
2. **未变化实例的 `compile_commands.json` 收据同步（落实评审第 4 点）**：
   - 现状 [build_context.py](../../zscope/retrieval/build_context.py#L175-L177) 的 `context_input_status()` 会核对每个实例清单中的 `compilation_database.sha256`（即整份 `compile_commands.json` 的哈希）。当用户新增/删除 1 个 TU 时，整份文件哈希必然变化。
   - **修复设计**：对所有仍入选、命令与依赖均未变的 `unchanged_contexts`，若本轮 `self.command_file_hash` 或已验证的 `search_directories` / `search_excludes` 收据与旧清单不同，则在发布事务中仅执行轻量 **`UPDATE compilation_instances SET manifest = ? WHERE context_id = ?`** 更新其 `compilation_database.sha256` 等收据字段，**100% 复用其已有 `compilation_facts` 与 `fact_blobs`**！
   - 验收必须包含专项用例：**“向 `compile_commands.json` 新增 1 个 TU 并重跑增量索引后，旧 TU 的 `compilation_facts` 零重写，且 `context_input_status()` 返回 `current`、可正常查询”**。
3. **计算受影响投影文件 `dirty_files`**：
   - 维护确定性投影归属表 `metadata["clang_projection_map"]`（`file -> context_id`）；
   - `dirty_files` 包含：① 由 `changed_contexts ∪ removed_contexts` 负责投影的源码与头文件；② 投影归属 `projection[file]` 发生切换的文件（只需额外流式读新归属者 `.jsonl.gz` 做投影，不重写其 `compilation_facts`）；③ 若某函数定义（`usr -> (file, signature)`）发生增删改，按持久化 `function_definitions_by_usr` 映射增量刷新受影响的 `call_edges` 目标列。
4. **单遍流式构建内存批次（彻底删除 25 GB TEMP 表 `native_facts` 与 Pass 2 二遍读）**：
   - 仅遍历 `changed_contexts ∪ projection_rebind_contexts`，每 TU 单遍流式解压 `.jsonl.gz`，同时产出：① 新 `fact_blobs`、`compilation_instances`、`compilation_facts`（仅 `changed_contexts`）；② 属于 `dirty_files` 的 `base` / `refs` / `program_facts` 批次。
5. **独立的并行最终提交前校验（落实评审第 3 点）**：
   - **严禁复用抽取阶段的 `InputValidator`**（防止抽取/导入期间文件并发修改被旧缓存掩盖）！
   - 必须新建独立的 **`final_validator = InputValidator(self.validation_excludes)`**，在事务提交前执行最终复核：
     - 先在内存中收集所有活跃包（`packages.values()`）去重后的**唯一依赖文件路径集合**（FFmpeg 仅 ~3,087 个唯一文件）、**唯一搜索根目录集合**（仅 6 个目录）以及 `compile_commands.json`；
     - 用有界线程池（如 `min(cpu_count, 8)`）驱动该**全新** `final_validator` 并行计算全部唯一文件哈希与唯一搜索目录快照（FFmpeg 实测 3,087 个唯一文件并行哈希 **< 0.5s**），并校验全部活跃包的 `include_probes_current` 与 `compile_preparation.validate()`；
     - 任一校验失败立即中止发布、回滚事务，确保绝不发布半新半旧事实。
6. **单事务原位原子提交（彻底移除整库 `backup` 与 `publish_staged_database`）**：
   - 在主库单个 `BEGIN IMMEDIATE ... COMMIT` 事务内完成：
     1. 删 `removed_contexts ∪ changed_contexts` 的 `compilation_facts` 与 `compilation_instances`；
     2. 轻量 `UPDATE` 需刷新 `compilation_database.sha256` 收据的 `unchanged_contexts`；
     3. 批量写入新 `fact_blobs`（`INSERT OR IGNORE`）、新 `compilation_instances`、`compilation_facts`；
     4. 仅替换 `dirty_files` 对应的导航与派生表行（含 `function_program_facts` 写 `blob_id`）；
     5. 更新 `metadata` 后 `COMMIT`；任何异常自动 `ROLLBACK`，保留上一完整代次。
   - **孤立 `fact_blobs` 延迟 GC**：仅当累计变更/删除实例比例超阈值（如 >10%）或显式清理时执行 `DELETE FROM fact_blobs WHERE NOT EXISTS (...)`，日常微改零全表扫描。

### 5.4 下游读取透明水合与 `native_current()` 正文完整性校验（落实评审第 5 点）

1. **`KnowledgeDB.get_compilation_facts()` 与 `get_function_program_facts()`**：
   - 通过 `LEFT JOIN fact_blobs` 读取 `payload`，解压并经统一 `hydrate_v3_fact()` 还原为与 v2 **字段完全一致**的 dict（同时校验 `sha256(decompressed_bytes) == blob_id`，发现损坏直接抛出异常而不静默返回脏数据）；
   - 30+ 处下游消费者（`lifecycle_paths.py`、`protocol_ownership_logic.py`、`native_memory.py`、`async_paths.py`、`retained_slots.py`、`flow_query.py`、`primitive_discovery.py`、`compiler_fingerprint.py` 等）**零修改**。
2. **`_JobRuntimeOutputs.native_current()` 正文完整性校验（[code_index.py](../../zscope/retrieval/code_index.py#L5359-L5371)）**：
   - **评审要求**：不能只重算 `blob_id` 清单而忽略正文可能损坏。
   - **方案**：新增 `KnowledgeDB.verify_and_digest_compilation_facts(context_id, verified_blobs=...)`：
     - 查出该实例有序的 `(sequence, kind, file_path, symbol, owner_usr, blob_id)`；
     - 对本轮 `native_current()` 调用中**尚未核验的唯一 `blob_id`**，从 `fact_blobs` 读取 `payload`，解压并核对 **`sha256(decompressed_bytes) == blob_id`**（通过单次 `native_current()` 作用域内的局部 `verified_blobs: set[str]` 避免把同一头文件 blob 重复解压 1,906 次，且**不跨次缓存**，每次 `native_current()` 都真实重验正文！）；
     - 任意 blob 缺失或正文校验不匹配即返回校验失败（`False`）；全部通过后再对有序 `(sequence, kind, file_path, symbol, owner_usr, blob_id)` 计算确定性摘要。
     - 相比原实现（反序列化全 TU 百万行 Python dict + `digest_json`），既**完整保留正文防损坏/防篡改证明**，又消除了 Python dict 构造与 1,906 倍跨 TU 重复计算。
3. **`incremental_replay.py` 适配**：
   - `dump_facts()` 统一经水合接口还原 `compilation_facts` 与 `function_program_facts`，屏蔽内部 `fact_blobs` 存储细节，确保 `index-audit --replay-fixture` 严格对比逻辑事实等价性。

---

## 6. Phase 3 详细设计：SVF 百万行内存治理、惰性构建与调度重构（P0-4 / P1-5 / P2-3）

### 6.1 重校内存预算模型 + 基于 `.bc` 字节预算的自适应聚类（P0-4，落实评审验收要求）

- **现状与实测**：
  - 15.0 MB（200 TU）合并 `.bc` 实测 `wpa -ander` 峰值 **7,741 MB**（**`516 MB / MB .bc`**），`saber -leak` 在 **8,195 MB** 触顶被 SIGKILL；默认 `25 × bc_MB` 预检低估 **20.6×**，且 `saber` 无预检。
- **方案设计**：
  1. **分工具内存预算因子（实测起步值，保留环境变量可调）**：
     - `Z_SCOPE_SVF_WPA_MEMORY_FACTOR`（默认 **`450.0`** MB / MB `.bc`，`<=0` 关闭）；
     - `Z_SCOPE_SVF_SABER_MEMORY_FACTOR`（默认 **`550.0`** MB / MB `.bc`），为 `saber` 组接入与 `wpa` 一致的预检，超预算记 `skipped_memory_budget` 并维持降级语义，不再空跑 50–120s 等 SIGKILL。
  2. **按 `.bc` 字节预算动态控制聚类体积**：
     - 在 `EntryBitcodeSelector.cluster_entries()` 与 `_build_saber_merge_groups()` 中，在既有 `max_selected_tus` 之外引入合并字节预算：
       $$\text{max\_cluster\_bc\_mb} = \max\left(2.0,\ \frac{\text{heap\_limit\_mb} \times 0.75}{\text{memory\_factor}}\right)$$
     - 明确把 `8 GiB` 下约 **~10–12 MB** 作为**初始启发式上限**，**不假定对所有入口安全**；实施阶段在 FFmpeg 全仓入口集上实测各组真实峰值 RSS 与跳组率后再微调默认安全系数。
     - 当单入口集合超出预算且 `fallback=full` 同样超出预算时，不再盲目链接 135 MB 全量 `.bc`，改为按入口子集分簇或显式记录 `skipped_memory_budget`。

### 6.2 大规模项目默认按需启用 `lazy_bitcode` + 缺符号覆盖审计（P1-5）

- **方案设计**：
  1. 当 `indexing.svf.scope in {"auto", "entry"}`、存在明确入口集合且 `compile_commands` TU 数 `> 300`（`Z_SCOPE_SVF_LAZY_BITCODE` 未显式设 `0`）时，自动先通过 `plan_required_sources()` 基于 KnowledgeDB 调用图规划所需 TU，仅编译计划内 `.bc`；规划失败、空计划或 `scope=full` 回退全量编译。
  2. **补齐惰性编译后的缺失项目符号覆盖审计（落实评审意见）**：
     - 现有 [bitcode_scope.py](../../zscope/retrieval/bitcode_scope.py#L1135) 的符号闭包仅能在已编译 `.bc` 集合内补链；惰性编译只编调用图可达 TU 时，通过函数指针/间接调用引用的项目符号可能尚未编译。
     - 改进：在惰性编译完成首轮符号闭包后，统计仍处于 `undefined` 且在 KnowledgeDB `functions` / `global_variables` 中存在项目定义的**缺失项目符号清单**（写入 `bitcode_manifest.json` 审计字段），并支持**有界一轮按需补编**（在不超过当前聚类字节预算前提下，从 KnowledgeDB 映射缺失符号所属源文件补编对应 `.bc` 再补链），剩余无法闭合的符号显式记入覆盖报告。

### 6.3 `saber` 3 遍并发调度与多库重复强符号处理（P0-4 / P1-5 / P2-3）

1. **统一内存准入池并发调度 `wpa` 与 `saber` 3 个 checker**：
   - 保持 SVF 3.x 安全约束（不合并单进程 `-leak -dfree -fileck`，避免已知漏报）；
   - 将 `(group, wpa)`、`(group, saber:leak)`、`(group, saber:dfree)`、`(group, saber:fileck)` 纳入受同一 `admitted_workers(..., heap_limit_mb)` 控制的统一调度池，在多核大内存机上可并行跑 3 个 checker 并流水线衔接 `wpa` 与 `saber`，同时保持 `svf_run_report.json` 与 `svf_tool_status:*` 聚合契约不变。
2. **多库重复强符号可操作诊断与 `build_llvm` 末尾去重校验（P1-5 / P2-3）**：
   - 严守不构造跨最终目标虚假链接的红线；发生强外部符号重复时，在错误摘要中直接给出冲突符号、提供方 TU 路径及最小 `exclusive_pools` / `zscope-link-record` 配置建议；
   - `BitcodeBuilder.build()` 末尾（[build_llvm.py](../../zscope/retrieval/build_llvm.py#L563-L575)）改为使用全新并行 `InputValidator` 校验去重后的唯一依赖文件（复核并发修改，同时不再重复读盘/哈希 1,906 个 `tu-checkpoints/*.json`）。

---

## 7. 不变量检查表

1. **BuildContext 与多宏变体隔离**：`fact_blobs` 与所有字典表按**完整规范化语义内容**去重；不同宏/ABI/结构体布局必产生不同 `blob_id`，绝不串线。
2. **否定性 include 探针与预处理等价性**：Bitcode 不得在 `-O0`/`-include stddef.h` 改写预处理分支时盲目复用 Clang 收据；保留对 `#define ALIAS __has_include` 的完整敏感性；证据不足必保守重编。
3. **跨后端 `command_id` 一致性**：拆分 `ENVIRONMENT_KEYS` 后，`BuildContext.command_id` 与 `BitcodeBuilder.group_tu_identities()` 必须产出完全一致的 `command_id`。
4. **独立提交前复核与原子回滚**：每次发布提交前必新建全新（并行去重）`InputValidator` 复核并发修改；任意异常在 `BEGIN IMMEDIATE` 内完整 `ROLLBACK`。
5. **v2↔v3 跨协议逐条等价 + 增量↔冷建等价**：双维度验证，既防压缩丢字段，也防增量漏更新（含 `compile_commands.json` 增删 TU 后旧实例收据刷新）。
6. **正文完整性不可降级**：`native_current()` 与读取水合均核对 `fact_blobs` 解压正文与 `blob_id` 一致性，能检出 ID 未变但正文损坏。
7. **SVF 覆盖透明性**：验收同时报告每组峰值 RSS、成功/跳过入口与惰性编译后仍缺失的项目符号，超预算组维持 `skipped_memory_budget` 降级语义。

---

## 8. 分阶段测试与实测验收矩阵

### 8.1 定向自动化回归（均在 WSL Linux 虚拟环境执行）

- **Phase 1 定向回归**：
  - `python -m pytest -q tests/test_clang_batch.py tests/test_clang_batch_arguments.py tests/test_clang_identity_validation.py tests/test_job_runtime_footprint_r34.py tests/test_svf_cache.py tests/test_bitcode_scope.py tests/test_knowledge_db_ir_and_config.py tests/test_indexing_performance_audit.py`
  - 新增正反例：
    1. LLVM 18 资源头 `<stdint.h>`/`<limits.h>` 正向 `__has_include_next` 在目标位于 `-MD` 时复用 `.bc`；项目头含 `__has_include` 或宏别名 `#define EXACT_HAS_INCLUDE __has_include` 时保守不复用；`-O2 -> -O0` 改写预处理条件时不误复用 Clang probe 收据；
    2. `llvm-nm` 单遍解析在弱未定义 (`w`/`v`)、弱定义 (`W`/`V`)、局部 (`t`/`d`)、common (`C`)、强外部 (`T`/`D`/`B`/`R`/`S`/`G`) 符号上与旧三遍 100% 一致，并在 FFmpeg 1,906 `.bc` 全量零差异；
    3. 切换 `LLVM_COMPILER`/`LLVM_CC_NAME`/`SVF_EXTAPI` 不失效 Clang 缓存，且 `BuildContext.command_id == BitcodeBuilder.command_id`；
    4. `frontend: auto` 下仓库未编译文件不拉起 `clangd`，失败 TU 与 `-include-pch` TU 仍正常回退；
    5. 已有 DB 重开 `KnowledgeDB` 时 `macro_definitions` 零 `UPDATE`。
- **Phase 2 定向回归**（需重建 `zscope-clang-indexer`）：
  - `python -m pytest -q tests/test_clang_batch.py tests/test_build_context.py tests/test_instance_analysis.py tests/test_instance_symbol_native.py tests/test_candidate_build_identity.py tests/test_incremental_replay.py tests/test_lifecycle_obligations.py tests/test_raii_lifecycle.py tests/test_handle_protocols.py tests/test_retained_slot_teardown.py tests/test_linked_lifecycle_paths.py`
  - **跨协议等价门禁**：同一夹具分别产出 v2 基线与 v3 解压水合结果，断言逐条、逐字段相等（覆盖 `expression`/`base_expression`/`identity_complete`/`record_layouts`）；
  - **增量等价门禁**：`zscope-index-audit --replay-fixture --work-directory <新目录> --clang-indexer <新工具>` 通过（`equal=true`, `difference_count=0`）；
  - 新增正反例：
    1. **新增/删除 1 个 TU 修改 `compile_commands.json` 后**：旧 1,905 TU 事实零重写且 `context_input_status() == "current"`、可正常查询；
    2. **抽取后、发布前并发修改某头文件**：独立 `final_validator` 准确拦截并中止提交；
    3. **`fact_blobs` 正文篡改反例**：`blob_id` 未变但改写 `payload` 字节时，`native_current()` 与读取接口均准确检出失败；
    4. 同宏共享 `blob_id`（物理只存 1 份）vs 异宏产生不同 `blob_id`（BuildContext 严格隔离）。
- **Phase 3 定向回归**：
  - `python -m pytest -q tests/test_svf_memory_budget.py tests/test_svf_saber_parallel.py tests/test_svf_build_identity.py tests/test_build_llvm_lazy_plan.py tests/test_bitcode_scope.py`
  - 新增正反例：`saber` 超预算预检与降级、按 `.bc` 字节预算分簇上限、3 checker 并发等价性、惰性编译缺失项目符号审计与有界补编。

### 8.2 FFmpeg 7.1.1（1,906 TU）分阶段实测验收

在 WSL `~/zscope-perf-bench/ffmpeg` 上按阶段递进实测并存档 JSON 报告：
- **Phase 1 验收**：① Clang 抽取冷扫（分别报默认 `w=4` 与调优 `w=8`）；② 跨环境变量零改动热扫；③ Bitcode 冷编与零改动复用率；④ 1,906 `.bc` 单遍并行 `llvm-nm` 耗时与三集合零差异核对。
- **Phase 2 验收**：① 先在代表性中型 TU 子集（如 200–300 TU）实测 `.jsonl.gz` + `fact_blobs` + `compilation_facts` + `function_program_facts` 投影表 + 索引 + WAL 的合计峰值磁盘，再全量跑通 1,906 TU Clang 冷建；② 零改动热扫、改 1 个 `.c`（`libavutil/eval.c`）、改 106-TU 头文件（`libavformat/mux.h`）、以及向 `compile_commands.json` 增删 1 个 TU 的完整端到端增量耗时与结果核验。
- **Phase 3 验收**：在 1,906 TU 上跑通完整 `unified`（Clang + `EntryDiscovery` + `Bitcode` + `SVF`）冷扫与增量扫，分项输出 Clang 耗时、SVF 耗时、每聚类 `.bc` 大小与实测峰值 RSS、成功/跳过入口清单，以及惰性编译后的缺失项目符号覆盖统计。
