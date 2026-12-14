# 项目原语资源目录与外部模型对照（2026-12-13）

在 `septag/sx`、cJSON、TLSF 和自建 `mmap` 样例上，旧目录能展示核对清单中 11 对接口的 2 对。新目录展示了全部 11 对，其中 10 对是默认主配对，`tlsf_memalign` 与 `tlsf_free` 位于 TLSF 组的展开详情。四个工程共 1,517 个完整函数实例。冷启动从 229 次模型请求降到 37 次，下降 83.8%，约为原来的六分之一。复跑命中 26 个本地缓存任务，模型请求为零。

[配对位置、每个目标的请求次数与各轮用量](2026-12-13-resource-catalog.json)可用于复算下表。JSON 只保留公开库和自建输入的接口名、相对位置及计数。

## 实测范围与口径

- 基线为本轮修改前工作区的 `zscope.interface-proposals.v33`，新实现为 `v34`。工作区基于 `45a082d2`，基线包含此前已完成的原语发现与滚动队列改动。只用该提交无法还原当时的工作区。
- 在 WSL Linux、Python 3.13.15、Clang 18.1.3 下，用同一实际构建的 Clang 索引器、batch 前端、相同编译命令和工程目录运行。四个工程的构建身份、完整函数列表、各函数源码摘要与 native 事实摘要在对照前后逐项相同。跳过的函数实例和阻塞性覆盖缺口均为零。
- 使用 `deepseek-v4.1-flash`，并发上限为 5，温度为 0。模型只接收公开库和自建样例的发现上下文。没有手工种子。时间取 `discover_project_primitives` 调用的墙钟时间，不含创建索引对象、下载及编译。每项只测一轮冷启动和一次直接复跑，网络和模型响应会波动。
- 冷启动指本地提案缓存零命中。请求计数按实际调用模型客户端的 `chat_completion` 统计，包含模型复核、格式修复和重试。客户端内部网络重传未另外计数。Token 使用服务端返回的 `usage`，所有记录的 `estimated` 均为 `false`。用量与计费受服务商缓存和费率影响，未折算货币金额。
- 核对的是用户能在资源目录看到的配对。旧版已单独调查过 cJSON、TLSF 的一些端点，单函数入选不等于目录已经展示了它和对应归还接口的关系。推荐配对不提供执行权限。

## 模型开销与人工工作量

以下各列按「旧版 → 新版」列出。一个任务可能需要多次请求。

| 工程 | 函数实例 | 本地任务 | 模型请求 | 总 Token | 冷启动秒 | 可选线索 | 新版复跑命中 / 秒 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `mmap` 样例 | 11 | 0 → 1 | 0 → 1 | 0 → 896 | 3.16 → 4.61 | 2 → 1 | 1 / 0.96 |
| `septag/sx` | 1,330 | 98 → 23 | 209 → 34 | 1,167,600 → 159,505 | 395.44 → 62.80 | 272 → 62 | 23 / 11.93 |
| cJSON | 112 | 3 → 1 | 5 → 1 | 24,162 → 729 | 59.74 → 3.45 | 12 → 4 | 1 / 1.67 |
| TLSF | 64 | 10 → 1 | 15 → 1 | 60,932 → 2,132 | 28.22 → 3.91 | 25 → 8 | 1 / 1.32 |
| 合计 | 1,517 | 111 → 26 | 229 → 37 | 1,252,694 → 163,262 | 486.56 → 74.77 | 311 → 75 | 26 / 15.88 |

- 新版的 37 次请求含 13 次资源组请求和 24 次单函数请求及复核。TLSF 有两个候选组，`tlsf_destroy` 没有可引用的回收语句，创建与销毁只作线索。因此只有内存块分配组实际调用了模型。
- 输入 Token 从 953,765 降至 131,341，输出从 298,929 降至 31,921。总用量下降 87.0%。服务商缓存命中的输入分别为 484,992 和 96,000，已计入上述输入。请求量未达到十倍降幅。
- `sx` 的 16 个对照函数涵盖拷贝、格式化、字符串操作、堆和队列操作以及只读查询。旧版单独请求其中 14 个目标，共 30 次。新版对这 16 个目标的单独请求为零。查询仍可在相关资源组展开查看。此项只衡量 JSON 中列出的目标，不把所有余下请求都算作必要请求。
- `sx` 可选清单中按头文件、行号和 USR 统计的额外重复条目从 97 降至 0。`sx__malloc` 和 `sx__free` 各有 15 个工程实例。各自的等价实现折叠展示，详情保留构建身份。
- 两版均无必须人工裁决的争议，不能据此估算节省的人工小时。两版在样例中都核验了两项独立接口，在 `sx` 中都推导出两个包装接口，其他工程未获得自动契约。旧版有 12 项提案未通过完整格式或事实校验，新版本轮为 0。复跑已核验组和推荐组与冷启动逐项一致。
- 整个开发过程另含连通性测试、三轮中间版本的冷跑和缓存重试。一次中间版本把提示词里的 `parameter` 当成了参数名，两个单函数提案在复跑时多发了 4 次请求。改为列举可选参数并重新核验后，最终版本未复现。所有阶段合计 388 次客户端请求，1,999,961 个 Token，包含上表基线和最终对照。

## 接口与配对核对

「调用者」是直接调用任一端的独立函数，计入通过宏及透明包装进入的消费者，去掉包装本身的转发。「成对」还要求能沿同一函数的值传递把取得的对象与归还实参对应起来，存在池参数或成员接收对象时还要核对所属对象。统计不代表运行时频率。整池重置没有单个归还对象。

| 工程 | 核对的接口关系 | 调用者 / 成对 / 文件 | 核对依据 |
| --- | --- | ---: | --- |
| 样例 | `XXALLOC ↔ XXFREE` | 2 / 2 / 1 | 两端操作 `store.head`，`useA`、`useB` 都传回同一对象。`OtherFree` 使用另一池 |
| 样例 | `PoolAcquire ↔ obj_put` | 1 / 1 / 1 | 显式池参数与空闲链表。原有核验通过 |
| sx | `sx_malloc ↔ sx_free` | 61 / 2 / 16 | 公开宏进入同一 `alloc_cb`，传入空对象申请，传入已有对象和零大小归还 |
| sx | `sx_pool_new ↔ sx_pool_del` | 8 / 0 / 2 | 读写同一页的可用对象栈。`full`、`valid_ptr` 仅查询 |
| sx | `sx_handle_new ↔ sx_handle_del` | 0 / 0 / 0 | 修改 `dense`、`sparse` 和活跃计数。`at`、`valid` 只读，`reset_pool` 为批量重置 |
| sx | `sx__linalloc_malloc → sx_linalloc_reset` | 1 / 0 / 1 | 推进和整体清零偏移 |
| sx | `sx__linalloc_growable_malloc → sx_linalloc_growable_reset` | 2 / 0 / 1 | 扩页后批量回收附加页，保留第一页 |
| sx | `XXH_malloc ↔ XXH_free` | 4 / 0 / 1 | 已核验的标准库转发 |
| cJSON | `cJSON_malloc ↔ cJSON_free` | 2 / 0 / 1 | `global_hooks` 上可更换的分配和释放回调。当前调用者只用到释放端 |
| TLSF | `tlsf_malloc ↔ tlsf_free` | 1 / 0 / 1 | 经 `block_prepare_used` 返回块，归还时标空闲、合并并插回池 |
| TLSF | `tlsf_memalign ↔ tlsf_free` | 1 / 0 / 1 | 对齐分配共享释放端，位于展开详情。`tlsf_realloc` 是同组调用者 |

在这份清单上，配对召回为 2/11 → 11/11。以每个资源组期望的首对为分母，主配对命中为 2/10 → 10/10。直接对应用户重点要求的全局池、对象池、句柄池和回调分配器全部命中。按各工程内部去重再相加，已展示关系的独立调用者从 5 增至 86，其中新目录观察到完整传递的独立函数有 6 个。旧版缺少覆盖统计，使用同一构建中对旧目录端点的精确 USR 调用回算。

新目录共 15 组、16 对，其中 2 对已核验、14 对推荐。逐对核对实现后，16 对的端点及操作类别均有对应关系。清单外的 5 对均来自 `sx`，包括 32 位和 64 位两套哈希状态创建与释放、作业线程数据创建与销毁、带记录头的堆分配与释放、字符串池的句柄取得与丢弃。最后一项受引用计数为零的条件约束。此处的 16/16 只评价本次展示的配对，不能推算整个工程的召回率，也不保证模型对所有成立条件的文字解释都准确。

`sx_handle_new/del` 在关闭测试程序的库构建中没有直接调用样例。此组有互补的表状态证据，页面明确展示缺口。`sx__calloc` 在同一回调组中仍作为可选线索。当前证据可供查阅，未将这些模型意见写入人工接口或自动契约。

## Web 页面实测

以下为 Linux Chromium 直接读取本地发现证据的截图。截图来自缓存复跑，所以「模型请求」为 0。后续补充的输出参数识别和正文引用检查也用同一批缓存离线重放，四份工程的资源统计、配对和排序均保持一致。

`sx` 的回调分配器排在对象池和已核验的哈希库包装之前。这里按静态调用覆盖排序，标记分别说明每一组的可信程度。

![sx 目录按独立调用函数数量排列的前三组](2026-12-13-resource-catalog-sx.png)

全局池的展开详情同时显示状态变化、引用行号和两个独立调用者的代码。继续向下可查看初始化和销毁接口的底层存储调用。

![全局池取得与归还接口的配对详情](2026-12-13-resource-catalog-mmap.png)

## 复测材料

- [sx 源码](https://github.com/septag/sx/tree/fff3c92f74382f570d18647655a17ecba84a62e7)的归档 SHA-256 为 `e50c66b1fab4a9f50cde14f71e2ad62f12a539e22e6db7e9f03c104f01300a28`。使用以下命令生成编译数据库并构建库，提取其中 20 个 C 翻译单元。没有补写库消费者。
- [cJSON v1.7.18](https://github.com/DaveGamble/cJSON/tree/v1.7.18) 与 [TLSF](https://github.com/mattconte/tlsf) 的两份源码和两份头文件的 SHA-256 与[上一次对照的文件清单](2026-12-12-resource-discovery.md)逐项一致。本轮保留 `cJSON.c` 和 `tlsf.c` 原文件名，在各自的独立工程内分别使用 `clang-18 -c cJSON.c` 和 `clang-18 -c tlsf.c`。每份数据库同时记录实际工程目录和输入文件。
- 自建 `unit.c` 见下方，使用 `clang-18 -c unit.c`。三个单文件工程和 `sx` 的配置文件均以各自的源码目录为根。通过 `zscope -c <配置路径> --discover-primitives` 可执行发现，用 `zscope-config review-semantics --config <配置路径> --catalog all --json` 检查结果。对照计时直接调用相同发现函数，并在客户端边界逐次记录用量。
- [资源目录测试](../../tests/test_resource_catalog.py)另覆盖两个同类型实例、C++ 接收对象、无实现声明、同名函数、宏与编译变体、跨编译单元折叠、错误证据、501 组中断恢复和历史决定。[原语工作流测试](../../tests/test_resource_discovery.py)覆盖争议与就绪。上述自动化测试使用本地固定回复，表中成本来自独立的在线运行。

```bash
CC=clang-18 CXX=clang++-18 cmake -S sx -B buildsx \
  -DSX_BUILD_TESTS=OFF -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
cmake --build buildsx
```

<details>
<summary>展开自建 mmap 样例 unit.c</summary>

本样例只用于编译并核对资源目录，映射中只初始化了一个可借出块。源码 SHA-256 为 `4e376a68c820df540fcd04e78d3b85f35732466a217d1fe1347c6c3478990f9f`。

```c
#include <sys/mman.h>
#include <stddef.h>
typedef struct Block { struct Block *next; unsigned payload[8]; } Block;
typedef struct Pool { Block *head; void *base; } Pool;
static Pool store, other;
int XXINIT(void) {
    store.base = mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (store.base == MAP_FAILED) return 0;
    store.head = store.base;
    return 1;
}
Block *XXALLOC(void) {
    Block *item = store.head;
    if(item) store.head = item->next;
    return item;
}
void XXFREE(Block *item) {
    item->next = store.head;
    store.head = item;
}
void XXDESTROY(void){munmap(store.base,4096);}
void OtherFree(Block *item){item->next=other.head;other.head=item;}
int XXAvailable(void) { return store.head != NULL; }
void useA(void){Block *blk = XXALLOC(); if(blk) XXFREE(blk);}
void useB(void){
    Block *blk = XXALLOC();
    if(blk) XXFREE(blk);
}
Block *PoolAcquire(Pool *p) {Block* b=p->head;if(b)p->head=b->next;return b;}
void obj_put(Pool *p, Block *b){b->next=p->head;p->head=b;}
void useC(Pool *p){Block *b=PoolAcquire(p); if(b)obj_put(p,b);}
```

</details>
