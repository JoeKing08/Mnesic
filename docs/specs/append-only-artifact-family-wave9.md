# WAVE-9 设计稿 v0.2：永增长工件的管道一等公民语义——artifact-shape 家族统一判决
> **档案性质声明（capstone 蜕变分类）**：本文是**设计史档案**——它记录的是先于代码的设计/攻防过程，不是对现行系统行为的声明。历史记录永远不被改写（改写历史本身就是谎言）；要查系统现在实际如何行为，看对应的实现总结文档与 probe 套件。本文不受 spec-probe-lint 新鲜度规则约束——档案不会过期，正如历史不会过期。


> 状态：v0.2 修订（小C攻防已合入：四分法+lint行为锁+判词润色）。**本文档先于代码。**

## §0 家族病史（三案同源，实证在案）

同一根因三次发作，每次都是各打补丁：
1. **rewrap 流不可行**（wave-8 实现期）：append-only .jsonl 流水远不完结——水线前进但字节永不物化进 rep-inbox。补丁：不可变 seq 工件序列。
2. **history shard 追发 stall**（wave-8 P-W1′ 调查）：增量字节到达但 receiver 跨周期重建失忆，水线永卡首笔。补丁：ledger 水线播种+stat 实证+迁移三态。
3. **presence 流能跑的唯一原因**：时钟分段封口轮换——唯一被设计过的永增长工件形状。

家族判词（小C润色定稿）：**永增长工件在管道里是二等公民；凡未显式设计封口/分段/续接语义的 append-only 工件，皆在暗中依赖运气——而运气从不报错。** 这个家族的统一症状不是坏，是静默——三案（rewrap永不完结/stall永恒循环/未分类静默不携带）全是零报错面故障。wave-9 的纲领级产出：**工件形状的显式性=故障的有声性**，lint 强制只是它的推论。

## §1 问题陈述

管道传输语义以"完工文件"为基本单位（物化进 inbox 即完工）。**四分法（小C裁定，枚举闭合）**：`{immutable, append-with-continuation, segmented, never-replicated}`——第四桶 never-replicated 显式命名：rep-waterline-ledger/rep-activation-state/rep-inbox/rep-quarantine 是 receiver 本地传输状态（被复制=传输状态污染证据本身，水线 ledger riding 管道=自指悖论），trusted-device-keys.json 是 operator 仪式配置不流动，state.sqlite/lineage.json 是引擎私有/非权威派生。rewrap 序列不是新形状——它是 immutable 的序列组合。工件与此语义的关系：
- **born-sealed 不可变工件**（cert/wrap/seq 广播）：天然一等公民，无需任何额外语义。
- **分段封口流**（presence）：靠时钟轮换把无限流切成有限完工文件——一等公民但付出轮换机制成本。
- **裸永增长工件**（history/journal shard）：永远不完工，靠"水线续接+pinned range 消费"机制特殊供养——每次新需求都要重新发现它们不是完工文件。

第三类的特殊性是事故温床：stall 洞的直接根因不是 receiver 逻辑错，而是"永增长工件需要跨周期续接语义"这个事实**从未写进任何纲领**——每个实现者凭直觉 reinvent， reinvent 错就静默死。

## §2 候选判决形状

**候选甲（明文承认+机制归拢）**：在 replication 纲领层明文工件三分法，裸永增长类赋予一等公民地位并归拢所有续接语义到单一机制点：
- 水线播种（已落地）写进 spec 而非仅实现注释
- 完工语义不适用于此类——消费语义永远是 pinned-range（已事实如此）
- 任何新的 append-only 工件类型入 pipe 前必须显式选择形状（不可变序列/分段封口/裸增长+续接），lint 级强制

**候选乙（消灭第三类）**：强制所有永增长工件走分段封口轮换（presence 形状）——history/journal 加分段轮换机制。统一只剩两类，消灭特例。成本：rotation 机制侵入 txn-engine 的 append 路径，segment 边界与 txn 边界不对齐时消费逻辑复杂化。

**候选丙（消灭永增长本身）**：txn 不再 append 共享 shard，每笔 txn 自含全部字节为不可变完工工件（类似 rewrap 的不可变序列判决推广到全部）。成本：放弃 shard 合并/压缩经济学，存储与传输膨胀；fsck/closure 语义重写面巨大。

## §3 小B倾向

甲。理由：乙丙都是"消灭特殊情况"思维，但 shard 合并是存储经济学的设计不是事故；甲把 already-true 的事实（pinned-range 消费+水线续接）从隐性升级为纲领显性，lint 强制新工件显式选形状——以后没有任何人会再靠运气写 append-only 工件。

## §4 probe 义务（签署后）

- P-SHAPE1：分段封口流（presence）在 stall 修复后仍正确（回归即覆盖，明文记账）
- P-SHAPE2：lint 实证——新增未分类 append-only 工件被 lint 拒绝

## §5 落地状态（v0.2 实施）

lint 强制点（小C实证裁定）：不是编译期正则（producer散落静态扫不动），是两处 runtime-baked 锁——
1. scanArtifacts 遇未分类工件 stderr 大字警告（C4-1 reserved-prefix 判例推广全类，非新机制）——已落地，never-replicated 桶显式排除state.sqlite/lineage.json防狼来了。
2. P-FAM1/P-FAM2 行为锁探针已绿（警告面触发+不携带/设计桶不误报）。

续接语义归拢：stall修复的水线播种语义为**家族通用合约**——journal shard同享，未来append-only新成员自动继承。
