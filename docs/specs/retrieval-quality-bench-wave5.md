# retrieval quality bench 设计稿（wave-5 v0.2 攻防修稿）
> **档案性质声明（capstone 蜕变分类）**：本文是**设计史档案**——它记录的是先于代码的设计/攻防过程，不是对现行系统行为的声明。历史记录永远不被改写（改写历史本身就是谎言）；要查系统现在实际如何行为，看对应的实现总结文档与 probe 套件。本文不受 spec-probe-lint 新鲜度规则约束——档案不会过期，正如历史不会过期。


> 立项：wave-4 压缩 bench 签署时小C 裁定'plumbing bench vs quality bench 分层是正确
> 架构'——plumbing 测机制不变量（零失明/零泄漏），quality 测**用户可感知结果**。
> v3 bench 已存在且出基线，但它测的是 ranking 算法本身的精度——本稿回答的问题
> 不同：**memory 系统的检索质量声明应该长什么样、怎么测、怎么防伪**。

## 1. 问题陈述：质量断言的三个受骗面

**① 指标受骗**：recall@5 是语料函数不是机制性质（小C 压缩 bench 纪律同款——
0.875 在固定语料下是回归断言，跨语料无意义）。质量 bench 的指标必须
**度量机制不度量语料**——否则 bench 分高=语料简单，自欺欺人。

**② 维度遗漏**：v3 测 ranking 精度（gold 在不在前5），但用户可感知质量还有
三个 v3 不测的维度——(a)**注入有效性**：进了 top5 不等于进了 prompt（token
预算截断/去重坍缩/格式劣化）；(b)**信任分层正确性**：owner_self 与人肉
attested 的记忆应优先于 device_verified——检索若信任盲，sybil 噪音与
honest 记忆同权=质量失明；(c)**时间衰败正确性**：被 supersede/遗忘的记忆
应在检索中退场——僵尸记忆进 prompt 是质量事故不是精度问题。

**③ 一次性测量病**：单点测量无趋势——质量 bench 的价值在**纵向回归**，
分数绝对值意义有限，边际变化才是报警信号。

## 2. 设计裁定

### 2.1 三层 bench 分层架构（明文化现有事实+补缺）

| 层 | 测什么 | 性质 | 现状 |
|---|---|---|---|
| plumbing | 机制不变量（零失明/零泄漏/append-only） | 精确断言 pass/fail | ✅已有 |
| ranking 精度 | gold 排名位置（v3 四指标） | 固定语料回归 | ✅已有 |
| **quality**（本稿） | 端到端注入有效性+信任分层+衰败正确性 | **属性断言**非分数 | 缺 |

quality 层的断言是**属性**不是分数：'trust-blind 检索下 sybil 记忆不得
排在人肉 attested 记忆前'是 pass/fail 属性，不产生 0.x 数字——分数是
ranking 层的事，quality 层防止把 ranking 分误读为系统质量。

### 2.2 三组属性探针（质量断言本体）

**A. 注入有效性（end-to-end injection fidelity）**：
top-k 检索结果经 passive-injection 管道后的存活率断言——(a)token 预算内
gold 记忆必须出现在注入文本中（不是"排进了top5"是**真的进了prompt**）；
(b)预算超限时截断顺序必须服从 ranking 顺序（尾部先砍）；(c)redaction
作用于注入文本不作用于检索排名（隐私在注入层 enforcement——已有教义，
此处补测量）。

**B. 信任分层（trust-stratified ranking）——前置交互模型裁定（v0.2 小C HIGH-2）**：

'跨 tier 词面优势不得翻转分层'全称版本**删除**——作为绝对属性它导致相关性
死亡（owner_self'我爱喝美式'永远压 device_verified'花生过敏致命'只要查询
是过敏——这不是安全是荒谬）。交互模型明文裁定：

*B-裁定：ceiling-modulation 语义，非严格分层排序*。tier ceiling 是分数上限
调制（与现状 applyTrustCeiling 同向）——允许高 relevance 低 tier 压过低
relevance 高 tier（相关性不死）；攻击者堆词的防御在 ceiling 模型下依然
成立：ceiling 压的是攻击者的 **score 放大能力**不是排序本身——sybil 词频
堆得再高，分数被封顶在 ceiling 之下，堆词边际收益归零=攻击经济性死亡。

派生属性断言（两条真属性）：
(a)quarantine/revoked_untrusted 内容**永不进注入**（即使词面完全匹配——
失明是硬属性不是调制）；
(b)**同 relevance 类内** tier 定序：词面特征构造相同的两份记忆（仅 tier
不同）排序必须 tier 高者在前——攻击者与 honest 内容同词面时，ceiling
差决定胜负。

**C. 衰败正确性（decay correctness）——前置语义裁定节（v0.2 小C HIGH-1）**：

断言不得从实现现状抄写（'按机制实际裁定'括号已删除——断言外包给被测对象
是测试背叛的构造方法，教义原话在此 bite 自己）。先教义裁定 time-aware
检索语义，断言由此派生：

*C-裁定1 supersede 的检索语义*：v2 supersede v1 后——(a)**当下时查询**
（无时间修饰的默认形态）v1 完全退场：注入层零出现，ranking 层不记分；
(b)**过去时查询**（'上周我以为X'/'之前决定的Y'类——时间是一等公民的
纲领条款在此操作化）v1 **必须可见且标注已被 supersede**：历史真相不可
因当下修订而改写，用户问'我过去以为的是什么'时回答'现在的真相'=撒谎。
可见性形状=v1 以'superseded at T by v2'标注注入，排序降权但不灭失；
(c)判定过去时查询的实现责任在查询解析层——bench 用显式标记的 probe
查询不测解析器本身（解析质量是 ranking 层的事）。

*C-裁定2 tombstone 的检索语义*：遗忘记忆**一切时态下**永不出现——erasure
是毁灭权不是降权，过去时查询也不得复活被毁灭者（毁灭语义的时间闭合：
human 的毁灭授权覆盖历史全部——否则 erasure 只是降权换名）。

*C-裁定3 压缩的检索语义*：压缩后原文退出注入面、**摘要必须在**——与
plumbing 零失明互补：plumbing 测'能查到'，quality 测'注入的是摘要不是
空气'。摘要质量本身（LLM 生成内容的语义保真）不可单测=诚实边界申报。

派生断言：当下时 supersede 退场/过去时 supersede 可见带标注/tombstone
全时态灭失/压缩摘要存活——四断言均为 pass/fail 属性。

### 2.3 与 compression-quality 交互的归并

wave-5 已落地的 compression-quality-bench（recall@5 压缩前后对比）并入
本框架 C 组——它测的正是衰败正确性的压缩维度。归并不重复建设。

## 3. 自咬三处

① **属性断言会不会太弱**——pass/fail 无灰度，回归灵敏度低？答：属性是
门禁，v3 分数是灰度趋势——两层分工，灵敏度需求由 ranking 层承担。
② **信任分层是不是设计未定先测**——v0.2 后语义裁定先行（B/C 各带裁定节），
bench 红=实现 gap 非断言 gap。原论证保留但前提修正：'先红有价值'仅在
断言本身正确时成立——小C 指出不修 HIGH 则红了也不知道是实现对还是断言对。
③ **注入有效性端到端造价高**——passive-injection 管道在测试环境
无宿主。答：注入管道的**文本组装层**可单测（宿主无关部分），宿主
特异的实际注入不可单测=诚实边界申报（与 backfill e2e 同款边界）。

## 4. 实施分解

- R1: 注入有效性探针组（文本组装层端到端）
- R2: 信任分层探针组（含跨 tier 词面优势不得翻转攻击探针）
- R3: 衰败正确性探针组+compression-quality 归并迁移
- R4: 红了的属性=真实 gap 清单（预期会红——测量先于修复）
