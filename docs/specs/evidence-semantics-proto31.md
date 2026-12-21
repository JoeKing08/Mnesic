# proto3.1 证据语义纲领：双轨分数 / activation 消费者 / 仪式证据全生命周期
> **档案性质声明（capstone 蜕变分类）**：本文是**设计史档案**——它记录的是先于代码的设计/攻防过程，不是对现行系统行为的声明。历史记录永远不被改写（改写历史本身就是谎言）；要查系统现在实际如何行为，看对应的实现总结文档与 probe 套件。本文不受 spec-probe-lint 新鲜度规则约束——档案不会过期，正如历史不会过期。


> 状态：**草案 v0（待小C攻防）**。本文三件套合并一稿因为它们同属一个主题——**证据语义**：
> 分数是什么证据、复制的字节何时算证据、仪式的承诺如何作为证据存活。
> 按小C wave 裁定：文中显式区分 **[实现设计]**（设计裁夺即可落地）与 **[章程修订提案]**
> （必须走章程变更程序，本稿只立案不裁定）。

---

## A. 双轨分数与决策阈分离 [实现设计]

### A.1 病灶史（为什么这是架构条款而不是修补）

排序语义污染阈值语义已发生两次，第三次不能再靠运气拦住：

1. **importance 乘子时代**（proto3 早期）：importance 乘进排序分，critical floor 的
   绝对阈值消费者（CRITICAL_SCORE_FLOOR 比较）被乘子数值通胀污染——已通过两阶段
   分离手术治理（importance 只影响 floor 安置不影响相对排序）。
2. **rrf 秩次刻度时代**（phase-2 翻 default，round-2 立案）：rrf 分数是秩次的函数，
   下界约 0.23 而 FLOOR_NOISE_BUDGET/minScore 的刻度是 0.05——任何 hit 数学上必然
   超过 floor，噪声预算与 minScore 门在 rrf 模式**整体死亡**，而死亡无声无息。

两次的共同结构：**排序函数输出的内部刻度被下游消费者当作绝对语义比较**。排序分
的唯一合法用途是排序；任何"过/不过"的决策都必须消费为决策设计的语义。

### A.2 条款

**条款 A-1（双轨分离）**：`rankForInput` 的返回值扩展为双轨——

```
interface ScoredMemory {
  score: RankScore;          // 排序轨：branded opaque type（条款 A-3），唯一合法用途是相对比较
  evidence: ScoreEvidence;   // 证据轨：为决策设计的校准语义
}
interface ScoreEvidence {
  query_length_class: 'single_token' | 'multi_token'; // 查询形状分档——单 token 查询的
                              // coverage 数学性通胀（任何含该 token 的记忆 coverage=1.0），
                              // 不得与多 token 查询共用阈值
  lexical_coverage: number;   // 词法覆盖率 [0,1]——注意它是 corpus 相对量（IDF 依赖 corpus
                              // 组成）与查询形状因变量，不是记忆属性
  semantic_zscore: number | null; // 语义相似度经 negative-control 分布校准的 z-score——
                              // 裸 cosine 是非零基底相对量（MiniLM 类 unrelated-pair 分布
                              // 常见 0.2-0.5），z-score 化后 0 均值 1 方差语义可解释；
                              // 无语义通道时 null。校准分布来自 bench negative control 基建。
                              // 校准产物带 model 版本戳（小C LOW-3）：negative-control 分布
                              // 是 embedding model 的函数，model 不符时 zscore 降级 null
                              // （老实退回无语义通道）——错校准比无校准毒
  trust_capped_importance: number; // 信任帽后 importance（绝对刻度 0..1000——importance
                              // 是声明值不是测量值，其语义不依赖 corpus/查询）
  floor_rider: boolean;       // 是否仅靠 critical floor 安置过线——定义即真，永不数学死亡
}
```

**诚实条款（小C HIGH-1 裁定并入）**：相关性证据**本质上没有绝对刻度，只有校准刻度**。
v0 稿的"绝对语义"措辞是犯了与病灶同族的错误——把另一组相对量宣布为绝对量。本稿
全部使用**校准语义**措辞：证据轨的每个分量必须声明其校准方式与失效边界。

**条款 A-2（消费者迁移）**：每个"过/不过"决策点消费证据轨而非排序轨——

| 决策点 | 现消费 | 迁移后消费 |
| --- | --- | --- |
| minScore 门 | 排序轨 score | 按 query_length_class 分档的校准阈值：multi_token 查询用 lexical_coverage 阈值；single_token 查询的 coverage 权重封顶（封顶值 bench 校准），semantic_zscore 独立成阈（z >= 阈值即过，与 lexical 是 **union 语义**——但仅当两轨各自校准后合法，裸 max 是噪声放大器（小C判词）） |
| CRITICAL_SCORE_FLOOR 强命中判定 | 排序轨 score | 同上校准语义 |
| FLOOR_NOISE_BUDGET 洪水防线 | 排序轨 score | `floor_rider` 布尔——定义即真，永不数学死亡 |
| bench caseA/caseB 判定 | 排序轨 hit 判定 | 不变（bench 测排序正义，排序轨本来就是对的） |

**阈值校准义务**：minScore/zscore 的具体阈值数字**不先验给定**——A.3 bench 计划中的
"证据轨阈值校准测量"是门禁项：用 negative-control 分布的 p99 作为 z 阈值下界锚，
用 dev split 的 recall-caseA tradeoff 曲线选工作点。先验数字进 codebase 即违例。

**条款 A-3（刻度执行的机制化——小C HIGH-2 裁定并入）**：注释纪律在 round-1 已被判死刑
（"是注释不是机制"），本条款 therefore 是类型层机制不是纪律：

- `score` 字段用 **object wrapper**（`interface RankScore { readonly value: number; readonly __rank_only: unique symbol }`）——
  v1 的 branded number 经小C tsc 实证脱牙：TS 关系运算符的可比较性检查只看 number
  类型兼容性，branded number 是 number 子类型，`score < 0.05` 编译**通过**——branding
  防的是赋值而第三次污染的危险动作从来不是赋值是比较，防错了方向。object wrapper
  下任何与 number 的关系比较编译期真报错（对象与 number 不可比），排序统一走
  `compareRank(a, b)` 专用函数。迁移成本是一次性改造排序内部比较点，这正是机制的
  价格——便宜的机制都不长牙齿。
- 附加 lint 守门降级为 belt-and-braces：scripts/architecture compliance 基建加一条
  扫描——retrieval 消费侧禁止对 RankScore 的 `.value` 与任何二元比较（不止字面量——
  `score.value < someVar` 同样是污染形状），误报成本接受。
- 任何新排序机制进 production 前必须更新证据轨映射（如何从新机制的输出派生
  校准语义）——这是防第三次污染的结构保证，且它是代码评审可检验的交付物不是注释。

### A.3 bench 重测计划（不可分割交付物，小C裁定并入）

语义变更无 bench 即冻结违例。重测矩阵：

1. 全 fusion 配置（max/rrf）× 全 seed × train/dev 双 split——caseA 门禁必须为 0
2. negative control 重测：证据轨下的 minScore 门在无语义通道 corpus 的截断行为
3. 新增探针：rrf 模式下 FLOOR_NOISE_BUDGET 的**活性验证**——构造全弱命中 corpus，
   断言 budget 实际触发（现行为恒不触发，round-2 实锤）
4. **证据轨阈值校准测量**（条款 A-2 门禁项）：negative-control 分布 p99 锚 z 阈值下界；
   dev split recall-caseA tradeoff 曲线选工作点；single_token 查询类的 coverage 封顶值
   校准——三项全部出数前阈值不定案。**前置披露义务**（小C LOW-4）：bench query 形状
   分布（single/multi token 占比）必须随校准报告披露——multi-token 主导的 query 集
   校准出的 single-token 封顶值合法但校准对象错误
5. test split 保持冻结——dev 半重测通过门禁后按人质协议开箱一次

### A.4 不做什么

- 不改 rrf 融合本身（phase-2 门禁已立，排序质量不是本条款对象）
- 不引入新超参（证据轨全部从既有测量派生）
- 回溯兼容：`score` 字段保留原义，下游未迁移消费者行为不变——迁移是渐进的，
  但条款 A-2 的三个决策点是首轮必须完成的

---

## B. activation 消费者 [实现设计]

### B.1 病灶（round-1 已立案，本稿是处方）

复制系统的验收终点不是字节落盘而是**字节被消费**。现状：finalized artifact 进
`rep-inbox/` 后无任何机制——复制协议的全部正确性工程产出的是永远不被激活的
完美字节。灾备副本在远端盘上完整存在但灾难发生时没有机制把它们变活。

### B.2 设计

**B-1 消费者定位**：activation 消费者是 **shell 层组件**（`src/apps/threadpass/shell/`），
不是 replication 层的一部分——replication 管字节运输，activation 管语义激活，
分层与 sync-package 批式通道的 import 层同构。

**B-2 激活语义**：inbox 中的 artifact 按类型分派——

| artifact 类别 | 激活动作 |
| --- | --- |
| memory 空间事件流分片（shards） | 走 memory-sync import 路径注入本地 bank——**但格式阻抗匹配是未验证断言**（小C MEDIUM-5）：sync-package 消费批式 package 目录布局，replication artifact 是流式 shard，两条通道是平行宇宙。实施第一步是 artifact→import format spike probe：实证兼容则直走，不兼容则 adapter shim 层先行且 shim 的语义 spec（shard→package layout 变换是否损失 pin/range 证据）必须在实现前补进本节。probe 结果未出前本行是设计意向不是设计承诺 |
| keys/wraps | 进 key-tree staging，按既有 pin/验证纪律激活 |
| 未识别类型 | 停留 inbox + operator 可见报告，**绝不静默丢弃** |

**B-3 事务性与重试语义**：单 artifact 激活是原子的——成功后 artifact 从 inbox 移入
`rep-activated/`（保留证据链，lossless 教条）；失败留 inbox 标 `activation-error`
诊断标注，不阻塞后续 artifact（乱序容忍是复制协议的一阶语义）。**幂等**：重复
激活同一 artifact 与首次激活结果一致（import 路径本身幂等，激活记录 digest
判重）。**重试是事件驱动不是轮询**（小C MEDIUM-3 裁定并入）：segment 是 range-pinned
依赖链，乱序到达时 N+1 先于 N 激活必然失败——`activation-error` 条目在**每次后续
artifact 激活成功事件后全部重试**（依赖可能刚好到达），且激活跃迁优先按 manifest
ledger 拓扑序而非到达序调度。无重试语义的设计会把运输层正确容忍的乱序在消费层
变成永久性假死。**重试预算**（小C v2 MEDIUM-3 + v3 附条件修正案）：预算只适用 **content-corrupt 型**
（digest 不符/格式畸形——确定性永久失败）：同一 artifact 连续 5 次重试失败转
`permanent-failure` 隔离态，仅 operator 显式命令可复活。**dependency-missing 型不设
上限**——它本质是瞬态（依赖总会到达），且繁忙流里 5 次激活事件来得很快，长期离线
灾备场景（inbox 大量乱序堆积）恰是误伤主场景；dependency-missing 重试零成本幂等
（失败快），不设防。报告面 error 分两态计数（retryable/permanent），毒 artifact 不得
永久占用每次激活事件的 CPU/IO。

**B-4 触发**：shell 启动时全量扫描 + 运行期 watch（fs notify 或 5s 轮询兜底——
Windows 的 fs.watch 可靠性劣化，轮询是可移植默认）。激活是后台活，永不阻塞
shell 主路径；激活失败是 operator 可见事件不是崩溃。

**B-5 验证 closure 与信任根**：激活前验证 artifact 完整性。**双链关系必须明文**
（小C MEDIUM-2 裁定并入——验错链=没验）：

```
运输链：artifact₁ → artifact₂ → ... → artifactₙ   (chain-hash 内部连续性，远端事件的到达秩序)
本地链：本地 committed 事件链                        (激活产物合并进度的记录)
验证锚：genesis 仪式确认的运输链 head digest        (一次性人肉/独立参照锚定)
```

- artifact 间验证走**运输链内部连续性**：artifact N+1 的 chain-hash 引用 artifact N——
  整条到达流自证连续，腐蚀单点即断链报警；
- genesis 仪式锚定的是**运输链 head**（B-5b 的三层仪式语义）；
- 本地 bank 链 tip 只是**合并进度记录**（哪些 artifact 已激活）——它是进度账本不是
  验证 anchor；两条链的 hash 域不同源，任何"artifact digest 对照本地链 tip"的实现
  都是 circular 或错误。
- 跨重启腐蚀检测的非循环基础：验证 anchor 在仪式记录（ committed 证据）里，被验证
  对象在运输暂存区——两者的腐蚀需要不同的攻击写权限。

**B-5b genesis/bootstrap 信任根条款**（小C HIGH-2 裁定并入——本条是 B 节成立的前提）：
灾备恢复是 activation 的 raison d'être，而灾备场景本地 bank **空或残缺**——chain tip
不存在或远落后于 artifact 流。这不是边角是主用例：日常运行 inbox 本来即时消费，
inbox 堆积恰好发生在长期离线/灾难恢复后。空链时"什么都不做自动信"**明文禁止**。
genesis 激活（本地链缺失或落后时的首批 artifact）走 **operator 仪式**——但仪式的
语义必须诚实分层（小C HIGH-1 裁定并入）：digest 是 64 hex 字符**人类不可判断**，
攻击者腐坏后的假 digest 与真 digest 在 operator 眼里不可区分——内容仪式的防伪逻辑
（operator 读得懂内容）不可移植到哈希仪式。裸 YES 的防伪价值退化为"攻击者须骗过
一个手无寸铁的在场人类"，即 consent + accountability + 非静默，**不是 verification**。
因此仪式设计三层：
(a) **独立参照优先**：仪式文本要求 operator 与第二副本比对（另一台 replica 设备/
云备份）后确认"比对一致"——有独立参照时仪式才具验证价值；
(b) **半独立参照常态化**：时间范围与条目计数是 operator 可判断的维度（"我最后用到
周三"vs 流的时间范围大幅越界即伪证）——仪式 UI 突出这两个维度，digest hex 仅作
存档展示不作判断依据；
(c) **无第二副本时降级如实标注**：仪式降级为 consent-only，激活报告永久携带
"genesis 锚定无密码学验证价值，仅防静默"标注——诚实优于安慰剂。
"人肉锚定信任根"的措辞废止：operator 锚定的是**问责与知情权**，密码学锚定只属于
独立参照在场的情形。operator 不在场的无人值守场景**不自动激活**——inbox 堆积
等待仪式，delay 是诚实的代价，静默信任不是。

**B-6 报告面**：激活状态进 shell 健康报告——pending/activated/error 三态计数，
operator 一条命令可见。复制的验收终点从此可读。

### B.7 不做什么

- 不改 replication 运输层一字节（它的正确性已被二十轮验证）
- 不做自动 conflict 解决（激活后的冲突走既有 arbitration 机制）
- 不做跨 space 激活编排（单 space 先行，多 space 是 shell 配置循环不是新机制）

---

## C. 仪式证据全生命周期

### C.1 mint 段 [实现设计]

**病灶**（round-3 立案）：MCP YES 永远 mint 不出 human_authority——host 模型不
持有 owner 私钥，confirmation_proof 需要 owner 设备签名。YES 仪式的全部防伪
价值在写入侧为零，仲裁 R1 优先权是空头承诺。

**设计**：

- **C-1a mint 通道明码分层**：`memory_confirm_upgrade` 的返回文本与 usage 文档
  如实声明——YES 路径产出 owner_self，**human_authority 的唯一 mint 通道是
  owner 设备本地 CLI**（密钥物理在场是 tier 语义的一部分，不是缺陷）。诚实优先
  于能力假象（round-1 注释撒谎教条的应用）。
- **C-1b owner CLI mint 工具**：`memory-attest` CLI——operator 在 owner 设备上
  对 memory_id 列表批量执行 YES 仪式（本地签名 mint proof + rewrite commit），
  交互逐条展示内容防盲签。这是 human_authority 唯一入口的最小实现。**仪式疲劳
  对策**（小C LOW-4）：批量 >10 条时随机抽 2 条要求 operator 输入内容片段末 5 字
  （proof-of-reading）——第 30 条起人类不再读是文献级现象，防盲签必须有机械
  抽查，否则批量仪式的确认强度随数量递减而不自知。
- **C-1c delegation cert 的 tier_ceiling 提升路径**：不开放。delegate 永远无权
  mint human_authority——权限最小化教条，cert scope 的 tier_ceiling 上限就是
  owner_delegated，无例外条款。
- **C-1d 威胁模型边界如实披露**（小C LOW-6）：human_authority 相对 owner_self 的
  **密码学增量为零**——同一把 owner 密钥签名，tier 差的全部价值是仪式程序性
  （人肉确认这个行为本身）。device-resident malware 持有 owner 密钥即可 mint 任意
  human_authority。operator 对 tier 的安全想象不得超过此边界——usage 文档与本节
  双处明文。

### C.2 存续段 [实现设计——已完成主体]

arbitration 证据转移（round-12 修复）+ replica escalate 原则已落地。补充条款：

- **C-2a 证据转移审计**：resolution tip 携带 transferred proof 时，scan 输出标注
  `evidence_transferred: true`——operator 可区分原生仪式与转移仪式（密码学强度
  相同，审计语义不同）。

### C.3 immunity 可继承边界 [章程修订提案——本稿立案不裁定]

**背景**：PROTO-3C 已批准"human-arbitrated tip immunity pinned to exact revision
id, not inherited downstream"。round-12 揭示的棘轮问题：auto-resolution supersede
confirmed 分支 tip 后，immunity 永久丧失，auto-arbitration 数学上永远造不出
immunity——trust 棘轮只下不上。

**两个裁定的正当性冲突**：
- 原裁定防 immunity 稀释滥用（immunity 若可随意继承，攻击者制造继承链洗白）
- 新需求防棘轮单向性（自动化程度与证据存活率数学负相关）

**修订提案（立案待章程程序）**：immunity 仅在**证据可密码学转移**时随内容转移——
即 resolution 内容 verbatim 继承 confirmed winner 且 proof 通过全部转移条件
（round-12 (a) 的同一条件链）时，resolution tip 继承 immunity。**证据跟内容不跟
revision**——immunity 的语义对象是"人被确认过的内容"而非"某个 revision 编号"。
任何内容变化（merge/human 手写）立即断裂继承——immunity 是内容的属性不是链的
属性。

**反方意见记录在案**：可继承化任何开口都是稀释攻击面的候选，章程程序必须回答
"继承条件是否可被攻击者构造满足"——转移条件链（signer 同设备+内容 byte-identical+
签名验证）在密码学上不可构造，但章程程序有权要求更强的证据（如继承次数上限、
继承深度审计面）。**本稿不裁定，仅立案。** 章程程序建议援引 PCA 宪章修订三节
程序（提案-反方陈述-裁决入档）——小C 意见：继承条件不可构造性论证已是密码学
闭环，反方残余空间只剩"运维复杂度是否值得"的非安全论证。

### C.4 消亡段 [实现设计]

forget 的 crypto-shredding 已在二十轮后完整（wrap 运输件销毁+向量联动+证据传播）。
补充立案：transferred proof 的 forget 语义与原 proof 相同——内容毁灭即证据消亡，
无转移特例。

---

## 附：三件套交互依赖

- A 的证据轨消费 trust_capped_importance——依赖 C 的 tier 语义稳定（已建成）
- B 激活后的 memory 进 bank 即受 C 的全部证据规则约束——activation 不产生证据
  特权（运输不改变 tier，sync 导入的 tier 推导走既有 scan 机制）
- C.3 若章程程序批准，A 的 floor_rider 语义不受影响（importance 维度正交）
