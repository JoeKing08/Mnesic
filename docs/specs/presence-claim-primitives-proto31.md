# presence/claim 协调原语设计稿（proto3.1 wave-3）v1（小C首轮五咬吸收）
> **档案性质声明（capstone 蜕变分类）**：本文是**设计史档案**——它记录的是先于代码的设计/攻防过程，不是对现行系统行为的声明。历史记录永远不被改写（改写历史本身就是谎言）；要查系统现在实际如何行为，看对应的实现总结文档与 probe 套件。本文不受 spec-probe-lint 新鲜度规则约束——档案不会过期，正如历史不会过期。


## 0. 立案语义（不变）

多 agent 协调的两块基石目前是**借用**的：presence 无原语，claim 借 coordination
category + valid 窗口模拟。borrowed semantics 的代价：agent 死活无可信信号；
claim 是租约却装永久记忆语义。

## 0'. v1 小C首轮吸收清单
- CRITICAL-1 身份绑定：presence/claim 的 identity 是**签名者不是 payload 字符串**——
  self-signed 原语（§1.5/§2.4 新增）
- HIGH-2 post-dated 心跳：round-12 时钟操纵防线明文援引+降级语义（§1.6 新增）
- HIGH-3 supersede 不压缩：P1(a) 否决，心跳改 **event sidecar 非记忆存储**（§1 重裁）
- MEDIUM-4 lease reader-cap + anomaly 标注（§2.2 修订）
- MEDIUM-5 round-10 per-signer 配额明文援引（§2.5 新增）

## 1. presence 原语

**定义**：presence 是 agent 实例的心跳证据链。**死亡不是写出来的，是心跳停止后
TTL 过期推导出来的**；injection 措辞永远 evidence-shaped（'last heartbeat X ago'）
不是 truth-shaped。

### 1.1 存储裁决（v1 重裁）：event sidecar 非记忆存储

v0 P1(a) 被小C否决：supersede 链只压缩 live tip，历史链随心跳单调无限增长且全部
lossless+联邦复制放大——诊断的存储洪水一滴没少。重裁：**心跳不是记忆**。
记忆的定义是 lossless 持久事实；心跳是按设计易腐的证据，它的存在理由就是被
超越和遗忘。心跳进 **coordination sidecar**（append-only 事件流，与 memory bank
同机不同域）：
- 每个 instance 一个 stream 文件，append-only，TLS 级剪裁：只保留最近 N 跳
  （比如 100）+ 一个压缩摘要行——剪裁是 sidecar 域的合法语义不是 destruction，
  因为心跳从未承诺持久
- **sybil 准入（v1 小C MEDIUM-7）**：instance 身份生成零成本，stream-per-instance
  意味着文件数无界——presence stream 仅接受**已知 instance**（cert 链可溯到已 pin
  设备的 instance；operator 注册亦可）。未知 instance 的 presence 进 quarantine 区
  不进 fencing 计算：presence 的语义消费者是协调决策，未知 instance 的活性证据
  本来就零价值，quarantine 只作攻击证据可见
- 联邦复制语义待裁：sidecar 是否复制？presence 的跨设备可见性正是多机协调的
  存在理由——**复制但保持 sidecar 域**（不进 memory bank 的 lossless 永存语义），
  复制剪裁窗口一致。这是 v1 最重的一个语义决断：presence 是**有意易腐的
  联邦证据**，memory bank 的 lossless 教条不适用——教条的对象是记忆不是心跳
- 审计价值的保留：压缩摘要行携带'instance X active window [first,last]'——
  协调史可审计，心跳尘不永存

### 1.2 P2 reader-judged TTL（不变）

writer 写'我心跳于 T'，reader 用本地时钟决定新鲜度。

### 1.3 P3 不进 associative recall（不变）

### 1.5 身份绑定（CRITICAL-1 吸收）：self-signed 唯一合法形状

presence 记录的 signer device key **必须就是该 instance 自己的密钥**：
- instance 只能写自己的心跳——用自己的 cert/密钥签名自己的 presence
- 跨 instance 代写 zero legitimate use case：signer ≠ 声称 instance 的 presence
  记录是**伪造证据本身**，scan 层 fail-closed 排除+audit 标注
  （它不是心跳，它是某人试图伪造心跳的证据——作为证据保留，作为心跳无效）
- 僵尸复活攻击链由此关闭：受害者死后攻击者无法生产受害者签名的心跳
  （密钥随 instance 死）——攻击形状A数学上死亡
- claim 同构：claimer identity ≡ signer identity（§2.4）

### 1.6 post-dated 降级（HIGH-2 吸收）：round-12 防线明文援引

心跳的 T 是 signer-claimed 不是事实。reader 侧 skew tolerance（10min 与 round-12
同窗）：future-dating 超窗的心跳**降级为 clock-manipulation 证据**——它依然是
证据（证明该 instance 在操纵时钟或时钟已坏），但不是活性证据：fencing 不计入
'last heartbeat'，injection 标注'clock-manipulation evidence from X'。
预谋性死后延寿通道关闭。

## 2. claim 原语

**定义**：claim 是任务所有权的租约证据。

### 2.1 C1 lease 必须携带（不变，fail-closed 缺失拒收）

### 2.2 lease boundedness（MEDIUM-4 吸收）：reader-side sanity cap

writer 写多长是自由，reader 信多少是判断——与 P2 同构。lease 超过 30 天按
30 天计 + anomaly 标注进审计面。无界 lease = 没失效的漏洞关闭。

### 2.3 C2 fencing 经由 presence（修订明确化）

claim 有效性 = lease 时间窗 ∧ 持有者 presence 链活性。injection 措辞
'claim by X (last heartbeat N min ago)'——接收 agent 自己判断，
机制给证据不给结论。

### 2.4 身份绑定（CRITICAL-1 吸收）

claimer identity ≡ signer identity——代他人写 claim 与代写心跳同罪，
fail-closed + audit。

### 2.4' trust tier 同门（v1 小C LOW-8）

presence/claim 证据 tier 适用 **COORDINATION_TRUST_ALLOW 同门**：revoked 排除、
unverified_import 不计入活性/所有权证据。继承关系明文写出，不留布线层默认。

### 2.5 洪泛配额援引（MEDIUM-5 吸收）

round-10 per-signer 配额**明文覆盖** mem:presence/claim 类别——coordination
写入速率审计（>5/小时形状告警）对两类原语同样生效。继承关系写出来，
不留布线层默认。

### 2.6 C3 claim 冲突不进 arbitration（不变）

## 3. 与现有体系的关系（修订）

- coordination categories 保留——claim 原语是 category='claim' 的形式化升级
- presence **不进 memory bank**——event sidecar 独立域，有意易腐的联邦证据
- distiller 压缩欠账条目**撤销**——心跳不进 lossless 域后压缩需求不存在，
  sidecar 自带剪裁

## 4. ## 机制担保谓词的如实声明（v1.1 小C裁定注记）

**claim 机制担保声称的归因（谁在何时声称了什么），不担保声称的语义真值
（该声称是否对应正当所有权）。** '我是 X' 可以密码学验证，'我拥有任务 Y'
无法密码学验证——'拥有'不是密码学谓词，这是本体论差距不是实现差距。
文本形态的语义伪装（代表他人 claim / 虚构任务对象）超出机制防御面，
由 agent 层协商与 operator 审计承担。与双轨分数/evidence-shaped injection
同族：**机制必须如实声明自己担保的谓词是什么**。

诚实边界（不变+一条）

- （原四条不变）
- sidecar 剪裁意味着 presence 历史**设计上不可完整审计**——这是有意易腐的代价，
  与 lossless 教条的交易必须明说：我们选择心跳可腐，因为心跳的真相价值密度
  随时间指数衰减而存储/复制成本线性累积


## v1.2 教义修复（第二轮战役 round-1）：同一验证路径回归

round-1 攻击命中：初版实现把 presence 放在 type system 之外的独立语义通道——
独立签名校验逻辑+独立剪裁语义，违反 0.1.2.1 原则2（控制事实与数据事实同一
验证路径）。**认账**。修复形状：

1. `mem:presence` 注册进 memoryRegistry——类型系统内的正式成员，tiers 显式声明：
   durability=**ephemeral**（心跳易腐是类语义，剪裁由此合法授权——lossless 教条
   本来就不适用于不持持久日志的类）；attestation=per_record；conflict_evidence=
   deterministic/loss_tolerant（被超越的心跳语义上就是死重，类容忍丢弃）。
2. signer==claimant 上提为**类型级不变量**——registry validator 拒绝验证任何
   跨实例心跳：type system 本身不承认伪造品是 presence 记录。
3. scanLiveness 的结构校验改调 registry validator——sidecar 降级为纯物理通道
   （原则2明文允许），语义通道只有一条。证据分类（forgery vs corruption）留在
   reader 侧投影判断——校验与判决分离。
4. sidecar jsonl 保留为物理通道的理由（原则2性能分离条款的合法使用）：
   ephemeral 类进 journal 的替代方案存在链式剪裁矛盾——journal 是哈希链，
   中间记录不可裁，而心跳与记忆交错同链；ephemeral 语义授权剪裁在链式账本内
   物理不可行。物理分离+语义同一是原则2明文预见的正解。
5. 残留欠账（诚实挂账）：presence 跨设备联邦复制未走 sync-package——心跳的
   易腐性使复制价值存疑（reader 判断的是本地读时新鲜度，跨设备心跳到达时
   常已 stale），但若未来需要跨设备 fencing 输入，复制管道是现成的不需新设计。


## v1.3 教义修复（round-2）：ephemeral 盗用纠正 + fencing 三态诚实化

**ephemeral 盗用纠正**：v1.2 的 ephemeral 声明是标签洗钱——§0.1.2.6 的 ephemeral
指纯内存态（进程终结即消失），豁免跟随物理事实而非标签。sidecar 文件跨重启存活、
是 scanLiveness 的权威证据源——它就是一份持久日志。诚实重定档：
durability=**async_buffered**；剪裁合法性改走 0.1.2.6 第3条正路——
deterministic/loss_tolerant 显式声明 + trim 规则（freshest-beat-wins+trim-100）
进类型注册。心跳证据的消失是显式规则结果，不再躲标签后面。

**fencing 三态诚实化**：无心跳数据时注入行必须显式说"presence: no data ……
liveness UNKNOWN"——静默即背叛：裸 claim 行让读者无法区分"holder 新鲜但没说"
与"根本没有数据"与"holder 死透"。诚实状态契约要求降级可见不可推断。
三条路径全部显式化：stream 缺席/signer 缺席/scan 失败各有措辞。
联邦复制仍挂 wave-4，但沉默的背叛当即处死。


## v1.4 措辞修正（round-3 终审记账）：trim 合法化依据是衰减不是无价值

round-3 答辩中"旧心跳仍是那个时刻活着的历史证据"与 trim-100 并存构成表面矛盾——
终审裁定不倒但措辞必须修正：心跳证据**价值密度随时间指数衰减**（v1 诚实边界
本就如此定性）。trim 的合法化依据是衰减后的边际价值低于存储成本，不是"无价值"。
被裁掉的不是无价值证据而是衰减证据——summary 行保留计数与时间范围正是衰减
证据的压缩投影，审计窗不完全为空。


## wave-4 立项书（campaign-2 二十轮终审判决确认，七项）

1. **streaming trust-evidence piggyback 通道（HIGH）**：streaming 复制不携带
   status_history transitions——revocation 时序证据在联邦场景整体还原，
   'retroactive collective amnesia is doctrine suicide'（core/types.ts 原话）
   的自杀语义复活：切 compromised 设备=连坐杀死它全部妥协前 honest 遗产。
   形状：txn close 时将涉及的 pin/transition 证据引用拷贝进 space-local
   mirror artifacts（带内 piggyback），接收端 admitTrustEvidence 重组。
   **验收标准（原则1操作化检验）：streaming 激活库与 sync-package 激活库
   在相同 pinning 状态下必须 derive 完全相同的 tier——双通道一致性 bench
   是 wave-4 交付物，不是可选项。**
2. **S1 instance≠device cert 链中间环（HIGH，部署前置条件）**：任何 host 形态
   引入同 device 多 instance（多 agent 并发/嵌套子代理——黑板主路径场景）
   前，presence instance 身份模型必须完成 cert 链中间环设计。当前
   instance==device 是构造事实，validator 层形状不可构造 fail-closed。
3. **tombstone confirmation_proof 形状**：CLI YES 仪式满足 typed_yes ceremony
   构造——tombstone 携带 confirmation_proof（challenge 绑定 memory_id+内容
   hash）derive human_authority，比 delegated 语义更真：擦除确实是 human
   ratified。round-16 wave-4 候选确认立项。
4. **压缩价值链 bench 指标**：round-15 接线后压缩降噪效果可测量化——
   recall topK 变化/corpus 压缩率/精度回归三指标进 bench。
5. **豁免⑦监控**：lease cap 的豁免形状是'上游防线覆盖'（parseableHonest
   同通道上游）——防线移动时豁免静默失效风险入审计表，parseableHonest
   任何修订必须连带 review 此豁免。
6. **recorded_at 消费者全集审计表正式化（教义 v2.2 第一个操作化产物）**：
   scoring/coordination/eviction/trust-derivation/dedup/display/lease-cap
   七消费者逐行标注防御状态与豁免论证，豁免必须指认真实防线位置。
7. **activation consumer apps 层迁移跟踪**：layering deviation 挂账收尾。

教义库单独立卷建议（终审②）：enforcement 层教义四代（v1 必经层/v2 consume-side/
v2.1 层间一致/v2.2 消费者闭合）+布线层缺陷家族+良性缺失+测试断言背叛第一现场+
patch 后必验证+出生权+提请权三环+destruction 权力族+owner_self 不可联邦+
诚实边界范本——wave-4 开工前全文 review 作开工纪律。

8. **安装/上手链路（onboarding，用户流程捋断点合并立项，用户 2026-12-18 指令）**：
   ①npm 安装形状：bin 只暴露 memory-sync，MCP server/attest/delegate-init 无入口，
   未发布 npm；②配置记忆库/集群零向导：pinning 手抄 JSON，无"新手第一步"引导；
   ③远程 MCP 拉起靠手搓脚本不在 repo，ngrok 域名漂移无方案；④skill 分发纯手动；
   ⑤收编 ritual 存在但端到端未实测；⑥多 agent 协作纪律未写进 SKILL.md
   （开工前 recall 撞车检查/claim 认领纪律）。目标形态：npm i -g 后跟向导走。


## wave-4 清账状态（2026-12-18 收盘盘点，419/419 全绿）

| 项 | 状态 | 证据 |
|---|---|---|
| 1 streaming piggyback | ✅ 设计 v1.0 签署+实现 | docs/specs/streaming-trust-evidence-wave4.md + test/streaming-trust-piggyback.test.ts |
| 2 S1 instance≠device | ✅ 设计 v1.0 签署+实现 | docs/specs/instance-cert-chain-s1-wave4.md + src/memory/instance-cert.ts + presence 探针×5 |
| 3 tombstone human_authority | ✅ 设计 v1.0 签署+实现 | docs/specs/tombstone-human-authority-wave4.md + test/erasure-ceremony.test.ts×5 |
| 4 压缩 bench | ✅ 签署 | scripts/compression-bench.mjs（metric1 引用纪律入注释） |
| 5 豁免⑦监控 | ✅ 闭合于审计表行3/行5监控条款 | docs/specs/recorded-at-consumer-audit.md |
| 6 recorded_at 审计表 | ✅ 签署（v2.2 操作化范本） | 同上 |
| 7 activation layering | ✅ 裁定 accepted-placement | src/memory/activation.ts 头注释 |
| 8 onboarding | ✅ 五子项全闭 | bin 入口/init 向导/start-chain.md/SKILL.md 协作纪律/backfill e2e |

wave-5 立项池（小C 收盘判决累计）：presence 心跳复制对齐 piggyback（证据 backfill
vs 活性 backfill 分立——死心跳无价值）/ scan-time tier 翻转 live 探针 / retrieval
quality bench（vs plumbing bench 分层）/ **activation layering 债务迁移**（explicit-debt
科目——internals 清单与三触发条件在 src/memory/activation.ts 头注释；迁移成本=把
importSyncPackage/水线 ledger 格式/inbox digest 布局等 internals 提升为公开 API）/
device key 暴露面收窄 deployment 红利落实。
