# pipe-batch: 水线回执 + 分类 QoS 配额（wave-5 pipe 层立项 v0.2（小C首轮攻防修稿）
> **档案性质声明（capstone 蜕变分类）**：本文是**设计史档案**——它记录的是先于代码的设计/攻防过程，不是对现行系统行为的声明。历史记录永远不被改写（改写历史本身就是谎言）；要查系统现在实际如何行为，看对应的实现总结文档与 probe 套件。本文不受 spec-probe-lint 新鲜度规则约束——档案不会过期，正如历史不会过期。


> 立项依据：presence v1.0 签署附带修订（sender 侧 retention 以水线 ack 为准）+
> 小C pipe QoS 裁定（活性通道洪泛挤占证据通道=活性攻击升级成证据饥饿攻击，severity 不低）。
> 两件同属 pipe 层 transport 语义，同批攻防。

## 1. 问题陈述

**① 水线单向病**：当前 emitPending(waterlines) 的水线是**调用方参数**——由上层
编排手工传递，pipe 自身无回执通道。后果链：sender 不知道 receiver 确认到哪→
sender 侧 segment 删除无可依据→无界累积（过渡态已挂账 debt 台账）。retention
教义'删除条件必须以复制义务完成为准'在单向水线下**构造性不可实现**。

**② QoS 无分类病**：quota 是 bytes-level 不分类——compromised/sybil device 心跳
洪泛可饿死 trust-evidence/history 通道。攻击升级链：活性攻击（伪造心跳）→
资源攻击（洪泛复制通道）→证据饥饿（revocation 证据到不了=攻击隐身）。
按教义'证据优先级：主动恶意>消极缺失'的镜像——**传输优先级：证据>事实记录>
活性**。presence 是易腐品，被挤掉的代价是滞后；trust-evidence 被挤掉的代价是
安全判决失明——资源分配必须反映此不对称。

## 2. 机制设计

### 2.1 水线回执（REP_ACK 帧）

新增第四帧型：`{op:'REP_ACK', artifact_path, confirmed_offset, at}`。
receiver 在每次 ingest 完成 artifact 或推进连续前缀后生成 ack 帧集合；
方向反转：receiver→sender 的回程通道复用同一 pipe（帧不分方向，pipe 本来就
是 gossip 传输——ack 帧只是 artifact_path 命名空间外的控制帧，前缀 `ctl/`）。
sender ingest 对端 ack 后更新本地 persisted waterline 视图
（`rep-ack-ledger.jsonl`，同样的 hash-chain 格式——水线数据本身就是证据，
撒谎的 ack=伪造证据可检测）。

**幂等/乱序**：ack 单调——confirmed_offset 只涨不跌（回退=矛盾证据，fail-closed
记录不采用）。迟到 ack 无害（单调吸收）。

**删除授权的法定人数（v0.2 小C HIGH-1）**：'复制义务完成'的义务对象是**全部
注册 receiver**不是任一——任一 ack 即删在多副本舰队里=离线小副本回来发现
segment 已亡=retention 机制自己制造丢信通道。rep-ack-ledger 按
(receiver, artifact) 二维记账；删除条件=注册 receiver 集合全覆盖。
**receiver 注册表是待定义小机制**——诚实的最小形状：pin/admin 层已知的
device 集合即注册表（信任链本来就知道谁是合法 receiver），显式注册的
receiver 缺席超窗（如 30 天）可由 operator 仪式注销——注销前其 ack 缺席
阻断删除=可用性代价，这是诚实边界不是 bug。
**presence 类易腐 artifact 豁免明文**：TTL 死亡的 segment 对缺席 receiver
本来无价值——豁免**仅限 presence_stream 及未来显式声明易腐的 kind**，
pipe 通用机制不享受；易腐性豁免是语义性质不是便利，扩张须逐 kind 裁决
（与 recorded_at 审计表同族的消费者闭合纪律）。

**ack 签名骑 instance cert 不骑 device key（v0.2 小C MEDIUM-3）**：ack 是
transient witness 证据（'我此刻确认收到'——时效性与活性同族），instance cert
scope 增加 `replication-witness` 类；cert 随帧走用 S1 先例。死亡 instance 的
历史 ack 无需重验——ack 语义在接收当下消费（单调吸收），消费后其使命完成。
device key 回归只签 cert 的纯净剖面——S1 暴露面收窄红利不被 pipe-batch 吃回。

### 2.2 sender 侧 retention（presence 首消费者）

acked 且逾期的 presence segment 可删除。**双条件且关系**：水线 ack 到位（义务
完成）+ TTL 窗外（语义死亡）。缺 ack 的 segment 永久保留——宁可累积不可丢信
（'纯时间删除是丢信通道'）。未配对 receiver 的单机部署=无 ack 永不删除=
现状无界累积——诚实边界写入 deployment note：联邦成型前 retention 不生效。

### 2.3 分类 QoS 配额

receiver 端 quarantine 配额从单一 bytes-level 改**分类配额桶**：
- 桶1 trust_evidence+finalization_cert+txn_manifest（证据类）：配额最大，
  **不可被其他桶抢占**
- 桶2 history_shard+journal_shard+blob（事实记录类）：配额次之
- 桶3 presence_stream+未来控制帧外的易腐类：配额最小，**洪泛时首先被挤**，
  且挤出去的是易腐品非证据（retention 教义两翼的资源层镜像）

桶间关系：**硬隔离非借用**——证据桶的剩余容量不出借给活性桶。出借=洪泛者
通过挤占自己的桶间接获得证据桶容量=隔离失效。闲置浪费是诚实的代价：
容量规划按类独立做。

**桶内 device 维度（v0.2 小C HIGH-2）**：分类隔离只防跨桶挤占——桶内自由
竞争下 compromised device 用合法签名狂刷垃圾 trust-evidence 可独占证据桶，
honest 设备的真 revocation 证据在证据桶内被饿死=证据饥饿攻击桶内化。
sybil 教义'杀伤面以 device tier 封顶'必须在**带宽维度**同样成立：配额二维化
bucket×device 矩阵，每桶内按 device 均分（tier 加权是后续优化非本批）——
攻击者只能挤掉自己的份额。eviction 顺序：桶内超配 device 的最旧字节先出，
honest 份额物理不可触碰。

发送侧调度：emitPending 排序优先级证据>事实>活性（现有 prio 已隐含此序，
明文化为契约），带宽受限时活性流首先让路。

## 3. 威胁模型增量

| 攻击 | 现状 | pipe-batch 后 |
|---|---|---|
| 心跳洪泛饿死 revocation 证据 | 有效（bytes 无分类） | 证据桶硬隔离+桶内 device 均分——跨桶与桶内双维度封堵 |
| 伪造 ack 诱导 sender 删除 | n/a（无 ack） | instance cert 签名+单调吸收+法定人数全覆盖；伪造需 instance 私钥且单 receiver 伪造不满足法定人数 |
| ack 洪泛（控制帧版 DoS） | n/a | ctl/ 帧计入活性桶配额——控制帧与易腐品同级 |
| receiver 撒谎 ack 后丢弃字节 | 不可检测 | bytes_sha256 链+水线单调——丢弃后重传需求自相矛盾=证据 |

## 4. 实施分解

- Q1: REP_ACK 帧型+instance cert 签名（scope 扩 replication-witness）+单调吸收+(receiver,artifact) 二维 persisted ack ledger+receiver 注册表最小形状
- Q2: sender retention（双条件删除）+presence 首消费者探针
- Q3: 分类配额桶×device 矩阵+硬隔离+桶内 device 均分 eviction 顺序
- Q4: 洪泛攻防探针（心跳洪泛下 revocation 证据照到/伪造 ack 检测/桶隔离穿透尝试）

## 5. 自咬三处（先咬自己）

① ack 签名增加 receiver 端 device key 使用频率——与 S1 暴露面收窄红利对冲？
   对冲有限：ack 签名频率=ingest 事件频率<<每条记录；且 witness 层语义轻。
   备选：ack 不签名靠 bytes_sha256 链自证——但伪造 ack 的受害面是数据丢失
   方向，必须签名。**请攻防此权衡**
② 桶硬隔离的闲置浪费——小规模部署证据桶常年空置。答：隔离是安全性质
   不是利用率性质；利用率优化在容量规划层不在配额机制层
③ ctl/ 帧前缀又是命名空间扩张——presence/ 保留字教训在前。ctl/ 与 presence/
   同批保留字登记，space 内同名 quarantine 规则一并适用
