# presence 心跳复制对齐 piggyback 设计稿（wave-5）v0.3（小C二轮攻防修稿——混流隔离）
> **档案性质声明（capstone 蜕变分类）**：本文是**设计史档案**——它记录的是先于代码的设计/攻防过程，不是对现行系统行为的声明。历史记录永远不被改写（改写历史本身就是谎言）；要查系统现在实际如何行为，看对应的实现总结文档与 probe 套件。本文不受 spec-probe-lint 新鲜度规则约束——档案不会过期，正如历史不会过期。


## 0. 问题陈述

presence sidecar（`<home>/presence/*.jsonl`）在 space 扫描域外——与 trust-evidence
同族结构障碍，联邦 fencing 因此**名存实亡**：scanLiveness 只能读本机心跳，
跨设备 instance 的活性证据零流动，fenceAnnotation 对远端 holder 永远
"stream absent or unreplicated (federation not wired)"——注释自己承认病。
黑板联邦主路径场景（多机多 agent）下这是协调原语的断头路。

## 1. 核心裁定：证据 backfill vs 活性 backfill 分立（小C 收盘判词）

- **活性 backfill 荒谬**：心跳语义是纯当下活性，TTL 窗外的死心跳对 fencing
  零价值——给新 receiver 补一年前的心跳流是搬运噪声
- **证据 backfill 必要但窗口化**：summary 行（trimmed 审计窗）+clock-manipulation
  证据+forgery 证据是**不腐的**——它们是审计事实不是活性声明。裁定：
  复制通道搬运**流本体**（最近窗口自然覆盖活性需求），summary/forgery 行的
  证据价值随流自然到达，不做独立证据通道——presence 复制=单通道纯搬运，
  接收端 scan-time freshness 判断天然处理时效（reader-judged freshness 本来
  就是设计），**不需要 piggyback 的 admission 语义**——无因果链无录取闸，
  心跳到达即存在，fencing 读取时才判决

## 2. 结构 obstacle 与解法（与 piggyback 同形不同体）

presence/ 在 home 级不在 space 级——同一个 walk 不可见问题。v0.1 曾裁定"居住权
纠正"（迁移进 space）——**该裁定被攻防推翻（v0.2 小C HIGH-1）**：心跳是设备
全局资源，一个 instance 在所有 space 里干活，住 home 级天经地义；任何"选哪个
space"的答案全死（单 space=活性到达耦合该 space 复制健康，同机第二 bank 的
fencing 连复制都不用就瞎；每 space 都写=流间分叉权威未定义；指定 home space=
空间等级制污染架构纯度）。**错的是管道不是居住权**——裁定改判：
**scanArtifacts 扩容第二 walk 根扫 home 级 presence/ 目录**。复制管道的扫描域
本来就是配置问题不是架构问题——presence artifact 以 `presence/` 前缀入帧
（kind 新增 presence_stream，born_sealed=false 流式增量复制，与 journal 同族）。
居住权不动，sidecar 概念保留（它本来就是对的概念——易腐证据不住 lossless bank），
管道学会看 home 级。fan-out 问题整体消解：presence 只有一份，没有分叉可能。

### trim 语义冲突（真实硬点）
trimStream 用 writeFileSync 整体重写=破坏 append-only——replication 水线
按字节偏移推进，文件重写使偏移语义崩溃。裁定候选：
(a) trim 改为 segment 轮转：心跳写满 N 条滚动到新 segment 文件（密封旧段），
    旧段 born_sealed 自然复制，审计窗由 segment 序列承载——与 history shard
    的 segment 化同构，pipe 零特例
(b) 放弃 trim（流无界增长——KB/天/实例，体量论证可接受但无界终究是债）
v0.1 主张 (a)——segment 轮转保留 trim 的审计价值且管道零特例。

## 3. sybil/伪造防线在联邦的形状

接收端 scanLiveness 现状：knownInstanceIds 参数化准入。联邦后 instance 来自
远端——准入语义不变（cert 链溯到 pinned device，S1 已落地），quarantine
面不变。**新攻击面**：洪泛——攻击者持 pinned compromised 设备刷 instance
心跳流，space 内文件数无界。防线：cert 链不变量天然限速（每 instance 需
device 签名 cert——但 compromised device 签名零成本）。裁定 v0.1：接收端
按 issuer_device 配额（每 device 最多 M 个活跃 instance 流，超限新流入
quarantine 证据面）——device 粒度 quota 与 sybil 教义（杀伤面以 device
tier 封顶）同构。

## 3.5 复制 lag vs TTL 窗（v0.2 小C MEDIUM-2）：活性寡头风险

freshWindowMs=30min 是单机时代常量。联邦场景：远端心跳经水线+乱序帧到达，lag
吃掉 TTL 窗——lag 25min 的链路远端 instance 永远 stale，federation fencing 形同
虚设且**系统性歧视远端**（本地 fresh 远端 stale=活性寡头）。reader-judged
freshness 处理的是时效，**处理不了传输延迟**——reader 分不出"死了"和"没到"。
裁定三条：
1. fenceAnnotation 对远端 holder 增加"复制 lag 不可证伪"状态声明——诚实边界
   同族：活性判断在联邦拓扑下永远是"截至我所见"的证据形状，不是事实形状
2. freshness 窗与复制 lag 的部署关系进 deployment note：lag 必须 << TTL，
   否则联邦 fencing 不可用——明说而非默默退化
3. 探针：lag 注入下的判决形状（人工延迟帧流，验证 annotation 正确表达不可证伪
   而非误判 dead）

## 3.6 receiver 端 segment retention（v0.3 小C MEDIUM-2）：易腐品不配永生

piggyback retention=永久的依据两条（KB 级+bootstrap 唯一载体）presence segment
**都不满足**：量随时间长河无界+活性语义本来不需要历史。裁定：receiver 端
segment 保留窗=TTL 窗 N 倍（建议 24h——freshness 判断永远用不上更老的），
逾期物理删除。**这与 piggyback retention 裁定不矛盾是同一教义的两翼**：
永久保留的是不腐证据，易腐品的 retention 本来就死于其语义——retention
教义分立正是"证据/活性 backfill 分立"裁定的延伸。trim/segment 轮转的审计
价值不受损：summary 行若不腐需要留存，其体量是常数级可并入永久侧——
但 v0.3 不做此细分，审计窗随 segment 同腐，需要时 operator 导出。

## 4. 与 piggyback 的机制复用界限

复用：帧流/水线/乱序接收全部零改动（管道无知识原则）。
不复用：admission 幂等重放（无因果链无需录取）；content-addressed 镜像
（append-only 流不是对象集合）；mirror 机制本体（居住权纠正取代）。
**原则1 一致性**：presence 与 memory/trust-evidence 一样不依赖投递路径——
乱序帧流天然满足，无需额外论证。

## 4.5 通道身份保留字（v0.3 小C MEDIUM-3）

`presence/` 前缀为管道保留字：space 内出现同名前缀路径=quarantine 面处理
（拒绝发射+接收端 quarantine）——否则攻击者在 space 内投毒伪造 presence 帧，
伪造的不是心跳是**通道身份**，攻击面在签名验证层之下。scanArtifacts 分类
遇到 space 内 presence/ 前缀时必须拒绝归类为普通 artifact 并可见报警。

## 5. 实施分解

P1 scanArtifacts 第二 walk 根扫 home 级 presence/+presence_stream artifact kind
P2 trim→segment 轮转改造+审计窗 summary 行语义保留
P3 scanLiveness 双源读取（本地 presence/+中转区 presence-inbox/）——**读取面统一
   存储面分立（v0.3 小C HIGH-1 裁定：无 transitive propagation）**。入出混流是
   pipeline mixing 病：复制到达若落本地 presence/ 同居目录，下一轮 emit 把远端流
   当本地 artifact 转发甚至回射 origin——三机拓扑 O(N²) 放大+回环无终，帧流带宽
   被回音吃掉。裁定：**不要 transitive**（gossip 多跳扩散是更大设计，本稿不开）——
   ingress/egress 物理隔离：walk 根只扫本地原创 presence/，复制到达落
   presence-inbox/（replication 通道原生落地形状，waterline/帧语义不变），
   scanLiveness 双源读取时 provenance 分明。回环在构造上不可能：出口目录里
   永远没有进口货
P4 device 粒度洪泛 quota+quarantine 面
P5 探针：跨机心跳 fencing 端到端/segment 轮转复制连续/洪泛 quota/篡改流 quarantine

## 6. 不做的事

- 死心跳 backfill（裁定荒谬）
- presence 的独立信任 tier（无 tier——fencing 是活性判断不是信任推导）
- instance cert 复制——cert 随记录走已是 S1 裁定，心跳自带 cert 副本
