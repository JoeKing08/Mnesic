# streaming trust-evidence piggyback 设计稿（wave-4 HIGH）v1.0（小C攻防定稿——咬1/咬2已修）
> **档案性质声明（capstone 蜕变分类）**：本文是**设计史档案**——它记录的是先于代码的设计/攻防过程，不是对现行系统行为的声明。历史记录永远不被改写（改写历史本身就是谎言）；要查系统现在实际如何行为，看对应的实现总结文档与 probe 套件。本文不受 spec-probe-lint 新鲜度规则约束——档案不会过期，正如历史不会过期。


## 0. 问题陈述（campaign-2 round-19 终审裁定）

streaming 复制通道（replication.ts/activation.ts）不携带 trust-evidence——
`classifyArtifact` 无 trust-evidence 路径模式。语义后果按终审 severity 书写：
status_history transitions（revocation/retirement 时序证据）在联邦场景整体缺席，
`effectiveKeyStatusAt` 回退静态 entry.status——**'retroactive collective amnesia
is doctrine suicide'（core/types.ts 原话）的自杀语义复活**：revoke 一台被攻陷
设备，operator 只能一刀切杀死它妥协前的全部 honest 遗产，精确切割能力在
streaming 拓扑下不存在。原则 1（安全性不依赖投递路径）逐字违反。

非问题（终审抗辩已裁定）：pinning 本身是 operator ceremony，两通道对称不复制，
不在本设计范围。commit proof（manifest）与 endorsement（ledger-resident）本来
就流动，也不在本范围。**本设计的唯一标的：transitions+authorizations 证据对象
经 streaming 通道到达接收端并走 admitTrustEvidence 录取。**

## 1. 结构约束（为什么不是 trivial 的 classifyArtifact 加行）

- streaming 复制的扫描域是 **spaceRootDir**（namespace/space 级目录），而
  trust-evidence 存于 **homeDir/trust-evidence/**（跨 space 共享，按 trust_domain
  组织）——sender 的 walk 物理上看不见证据文件。
- 多 space 共存时证据若逐 space 复制会 N 倍冗余+多副本一致性新问题。
- 证据对象有因果依赖（causal_predecessors 链），乱序/缺失到达时 admitTrustEvidence
  已有 quarantine 语义——pipeline 末端是现成的，缺的是搬运层。

## 1.5 fan-out 裁定（v0.2 小C HIGH-1）：全 space 镜像

证据镜像**写入全部 space**，不允许单 space 镜像——单 space 形状下证据到达耦合于
该 space 的复制健康，revocation 语义会在同一台 receiver 的不同库之间分裂
（bank 库有 transitions、work 库没有=同机跨 space tier 分裂，比 round-19 更荒诞）。
冗余成本论证：证据对象是几百字节签名 JSON，全舰队 transitions 在可预见寿命内
KB 级——冗余是噪音级成本+免费保险（content-addressed 幂等+接收端 dedupe 天然
吸收重复）。万级设备舰队的体量问题出现时再裁，当前形状下是伪问题。

## 2. 设计：space-local mirror piggyback

**核心一招：证据镜像进 space 扫描域，复制管道零信任语义知识。**

1. **镜像写入点**：pin/transition/authorization 的本地写入处
   （writeEvidence 调用点）追加一步——若存在 replication 配置（或总是），
   将证据对象**按原相对路径**拷贝进 `<spaceRoot>/trust-evidence-mirror/`。
   镜像按 content-addressed 文件名（canonicalObjectHash.json）幂等写入——
   同一证据镜像万次一个字节不多。
2. **classifyArtifact 认镜像**：`^trust-evidence-mirror/.+\.json$` →
   kind=trust_evidence（类型枚举里已存在的幽灵通道激活），born_sealed=true
   （证据对象不可变-at-birth，与 manifest 同性质）。
3. **复制管道零改动**：waterline/帧流/乱序接收全部复用——管道的工作是搬运，
   它不需要知道搬的是什么（round-19 判词：'管道的工作是搬运不是裁决哪些
   证据配旅行'——镜像化让管道连"配旅行"的选择都不必做）。
4. **接收端 activation——admission 是幂等重放不是一次性动作（v0.2 小C HIGH-2）**：
   streaming 无序帧流使 transition 乱序到达是**常态**——T2 先于 predecessor T1
   到达时 admitTrustEvidence 判决 quarantine，若 quarantine 粘性则 fleet-expansion
   wedge 以乱序形态在每一次联邦复制稳态复活。因此每个 activation pass 对全部
   未录取 mirror 对象幂等重放 admission（content-addressed 使重放免费：已 admit
   的 hash 比对跳过）。收敛性质单调：每 pass 至少录取一个可录取对象否则无对象
   可录取，因果链深度有限保证终止。原稿自咬③混淆了两种滞后——derivation 滞后
   （证据晚于记忆 txn）确实由 scan-time 读时推导白送，admission 乱序不白送。
   原编号项保留：：txn-unit 组装完成后，mirror 证据对象收集→
   admitTrustEvidence(homeDir, namespaceId, spaceId, evidence, availableTxnIds)
   ——**与 sync-package 同一个录取函数同一个安全水线**。录取失败进 quarantine
   证据面，绝不静默。
5. **mirror 的双重身份认账+retention 永久（v0.2 小C MEDIUM-3）**：mirror 名义上
   是传输残渣，**功能上是权威证据的唯一传输载体**——retention 不是开放运维问题：
   新设备 bootstrap/灾备恢复（activation consumer 的存在理由）需要完整 transitions
   历史才能精确切割 compromise 时点，裁剪"老"证据=round-19 的病在灾难恢复这个
   最关键场景复活。裁定：永久保留，体量论证同 fan-out（KB 级）。真有体量问题那天，
   裁剪语义按 trust-evidence 权威库语义重新设计，不按传输残渣语义裁。
   原编号项保留：：接收端 admit 后证据进 homeDir/trust-evidence/ 权威库；
   mirror 文件本身是传输残渣，其删除/保留不影响语义（幂等重放安全）。
   权威判定仍全部在 admitTrustEvidence 的链式验证里——mirror 内容被篡改的
   后果=quarantine，不是采信。

## 3. 攻击面预审（自咬先于小C）

- **镜像篡改**：man-in-the-middle 改 mirror 字节→admit 签名验证 fail-closed，
  quarantine。证据对象全部签名+因果链验证，篡改无收益。
- **镜像洪泛**：攻击者（控制 sender 或路径）塞入海量伪造证据→admit 有界缓存
  （4096 eviction）+quarantine 面可见。DoS 面：mirror 占用水线带宽——
  与任意 blob 洪泛同族，非新增风险类。
- **镜像滞后于使用**：记忆 txn 先于 revocation 证据到达→接收端暂时按旧
  status 采信→证据到达后重推导？**scan-time derivation 是读时计算不是写时
  快照**——证据后到时下一次 scan 自动正确，无需回溯机制。这是 scan-time
  trust derivation 架构白送的性质，设计必须点名利用。
- **授权链根部**：rootRefs 要求 operator/genesis pinned——streaming 通道进来的
  root authorization 永远不会自动成为 root（operator pinning 是 ceremony 不
  走任何通道），fail-closed 方向正确。

## 4. 验收标准（终审裁定书写）

**streaming 激活库与 sync-package 激活库在相同 pinning 状态下必须 derive
完全相同的 tier**——双通道一致性 bench：
1. 三台设备 A/B/C：A 写入+revoke B 于 T2（B 在 T1<T2 有 honest 写入）
2. sync-package 路径到 C vs streaming 路径到 C'
3. 断言：C 与 C' 对 B 的 T1 写入 derive 相同 tier（device_verified 有效），
   对 B 的 T3>T2 写入 derive 相同 tier（revoked 无效）——逐条 tier 全等
4. bench 进回归套件，原则 1 从口号变测试
5. scan-time derivation 读时性质 live 探针（v0.2 小C 通过项附言）：T1 honest 写入
   在 revoke 证据传播**前后**各扫一次——证据到达前后 tier 翻转必须 live 可见，
   验证"证据后到无回溯问题"不是设计想象是运行事实

## 5. 不做的事（防 scope 爬行）

- pinning 本身的复制——ceremony 性质不变，operator 手工/向导辅助（init 向导已含）
- trusted-device-keys.json 文件本身的同步——那是 operator 配置不是 ledger 证据
- presence 心跳复制——易腐性另案（wave-4 既有挂账）

## 6. 实施分解

W4.1 镜像写入点（writeEvidence hook+content-addressed mirror）
W4.2 classifyArtifact+sender/receiver 帧流激活（幽灵通道实体化）
W4.3 activation 接收端 admit 接线+每 pass 幂等重放语义
W4.4 双通道一致性 bench+回归
W4.5（已裁定关闭）retention=永久——见 §2-5
