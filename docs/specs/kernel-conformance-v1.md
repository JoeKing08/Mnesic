# kernel-conformance-v1 — Mnesic/ThreadPass 对上游内核契约的实现对照文档

> 赛制出处：内核契约迁移 round-1 交替攻防裁断（小C签署）。
> **contract pin**：`universal-distributed-kernel.md` @ sha256 `eb1b7cf0c427bbb1fe4fe25ec2dd1a5a0a98d215a3761bda470f4b62c62e16fc`（上游 fb9062c）。覆盖集 lint 按此 pin 的条款集计算——上游 append 不自动跟随，pin 升级是显式动作。
> probe 锚：见各条款行；lint 锚：`scripts/kernel-conformance-lint.mjs`（覆盖 diff 必须为空）。

## 0. 方法论

**四态制**：
- ✅ **兑现**——机制存在且有 probe/测试锁位（probe 编号点名）
- 🟡 **部分兑现**——机制存在但覆盖有缺口，缺口点名
- ❌ **未兑现**——机制不存在
- ❓ **未实证**——审了但没验证（与没审是两回事）

**语义纯度走读判据**（round-1 小C签署）：逐条端口/契约问"一个非 memory 应用（协作编辑器/任务队列）实现这个接口会别扭吗"——别扭即特化。走读产出按端口逐条记录，哪怕结论是通过。

**词汇纯洁 lint**：`grep -rn "memory\|mem_\|ThreadPass\|mns\b" src/core/` 机械扫描，豁免走白名单注释公开陈列（豁免疤章程）。

---

## §1 模块边界与依赖约束 — ✅ 兑现

- core 12 文件仅 import `node:crypto`（契约明许的确定性哈希/随机数库）+ 相对路径内部引用；零 fs/sqlite/net/进程 IO，零反向依赖 profile/应用层。机械侦察实证（2026-12-22 全量 grep）。
- 职责模块对照：canonical 规范化 ✅（canonical.ts）、类型系统 ✅（types.ts/core-types.ts）、一致性策略表 ✅（consistency.ts: JOURNAL_EVENT_POLICIES/CONTROL_PAYLOAD_POLICIES + UndeclaredOperationPolicyError）、注册表 ✅（registry.ts: RecordTypeRegistry/ProjectionStore/EpochClaim）、端口契约 ✅（ports.ts 七接口全）、纯函数状态机 ✅（state-machine.ts）。
- 🟡 **污染候选 1**（词汇级）：`types.ts:526-534` device pin 类型注释/字段含 "memory-key wrapping (memory bank v1.1)"——X25519 加密公钥字段以 memory 用例命名入内核类型。语义判据走读：协作编辑器做设备间密钥分发也需要 X25519 包装——**机制本身通用，命名与注释是 memory 业务词汇**。处置：字段保留、注释/命名纯化（差集 D-1）。
- 词汇 lint：扫到 3 处全在 types.ts 上述位置，无其他命中。

## §2 通用词汇与实体作用域 — ✅ 兑现

namespace_id/space_id/lineage_id/coordinator_lineage_id/epoch/assertSafeIdentifier 全部在位且使用。`assertSafeIdentifier`（canonical.ts:69）正则校验+`..` 拒绝，符合契约形状。anchor_id 在 core 仅 1 文件出现——锚点 DAG 是 core 形状但消费主要在 profile，🟡 记观察非差集。

## §3 PACELC 一致性策略模型 — 🟡 部分兑现

- **§3.1 OperationPolicy 声明**：✅ consistency.ts 全形状（四 policy×两 latency 正交轴、未声明拒写）。`certified` 自动强制提交期证书校验 ✅（txn-engine 提交期凭证机制）。
- **§3.2 生命周期十态词汇**：🟡 candidate/adjudicating/certified_pending_commit/committed_active/conflicted/expired/compensating 在引擎事务状态机有对应物；`provisional_pending`/`confirmed`/`blocked_uncompensated` **全仓零命中**——provisional 生命周期在实现里不存在。
- **§3.3 monotonic**：✅ 幂等键去重+五阶段事务+投影合并律，memory 记录类型全走此路。
- **§3.4 certified**：✅ 候选规范化 content_sha256、resource_epoch_claims、仲裁前置（提交锁外）、BEGIN IMMEDIATE 锁内复验（txn-engine Step3+nonce 消费）、不可变提交后激活。probe 锁：certified-and-batch-atomicity.test.ts。
- **§3.5 provisional**：❌ **未兑现**——全仓无 provisional_since/provisional_pending。当前所有注册类型是 monotonic 或 certified，没有类型需要它——但契约 lifecycle 要求"注册类型必须声明补偿性"的机制位空缺。处置决议：记债（差集 D-2），理由：无消费类型的机制是死机制，待第一个 provisional 需求类型出现时连机制一起设计。
- **§3.6 escrow**：✅ dispatch grant 是 escrow 应用实例（evidence.ts/registry.ts），守恒/幂等 spend_id/撤销不复活/恢复可重建——memory-coordination.test.ts 锁位。
- **§3.7 async_bounded**：🟡 类型系统有 LatencyTier 声明位（types.ts），online-consensus/shared-log-cloud-object 两 profile 触及；**本地离线 profile 无 bounded_window 持久化扫描器**——超时判定"进程内存定时器不是权威"这条契约要求无对应物。❓ 未实证：online profile 是否兑现无力审查（非本仓主战场）。处置：记债 D-3。
- **§3.8 expires_at 离线因果**：❓ 未实证——因果前驱偏序机制存在（causal_predecessors 在记录形状里），但 expiry observation 显式事实追加机制未见。待迁移期实证。

## §4 ArbiterPort 与仲裁者族 — 🟡 部分兑现

- **§4.1 接口形状**：✅ ports.ts ArbitrationRequest/ArbiterPort 与契约逐字段一致；输出二选一 discriminated union。
- **§4.2 HumanArbiter**：✅ ConfirmationProof 一次性 nonce（device-wide confirmation-nonces.sqlite 锁内消费）、content_sha256 绑规范化文本、CLI TTY 通道。probe：memory-attest.test.ts。
- **§4.3 OwnerLease 退化形式**：✅ txn-engine 注释明记 commit intent 签名+fencing-epoch CAS+resource claims 一致性共同构成退化证书内容（line 1236 区域）——契约 §4.3 单 owner 退化路径的教科书兑现。
- **§4.4 QuorumArbiter**：❌ **未兑现**——types.ts 有 ArbiterKind 枚举值，无任何实现（无 class/验证器/签名者集）。处置决议：记债 D-4——多设备 quorum 是集群建立议题的前置依赖之一，届时连需求一起设计；现在写无人消费的 quorum 是空转机制。
- **§4.5 DeterministicRuleArbiter**：✅ deterministic-arbiter.ts 存在；ruleset_version 钉、I-Confluence 域。🟡 "证明义务组合（机器检查证明+性质测试+公开审查）"的覆盖度未逐条实证——❓ 待迁移期对照测试覆盖清单。

## §5 跨路径接缝原语 — ✅ 兑现（含 5.1/5.2）

- 五接缝：可见性释放栅栏 ✅（manifest+finalization cert 双 proof 后激活）、fencing token ✅（SQLite BEGIN IMMEDIATE+CAS——契约明许的"内容寻址不可变独占创建+权威控制库 CAS"闭合法）、LeaseInfo 五字段 ✅（clock_domain/boot_epoch/lease_until_mono_ns/fencing_epoch/pid）、baton_handoff 建议性 ✅、诚实状态契约 ✅（degradation-tiers.test.ts 锁 complete/partial/divergent/quarantined 区分）。
- **§5.1 分支裁决 shell 接线**：✅ humanCertified 事件+branch_lifecycle_decision 人证凭证+abandoned/rejected 分支合并管线拒绝。probe：memory-arbitration.test.ts。
- **§5.2 Coordinator 禅让**：✅ epoch 递增重指定+人证绑五元组+原 Main 降格不删除。state-machine.ts 投影逻辑在。

## §6 记录注册与投影契约 — 🟡 部分兑现

- **§6.1 Registry**：✅ namespace:type 全限定、contract_version 显式、重复注册抛错、未注册写入拒、validate 预检、requiredBlobRefs 三 domain 统一消费。🟡 **外来未知类型保真**：txn-engine 中 grep 不到 core:unknown 相关处理——同步导入路径的未知类型保真 ❓ 未实证（incremental-replication.test.ts 覆盖待对照）。
- **§6.1.1 Journal 开放性**：✅ core:* 语义与应用 namespace 隔离。
- **§6.1.2 InvocationRecord 固定载体**：✅ 不可注册、schema 直验、脱敏管道不绕行。
- **§6.2 ProjectionStore**：✅ (space_id, projection_name, key) 键空间+canonicalJson 值+txn 绑定写。
- **§6.3 投影 epoch 冲突隔离**：✅ 七条判定规则——高 epoch 胜/同证书幂等/异证书 quarantined/无证书拒提交/冲突派生状态不改写/冲突期不供活跃值/解决须新 epoch——memory-coordination+heterogeneous-conformance 探针群锁位。🟡 第八条"重建确定性（任意因果等价遍历顺序同结果）"❓ 未实证——无乱序重放 DST（见 §8.1）。

## §7 证明摊销与热路径 — ✅ 兑现

- **§7.1 术语分层**：✅ batch-attestation.ts 兑现 BatchProofArtifact 全字段分层（range_start/end+state_root+依赖闭包+生产者+certificate_ref），proof_blob_ref→refs 闭包规范映射在。
- **§7.2 artifact 最低内容**：✅ 同上——artifact 携带契约要求的最低字段集，缺字段即 schema 拒绝。
- **§7.3 释放栅栏**：✅ 释放栅栏/uncovered 标注/crash 只从 verified checkpoint 恢复——batch-attestation-core.test.ts 锁位。"证明摊销不降低因果/信任/脱敏/闭包要求" 设计遵守。

## §8 抽象端口与三层验证 — 🟡 部分兑现

- **端口四件套**：✅ ports.ts ClockPort/StoragePort/CoordinationPort/SyncTransportPort 全形状。
- **§8.1 Core DST**：🟡 **部分兑现（迁移中）**——汇合 oracle 已锁：core-dst-convergence.test.ts DST-CONV-1~4（50 种子因果合法乱序字节全等+重放幂等+escrow 守恒不增发不复活+冲突证据本身序不变）。oracle 1/2/3/4 已机械锁位（DST-CONV-5/6 锁 oracle-3：因果不可比必出 concurrent、早时钟因果继任照赢、悬空前驱隔离、30 种子混合 DAG 汇合）；剩余 oracle（未知类型永不投影授信——registry-and-format.test.ts 已有拒绝面覆盖、不依赖进程内枚举顺序）待续。迁移前状态：整层缺席——**曾是本审计最大缺口**，汇合性是 core 存在性承诺，第一 probe 锁住了最贵性质（round-2 小C签署形状）。
- **§8.2 Profile Conformance**：✅ heterogeneous-conformance.test.ts 在仓；六条最低覆盖的对照映射 ❓ 未逐条实证。
- **§8.3 Fault Integration**：✅ fault-injection-and-fsck.test.ts——五阶段崩溃注入/malformed JSONL/hash 异/路径逃逸/删除父锚/fsck 重建不静默覆盖全在探针矩阵。

## 语义纯度（契约尾章）— 🟡 部分兑现

- 走读判据逐端口结果：
  - ClockPort：协作编辑器实现别扭吗？**不别扭**——时钟域/boot epoch 是通用分布式概念。✅
  - StoragePort：readShardLines/readBlob 通用。✅
  - ArbiterPort：evidence 泛型开放。✅
  - SyncTransportPort：collectSyncableWhitelist 通用导出闭包。✅
  - types.ts device pin 的 memory 词汇（见 §1 污染候选）——唯一的词汇级渗入，语义本身通用。
- "信任分级/收编来源分类的业务词汇须在应用层"：✅ trust tier/foreign_canonical 等词汇全在 src/memory/——core grep 零命中。

---

> round-2 措辞核查（小C前置条件）：§3.5/§3.7/§4.4 的义务句式全是条件性 shall——
"注册类型必须声明为什么该事实可补偿"只约束声明了 provisional 的类型；§4.4 是"门限仲裁的最低规范"即使用该仲裁者时的规范；§3.7 同理约束声明 async_bounded 的类型。
无消费类型即无契约违例——记债合法，四态维持原标。若未来任何类型声明这些策略而机制位仍空缺，记债当场转化为未兑现。

## 差集清单与处置决议

| 编号 | 差集 | 决议 |
|---|---|---|
| D-1 | types.ts device pin memory 词汇污染 | 迁移：注释/文档纯化（字段语义通用保留），词汇 lint 进 CI 防回流 |
| D-2 | provisional 生命周期整层缺席 | 记债：无消费类型的机制是死机制，待首个 provisional 需求类型出现时连机制一起设计 |
| D-3 | async_bounded 持久化扫描器缺席 | 记债：与 D-2 同族，且本地离线 profile 当前无 async_bounded 类型消费 |
| D-4 | QuorumArbiter 未实现 | 记债：集群建立议题的前置依赖，届时连需求一起设计 |
| D-5 | ~~Core DST 整层缺席~~ **已开刀**：DST-CONV-1~4 绿 | 剩余三 oracle（生命周期不偷排/未知类型不投影/顺序无关性）继续迁移，债半销 |
| D-6 | 未知远端类型保真未实证 | 迁移期实证：incremental-replication 对照审计，缺则补 probe |
| D-7 | expires_at 离线因果 expiry observation 未实证 | 迁移期实证，同 D-6 批次 |

## 上游差集候选清单（不动 vendored 副本，仅记录）

- U-1：§3.2 十态词汇与 §3.5 provisional 的映射关系在契约文本里依赖读者自行拼接——建议上游 append 一条状态迁移图例（候选，待 upstream 议题）。
