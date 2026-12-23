# Mnesic 内核总览（Kernel Overview）

describes-truth-as-of: 见 git log。本文是**导读图**：给 AI 与开发者快速看清这个项目是怎么写的、基本功夫该怎么练。文体是陈述句不是祈使句——这里写的每条都有代码与 probe 背书，发现文档跑赢代码时错的是文档（除非连同代码一起改）。上游契约在 PCA 仓库 `docs/contracts/universal-distributed-kernel.md`——它规定"应该怎样"；本文说"现在怎样+证据在哪"。

## 三分钟心智模型

Mnesic 是三层三明治：**Pure Core**（`src/core/`）是业务无关的分布式状态内核——它不知道什么是记忆、什么是 AI，只管不可变记录、因果、证书、仲裁、投影；**Profile**（`src/profile/local-offline/`）是物理配置档——SQLite 落地、离线同步、脱敏；**Memory 应用层**（`src/memory/`）才是产品——长期记忆库、流水、蒸馏、检索、MCP 服务面。

基本功纪律（全项目通用，违反即架构违规）：
1. **core 永冻**：core 只能向更通用纯化，永远不能为某个应用的需求改——应用需求在应用层解决
2. **写进 core 的词必须是通用词**：`foreign_canonical` 这类业务词汇住应用层
3. **不可变历史**：回滚=追加补偿记录，永远不删不改写
4. **fail-closed**：拿不准就拒绝，诚实降级优于静默完美

## 模块地图（契约§1 模块形状的本地兑现）

| 契约职责模块 | 本地文件 | 干什么 |
| --- | --- | --- |
| canonical 规范化 | `src/core/canonical.ts` | 递归键排序 JSON、SHA-256、标识符校验、确定性事件 ID——一切哈希与签名的地基 |
| 类型系统 | `src/core/types.ts` | 通用实体与开放载荷类型 |
| 一致性策略表 | `src/core/consistency.ts` | PACELC 策略声明表，未声明策略直接拒写 |
| 注册表 | `src/core/registry.ts` | 应用记录类型注册——应用靠它把自己的事实类型挂进内核 |
| 内置记录类型 | `src/core/core-types.ts` | core 自带的协调事实类型（grant/dispatch/禅让等） |
| 端口契约 | `src/core/ports.ts` | 时钟/存储/协调/同步传输/仲裁五端口——Profile 实现它们接入物理世界 |
| 纯函数状态机 | `src/core/state-machine.ts` | 日志投影、生命周期、祖先闭包——纯函数，重建即重放 |
| 跨层错误 | `src/core/errors.ts` | 提交冲突等 |

模块边界门禁：`node scripts/check-architecture.mjs`（CI 红卡——core 引用 IO/profile/apps 即拒）。

## 关键机制速览（行为事实的 probe 锚在专门总结文档，这里只留指针）

- PACELC 生命周期（monotonic/certified/provisional/escrow 四策略怎么走完一生）：行为事实见契约§3 + `test/core-state-machine.test.ts`
- 仲裁者族（人工/租约/quorum/确定性规则）：`test/memory-attest.test.ts`、`test/tier-federation.test.ts`、`test/witness-verification.test.ts`
- 证明摊销（热路径不用逐条签名也能不丢证据）：`test/batch-attestation-core.test.ts`
- 记忆层行为（write 联锁/蒸馏/收割/多库传播）：`docs/specs/stream-memory-v03.md`、`docs/specs/memory-autopilot-v1.md`

## 契约兑现表（存在意义=证明没有差集；全绿=无聊=正确）

状态分两档（xiaoc attack-r1 咬5裁断）：**wired-in-production**=生产代码路径真实兑现；**implemented-in-fixture**=机制在测试夹具中验证但生产shell已删除/未接线——夹具验证证明机制可行，不证明产品已接线。

| 上游条款 | 状态 | probe |
| --- | --- | --- |
| §1 模块边界与依赖约束 | wired-in-production | `scripts/check-architecture.mjs` |
| §2 通用词汇与标识符校验 | wired-in-production | `test/registry-and-format.test.ts` |
| §3.1 OperationPolicy+未声明拒写 | wired-in-production | `test/registry-and-format.test.ts` |
| §3.2 统一生命周期状态词汇 | wired-in-production | `test/core-state-machine.test.ts` |
| §3.3 monotonic 生命周期 | wired-in-production | `test/core-state-machine.test.ts` |
| §3.4 certified 生命周期 | wired-in-production | `test/certified-and-batch-atomicity.test.ts`、`test/memory-arbitration.test.ts` |
| §3.5 provisional 生命周期 | wired-in-production | `test/core-state-machine.test.ts` |
| §3.6 escrow 守恒 | wired-in-production | `test/orchestration.test.ts` |
| §3.7 async_bounded 时限 | wired-in-production | `test/core-state-machine.test.ts` |
| §3.8 expires_at 离线因果 | wired-in-production | `test/wrap-revocation.test.ts` |
| §4.1 ArbiterPort 同步与异步边界 | wired-in-production | `test/memory-attest.test.ts`、`test/witness-verification.test.ts` |
| §4.2 HumanArbiter | wired-in-production | `test/memory-attest.test.ts` |
| §4.3 OwnerLease+单 owner 退化 | wired-in-production | `test/certified-and-batch-atomicity.test.ts` |
| §4.4 QuorumArbiter | wired-in-production | `test/tier-federation.test.ts`、`test/batch-attestation-core.test.ts` |
| §4.5 DeterministicRuleArbiter | wired-in-production | `test/witness-verification.test.ts` |
| §5.1 分支生命周期裁决的 Shell 接线语义 | wired-in-production | `test/fault-injection-and-fsck.test.ts` |
| §5.2 Coordinator 禅让 | implemented-in-fixture（生产 shell 已删除，机制在 harness 夹具验证） | `test/orchestration.test.ts` |
| §6.1 注册表+未知类型保真 | wired-in-production | `test/registry-and-format.test.ts` |
| §6.2 通用投影存储 | wired-in-production | `test/core-state-machine.test.ts` |
| §6.3 投影同 epoch 冲突隔离 | wired-in-production | `test/core-state-machine.test.ts` |
| §7.1 证明摊销术语与分层 | wired-in-production | `test/batch-attestation-core.test.ts` |
| §7.2 批量证明 artifact 最低内容 | wired-in-production | `test/batch-attestation-core.test.ts` |
| §7.3 诚实可见性与释放栅栏 | wired-in-production | `test/batch-attestation-core.test.ts` |
| §8.1 Core DST | wired-in-production | `test/core-state-machine.test.ts` |
| §8.2 Profile Conformance（三 Profile） | implemented-in-fixture（生产只用 local-offline，三可选 Profile 是 conformance 验证实现非生产接线） | `test/shared-log-cloud-object-profile.test.ts`、`test/online-consensus-profile.test.ts`、`test/low-latency-directory-profile.test.ts` |
| §8.3 Fault Integration | wired-in-production | `test/fault-injection-and-fsck.test.ts` |
| WaveVM/PASM 通用性验收 | implemented-in-fixture（靶标应用本身是验收夹具——它们的存在意义就是证明通用性，不是产品） | `test/wavevm-pasm-acceptance.test.ts`、`test/heterogeneous-conformance.test.ts` |

## 变更纪律

改状态列必须同 commit 引用 probe 证据；声称"已实现"而无 probe 视同违规。上游条款号漂移（append/supersede）本表必须同步——逐条级机械咬合已由 `scripts/kernel-overview-lint.mjs` 落地（叶条款逐行覆盖+probe 文件存在性+状态合法性三检查，debt-ledger #3 兑现）。
