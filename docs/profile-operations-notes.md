# Profile 运维纪律与已知边界（ledger-12 文档化项）

本文档汇总对抗审查系列产出的运维纪律与 API 语义标注，面向操作者与后续真实 backend 实现者。条目均非代码缺陷——是机制使用的纪律边界或刻意的语义声明。

## L3: gcOrphans 与 in-flight 提交的竞争（运维纪律）

shared-log profile 的 `gcOrphans` 按 log 中已 finalize 的 txn 计算对象可达性。提交管道在 intent 入 log 与 finalize 入 log 之间存在窗口：窗口内对象已发布但尚不可达于 GC 的视角。**纪律：不要在对同一 space 可能有进行中提交时运行 gcOrphans**——跨进程/跨设备并发是真实形状（内存模拟件的同步语义内不可达，真实 backend 下成立）。被误收的对象会导致对应 txn 永久 `incomplete_closure`。真实实现的方向是带 grace period 的代际收集（按对象写入时间而非纯可达性），需要 backend 侧时间戳或代际编号支持。

## L11: pid 存活检查与 pid 重用（可用性方向）

local-offline 租约恢复以 `isPidAlive` 判定属主存活性，这是 pid 存活而非身份校验：同一 boot 内 pid 被回收重用后，原属主已死但租约看似仍被持有，合法写者会被误拒（可用性方向，非安全性方向——绝不会因此放行错误写者）。跨重启的 pid 重用由 `boot_epoch` 变更检测正确覆盖。完全缓解需要 pid+进程启动时间绑定（Windows/Linux 机制不同），当前权衡为接受误拒成本：操作者可通过等待租约过期或手动恢复解除。

## L5: cloud profile 查询表面的 cache-only 语义标注

shared-log / online-consensus profile 的以下查询方法目前是**为尚不存在的消费者预备的 API 表面**（唯一现存消费者是测试）：`readShardLines`、`readBlob`、`listJournalEvents`、`collectSyncableWhitelist`。其中 `readShardLines`/`readBlob`/`listJournalEvents` 只读内存中已激活 bundle——重启后的新实例对这些查询返回空结果，这不表示复制态缺失。当真实消费者落地时，应按 `getLineageHead`/`isActivated` 已建立的范式（内存 fast path + 复制态重建）重构。`collectSyncableWhitelist` 同理且需注意其输出语义依赖完整的激活集。

## 迁移与导出纪律

- `exportConsensusArtifacts` 系列对非权威读取 fail-closed（10r2-r8）：quorum 不可用或对象未达到副本阈值时拒绝导出。操作者遇到拒绝时应先愈合复制（恢复成员可达性）而非寻找绕过——绕过的代价是迁移输入静默丢失已提交事务。
- migration import 路径本身不做 sync package 完整性校验——这是声明的调用方纪律边界：先 `verifyRoundTripArtifacts` / 校验来源再 import。

## R1: 复制接收端的激活消费路径与逐出纪律（proto3 xiaoc d-ruling 落实）

流式复制（`replication.ts`）传输层一期**只负责把字节可靠搬进 `rep-inbox`**，激活（接 import 验证链）是下游消费者的事。在自动接线落地前，操作纪律如下：

### 手动消费路径（一期唯一激活通道）

1. inbox 位于 `<home>/rep-inbox/`，文件名是 `sha256(artifact_path)` 摘要而非明文路径——反查路径需对照接收端报告（`ingest()` 返回的 `ReceiverReport`）或 staging 账本。
2. 完整性已由传输层保证：进入 inbox 的 artifact 都通过了 declared_len 连续前缀 + SHA-256 digest 验证（born-sealed 件）或字节级 closure 校验。**消费者不需要重新验证字节**，但必须自己做信任判定——传输层不产生信任（spec §0 两层模型）。
3. 消费后的激活复用现有 import 验证链：cert/manifest 先入，shard 引用按 closure 序补齐——与 sync package 导入同一套仪式。

### 逐出纪律（明文规则）

- **不完整 + 未被引用**的 staging 件是 LRU 逐出候选（配额压力下的合法牺牲品，水位线 tombstone 保证重拉连续性）。
- **不完整但已被 cert/manifest 引用**（`manifest_referenced`）的件受逐出保护——它们是激活闭包的在途成员。
- **已完整入 inbox** 的件永不进 quarantine 逐出候选，但也**永不自动清理**：inbox 生命周期属于激活消费者。在自动消费接线前，inbox 是无界增长目录——操作者须手动清理已消费的 artifact（删除即安全，传输层不会重拉已 complete 的件）。
- **死信风险如实声明**：若闭包永差一片（对端水位线楔死、源离线），pinned 件将永久占据 quarantine 配额。stall 检测（30min）会显式告警，操作者的处置选项是等待源恢复或手动清 staging（清后重拉依赖 tombstone 机制自动重新开始）。
