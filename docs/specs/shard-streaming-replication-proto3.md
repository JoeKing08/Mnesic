# PROTO-3A v2：分片级流式复制与容灾（Shard Streaming Replication）
> **档案性质声明（capstone 蜕变分类）**：本文是**设计史档案**——它记录的是先于代码的设计/攻防过程，不是对现行系统行为的声明。历史记录永远不被改写（改写历史本身就是谎言）；要查系统现在实际如何行为，看对应的实现总结文档与 probe 套件。本文不受 spec-probe-lint 新鲜度规则约束——档案不会过期，正如历史不会过期。


> 状态：v3 修订（一审 8 条全裁 → 二轮确认攻裁定 2 条：因果倒置推翻级成立、水位线威胁模型部分采纳，2026-12-17）。
> 归属层级：`Sync/TransportPort` 新实现——Profile 层，Core 语义零改动。

## 0. 定位与依据

baseline 0.1.2 原则1（传播无关正确性）：记录自证明、接收端离线独立校验、幂等并合。`offline-sync-and-trust-propagation.md` 是该端口的批处理实现。本稿是同端口流式实现——只提升收敛速度，不改变任何信任语义。

**显式两层模型**（一审5修订，废除自相矛盾措辞）：传输层不产生信任、不验签，但它**必须认知 artifact 依赖闭包**——激活闸门要求凑齐闭包，传输调度按依赖序优先搬运被引用件。"传输只搬字节"的准确含义=传输本身不创造也不消灭信任，而非传输对依赖一无所知。

**明确不做**：不改记录格式/cert 仪式、不引入在线共识、不做多主冲突解决（B2 领土）。

## 1. 复制单元与类型枚举（一审7修订）

复制粒度 = canonical artifact 的字节追加。`kind` 枚举固定七个值，实现方不得扩展不声明：
`history_shard | journal_shard | txn_manifest | finalization_cert | blob | trust_evidence | sync_reconcile`

禁止复制集原样继承 sync spec 第2章。

## 2. 协议原语（一审6修订：崩溃一致性）

```
REP_ANNOUNCE  {space_id, device_id, artifact_path, kind, declared_len, hlc, closure_ref}
REP_BYTES     {artifact_path, offset, len, bytes}
REP_SEAL      {artifact_path, final_sha256, byte_len}
```

- `closure_ref`：ANNOUNCE 声明所属 txn 的 manifest 引用——**仅作调度提示不作准入判决**（二轮1裁定：因果倒置——shard 字节先于 manifest 存在，按本地闭包硬拒=误杀合法流量；按对端自声明硬拒=防线为零）。
- **第三解：配额优先序**。所有字节进配额受限的 quarantine（不做准入判决）；调度优先级给"已被本地收到 manifest 引用的 artifact"，野 artifact 只占剩余配额且 LRU 逐出时最先出局。合法流量零误杀，泛洪攻击最多浪费有界磁盘——资源问题用配额解，不伪装成信任问题。
- **崩溃一致性写序**：字节先落 quarantine 临时区 → fsync → 水位线账本方记账。账本只记已 fsync 区间；重启后账本与盘上不一致时以账本为准重拉，杜绝假阳性 rep_conflict。
- **SEAL 竞态**（一审4）：SEAL 后收到任何 offset+len 超出 sealed byte_len 的字节，或同路径不同 final_sha256 的第二个 SEAL → `rep_conflict_fail_closed`（forked artifact = epoch 违规证据）。

## 3. 水位线完整性与缺片死锁防护（一审1，致命伤修补）

- 水位线账本每条记录附 `offset_hash_chain`：H(offset || bytes_sha256 || prev_hash)。**威胁模型明示**（二轮2裁定）：水位线是接收端本地优化状态，永不是信任输入——远端攻击者物理上够不着它，防护对象是本地崩溃/bit-rot/实现 bug。即便全部损毁，最坏后果=重传（安全方向）。
- **cert 锚定 checkpoint**（二轮2采纳为纵深）：每次激活仪式后，把当前水位线快照哈希挂入该次激活的 cert seq 记录——审计级比对，防实现 bug 造成的静默漂移。
- **缺片停滞告警**：artifact 进入 quarantine 后 N 分钟（建议 30）闭包未凑齐 → 升 operator 可视告警 `rep_stalled`，附缺口区间清单。**静默死锁不存在**——缺片是显式状态不是隐式等待。
- 回滚方向安全继承一审裁定：重发幂等。

## 4. 泛洪配额（一审2）

- per-device 并发未封闭 artifact 数上限（建议 64）；超出拒收新 ANNOUNCE。
- quarantine 磁盘总配额+LRU 逐出，逐出只影响收敛速度不产生信任损失（重拉幂等）。
- ANNOUNCE 准入校验：device_id 必须在本地 trust store 可验签路径上，否则字节不进——传输不授信但**也不为不可信源浪费磁盘**。

## 5. reconcile 是必须项（一审3）

周期性 manifest 反向 reconcile（建议小时级）是**强制组件非可选**：REP 只是加速器，崩溃在 cert 锚定后/通知前的"沉默事实"只能靠 reconcile 发现。措辞诚实化：本系统的收敛保证=reconcile 兜底，REP 提供的是常见路径的低延迟。

## 6. RPO 诚实定义（一审8）

RPO 是 per-artifact 偏移向量非单一标量：灾备报告必须逐 artifact 列出已确认偏移。对外宣称的聚合 RPO = 所有活跃 artifact 确认偏移的 min，不得取 max 夸大。

## 7. 发送侧与容灾语义

- append 事件 hook 以端口注册 observer 加入，通知失败不传染写路径；`replication_outbox` 水位账本持久化，恢复后批量追赶。
- 信任证据准入语义全继承 sync spec 6.x；恢复权威永远是 artifact+信任证据+接收端独立 fsck（spec 9 继承）；fail-closed 状态全集继承。

## 8. 一审裁定记录

8 条攻击全部成立（5/6/7/8 原文采纳；1/3/4 采纳并补处方；2 采纳但处方改为 closure_ref 准入+配额双闸而非纯闭包匹配——纯闭包匹配无法应对 manifest 自身就是后到的鸡生蛋序）。无驳回。排他性措辞（§0 两层模型）按一审5重写。

## 9. 跨稿交互约束（二轮8）

- 复制乱序激活时，B2 翻案免疫引用的 revision 可能短暂悬空（manifest 先到 shard 后到）：免疫索引对悬空引用记 `pending` 不报错，补齐后自动生效。
