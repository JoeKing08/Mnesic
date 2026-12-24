# self-hosted-relay-v1 — tier-2 rendezvous/relay design (B15+B16-rendezvous merged arc)

status: v0.3 — round-2 attack incorporated, awaiting round-3. merges ledger rows #9 (self-hosted relay)
and the VPS-rendezvous body of #26: the relay software IS the tier-2 rendezvous — one
piece of software, one arc.

## the problem shape

tier 0 (LAN) dies when devices leave the house. tier 1 (mesh VPN) works but injects a
third-party coordination server into the trust graph — Tailscale's control plane knows
your device inventory, and the mesh vendor is a permanent quiet dependency. tier 2 is
the endgame: the operator's own cheap VPS (or any host they control) becomes the
rendezvous both devices dial OUT to — no NAT piercing, no third-party coordination,
no vendor in the trust graph at all.

## design constraints (inherited doctrine, non-negotiable)

1. the pipe's promise is byte replication. the orchestrator never knows the network
   exists — the relay must be made to look like the same shared-filesystem shape every
   other transport wears.
2. artifact-level signatures are the only authentication. the relay is assumed
   adversary-controlled EVEN THOUGH the operator owns it — because the correct response
   to "I own it" is never trust-relaxation, it is blast-radius accounting: a compromised
   or subpoenaed relay must be able to drop/delay/duplicate and nothing more. never
   forge (signatures), never read sealed content (born-sealed artifacts), and drops are
   loud (ack/repair machinery already exists).
3. endpoints are cache, never trust input — the relay address is operator config, and
   peers learned THROUGH the relay are still verified at the artifact layer.
4. no trust transfer: adopting the relay must REMOVE a vendor from the graph, never add
   one. the operator's VPS provider sees ciphertext-shaped traffic volumes and timing —
   the honest metadata leak, documented, never hidden (B14 e2e is the shrink-wrapped
   answer for the content half; metadata leakage is physically irreducible for any
   store-and-forward design and must be confessed in the operator-facing docs).

## v0.1 mechanism shape

### relay server — one dumb mailbox daemon

a single small node process (`mns-relay`, ~few hundred lines) the operator runs on
their VPS:

- listens on one TCP port, TLS optional-but-recommended (the operator's own cert —
  transport encryption here is hygiene, never a trust root: artifacts self-authenticate)
- protocol: line-shaped mailbox operations over the same framed-TCP discipline as
  cluster-net (length-prefixed headers, byte budgets, overshoot destruction — the
  hardening family ports wholesale):
  - `PUT <target-device> <filename> <size>` + payload bytes — drop into the target's mailbox
  - `LIST <device>` — enumerate waiting mail (device lists only its OWN box)
  - `GET <device> <filename>` — fetch one mail piece
  - `ACK <device> <filename>` — delete after successful ingest (at-least-once delivery:
    deletion only after the artifact has landed AND verified — duplicates are normal
    and deduped downstream exactly like cluster-net retransmission)
- anti-abuse: one operator-chosen pre-shared token gates ALL operations (the token is
  not a trust root — it exists so internet randos cannot fill the disk; even a leaked
  token buys an attacker only vandalism, never forgery, never readability)
- quotas per device-mailbox + TTL on unconsumed mail, both loud on enforcement
  (a full mailbox must never silently drop: the PUT is refused loudly so the sender's
  outbox retention keeps the bytes alive — retransmission-is-the-safe-direction rides
  the relay too)
- the relay holds NO cluster secrets: no pairing secrets, no signing keys. it is
  furniture, not a member. compromise of the relay host compromises availability of
  the rendezvous and nothing else.

### device side — relay transport adapter in the ferry

the ferry gains a second push channel beside direct TCP:

- per-peer routing verdict: try direct endpoints first (B16 ordering), relay mailbox
  as the fallthrough candidate — the relay is just one more candidate in the failover
  ordering, but one that works through NAT because both sides dial OUT
- upload shape: outbox file → PUT to peer's mailbox; the ferry treats a successful PUT
  exactly like a successful direct push (outbox file consumed — durability has moved
  to the relay's disk, and at-least-once is preserved because the relay only deletes
  on the receiver's post-ingest ACK)
- download shape: a poller LISTs/GETs this device's own mailbox on the ferry cycle;
  landed files go to the SAME federation-ingress directory the direct transport uses —
  the orchestrator literally cannot tell which transport carried the bytes (the
  shared-filesystem disguise holds)
- rendezvous bonus: because both devices dial the same relay, the relay is ALSO the
  endpoint-learning channel — a device that freshly roams publishes its reachability
  hint as an artifact through the relay (signed like everything else); endpoints stay
  cache, the hint is verified at the artifact layer or ignored

### failure shape accounting (the honest table)

| failure | consequence | detection |
|---|---|---|
| relay host dies | ferry falls back to direct candidates; outbox retention keeps bytes | loud — ferry logs already |
| relay compromised (vandal) | drops/delays/duplicates mail | ack-gap repair machinery, already exists |
| relay compromised (forgery attempt) | forged artifacts fail signature verification | constructive — signatures |
| VPS provider traffic analysis | metadata: volumes, timing, device reachability patterns | irreducible — confessed in docs, never hidden |
| operator token leaked | vandalism only — never forgery, never readability | token rotation is operator ceremony |

## open questions for adversarial rounds

1. should the relay be mailbox-pull (this draft) or streaming-push (relay holds open
   connections and forwards live)? pull is dumber and more robust; push is lower
   latency but reintroduces connection-state machinery. starting position: pull,
   with the poll interval as the latency dial.
2. multi-relay redundancy: outbox PUT to N relays in parallel? starting position:
   v1 single relay, redundancy is debt — duplication machinery already tolerates it
   when it arrives.
3. the endpoint-hint artifact shape needs a concrete schema — or should v1 leave
   endpoint-learning to the pairing ceremony + discovery as today, relay carrying
   data-plane only? starting position: data-plane only in v1; rendezvous-of-endpoints
   is a v2 conversation once the data plane is probe-locked.
4. quota/TTL numbers are operator knobs — what are honest defaults? starting position:
   64MB per mailbox, 7-day TTL, both loud.

## probe plan (shape, pre-attack)

- RL-L1 positive control: artifact round-trips through relay into federation-ingress
  byte-intact; orchestrator ingest indistinguishable from direct transport
- RL-L2 relay-down honesty: ferry retains outbox, loud, recovers on relay return
  without operator intervention
- RL-L3 forgery wall: relay-side artifact tampering fails signature verification at
  ingest (relay compromise blast radius probe)
- RL-L4 mailbox quota enforcement loud: PUT refused, sender outbox retention intact
- RL-L5 duplicate delivery deduped (at-least-once honesty)
- RL-L6 failover integration: direct-dead + relay-alive routes through the relay via
  the B16 candidate ordering, and recovery re-promotes direct when it heals


---

# v0.2 — round-1 攻击吸收稿（小C 一杀三伤全成立，逐条伏法/修复）

## 杀①伏法：relay is cache, never durability——outbox 消费重新绑定

v0.1 把 PUT 成功当 durability 转移——致命错误，与约束 2 正面撞车：对抗方的盘不是
durability 终点，是 drop/delay/duplicate 第一嫌疑人。伏法无辩护，机制重设计：

- **outbox 消费只绑定接收端 ingest 证据回流**。relay 路径与 direct 路径统一同一个
  ack 水位机器：接收端 ingest 成功后签发 ack artifact（签名，既有机械），ack 经任何
  可用传输回流（含 relay 自己——收件人的 ack 也可以走对方的 mailbox）
- ferry 的 outbox 文件在 ack 抵达前**永不消费**——发送方保留字节=修复机器的原料永在
- relay 角色降级为纯 cache：它丢邮件顶多延迟，永远不能造成损失——TTL/quota 执法
  怎么配都诚实恰恰因为 retention 在发送方（小C 答题④的洞察并入设计本体）
- at-least-once 语义不变但实现易位：重复无害（dedup 幂等已在）,relay 重复投递
  与 direct 重传走同一幂等面
- probe 修正：RL-L1 增断言 PUT 成功后 outbox 不消费；新增 RL-L7（ingest 证据回流前
  发送方字节存活锁）

## 伤①修复：per-device token——邮箱隔离记账单位

- 每设备独立 mailbox token（pairing 仪式或 operator 配置分发——仍非信任根，
  只是隔离记账单位）：LIST/GET/ACK 只认本设备 token+本设备邮箱，跨设备偷读/代删
  在协议内不合法
- PUT 用**发送方 token+目标邮箱声明**——投递权限依然宽松（任何人能投=可用性面，
  配额挡滥用），但读/删严格隔离
- token rotation 成本入表：operator 仪式逐设备轮换，无需全集群同步换锁
- 威胁表诚实边界依然成立：token 泄漏者仍只能 vandalize 自己能看到的邮箱，
  blast radius 从全集群缩到单设备

## 伤②修复：威胁表补行——relay 本体 compromise 的元数据面

| relay compromised (reader, not just vandal) | target-device id/文件名结构（含 bank/namespace 形状）/设备配对清单/流量社交图谱全裸 | 不可约但可缩——B14 sealed-envelope 上线后文件名+内部结构进盒子，relay 只剩收发对+尺寸+时序 |

**B14/B15 耦合点正式成立**：v0.2 的元数据暴露面答案恰恰就是 B14 v0.2 的加密层——
两 arc 在实施顺序上 B14 加密层先行或同期，relay 的元数据残面随之缩到物理不可约集。

## 伤③修复：TLS required——token 明文互毁解除

TLS 改为必需（operator 自有 cert/letsencrypt 成本已近零）；诚实备注保留：
TLS 是卫生层不是信任根——即使 TLS 被 strip/绕过，损失上限依然是 vandalism，
永远不会升级为 forgery/readability（签名+sealed-envelope 兜底）

## 开放问题裁决吸收

①pull 签署入设计本体 ②v1 单 relay，冗余记账 ③data-plane only——endpoint-hint
经 relay 是反射投毒面，升格为独立开放议题（需要自己的一轮攻防）④64MB/7d 签署，
前提注记：数字诚实 exactly 因为发送方 retention 是真 durability。

## 状态：v0.2 待 round-2。杀①的修复改变了 ferry 侧语义重心——
**ack 水位机器从 direct-only 升格为全传输统一机器**，这是本轮攻击最大的设计红利。


---

# v0.3 — round-2 攻击吸收（写侧过账+配额倒置两处伏法）

## 写侧 blast-radius 诚实重记

v0.2"blast radius 缩到单设备"对 LIST/GET/ACK 成立对 PUT 不成立——relay 不持集群秘密
（正确设计）导致它物理上无法认证投递合法性，任何泄漏 token 持有者可向所有设备邮箱
灌垃圾灌满配额=集群级可用性打击不可约。威胁表修正为：
**读删侧缩到单设备；写侧集群级残余=配额内 vandalism（不可约，因 relay 无认证配对
合法性的密钥材料——这是"relay 零秘密"设计的镜像代价，明签）**。

## ack 配额优先级倒置修复

ack 走对方 mailbox=与数据批次竞争同一配额——配额满时 ack 被堵数据重传继续到=倒置。
**裁决：ack 免配额**——理由：ack 是小且自限的（每批次一 ack，体积恒小），且 ack 被堵
的后果（发送方无限 retention+无限重传）比 ack 面被灌满的后果更差；攻击者灌 ack 面
顶多造成……同样的话术倒置——诚实化：ack 免配额但独立小容量帽（如 1MB/设备/对），
灌满 ack 帽的代价依然是 vandalism 级不是 loss 级（发送方 retention 在=数据不丢，
只是重传浪费）。配额表修正：数据面 64MB/7d，ack 面 1MB 免配额但独立帽，两面执法都响亮。

## 既有机械核实（小C 注水账核查要求）

emitAckArtifact/signAcks 存在且为 instance-cert chain witness 签名 artifact
（replication.ts:106/302/376 实证）——"ack 作为签名 artifact 回流"非注水。
实施期接线验证仍入 RL-L7：ack 走 relay mailbox 回流路径端到端 probe。

## 状态：v0.3 待 round-3（预计收口——写侧残余为明签代价非设计缺陷）


---

# 实施期 round-1 吸收（小C 三杀两伤全伏法+自白裁决回写）

## durability 边界的正确表述：松进严出双边界组合（三戒③回写——不是宽松化是组合不变量）

实施期把边界裁成"接收方盘"，小C 裁决成立但理由链更正：**安全来源是两端不对称的组合**——
- relay 邮件删除绑接收方**落盘**（松端：字节到接收方盘即删邮件）
- outbox 退休绑 **ingest 证据回流**（严端：ack 水位覆盖才退休）

松端先发生严端后发生，**字节在任一时刻至少一处存活，链无缝**。ingest 失败剧情也闭合：
relay 副本虽删，sender retention 还在+重投节流持续=自愈。两端单独看都不构成安全，
组合才是不变量——spec 原文"ingest 证据回流"字面相对于 direct push 语义的对齐关系在此厘清。

## 实施期修复记账（全部 probe 锁定）

1. **pre-auth hardening 真移植**（杀①——"ports wholesale"假账伏法）：token 帧头到达即验/
   无效即毁/pre-auth 64KB 预算/32 并发帽；公网面威胁权重高于 LAN 一档入册。RL-L8 锁
2. **ack 免配额真空机制处死**（杀②——家训级：机制存在≠机制点火）：ctl/ack/ 在帧里不在
   文件名里，路径嗅探永假。正解采纳：协议加显式 channel 字段，ferry 按 batch 帧内容分类
   （全 ctl/ack 帧=ack 信道，混编=data 诚实）。传输层认知不靠路径猜测
3. **跨发送方覆盖执法**（杀③）：filename 必须携带发送方自己前缀，一行硬约束。RL-L9 锁
4. dirBytes 全树遍历→内存精确记账（relay 是唯一写者 delta 精确，事件循环无竞态）
5. tmp 孤儿 1h 短 TTL reap（配额暗漏堵死）
6. fail 路径 write+destroy→flush-then-FIN（Windows 实证：立即 destroy 可丢弃拒绝帧，
   对端连 close 事件都收不到——诚实的失败必须到达调用方）
