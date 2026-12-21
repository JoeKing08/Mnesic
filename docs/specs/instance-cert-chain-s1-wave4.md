# S1 instance≠device cert 链中间环设计稿（wave-4 HIGH）v1.0（小C签署生效）
> **档案性质声明（capstone 蜕变分类）**：本文是**设计史档案**——它记录的是先于代码的设计/攻防过程，不是对现行系统行为的声明。历史记录永远不被改写（改写历史本身就是谎言）；要查系统现在实际如何行为，看对应的实现总结文档与 probe 套件。本文不受 spec-probe-lint 新鲜度规则约束——档案不会过期，正如历史不会过期。


## 0. 问题陈述（wave-4 立项原文）

当前 instance==device 是**构造事实**——presence/claim 签名者身份就是设备身份。
黑板主路径场景（多 agent 并发/嵌套子代理同机共存）一旦引入，同 device 多
instance 无法区分：fencing 把同机两个 agent 当同一个活性实体，claim 租约互踩，
revoke 设备=连坐杀全部 instance 包括 honest 的。validator 层 fail-closed 形状
不可构造，因为没有可验证的 instance 身份概念。这是部署前置条件不是优化项。

## 1. 身份模型：三环 cert 链

```
operator pinning (ceremony, 不入链)
    ↓ 信任根
device key（已 pin，跨设备联邦可验）
    ↓ 签发 instance cert
instance key（设备局部，生命周期可能短至单会话）
    ↓ 签名
presence/claim/协调记录
```

- **instance cert 结构**：schema_version/issuer_device_id/issuer签名/
  instance_id/instance_public_key_spki_b64/issued_at/not_after?/scope
  （operation_kinds: presence/claim/coordination-write 等——与 delegate cert
  的 operation_kinds 纪律同族，round-13 病类直接免疫设计）
- **instance key 生成**：instance 进程自举时本地生成（零成本——sybil 面见 §3），
  **私钥内存 only 不落盘（v0.2 小C MEDIUM-4 裁定）**——原稿"落盘可选"与
  §2(c)"重启=新 id 新 key"明文矛盾：落盘若可选，重启加载旧 key 技术上成立，
  死亡语义失去构造性支撑。内存 only 使"进程死=key 死=instance 死"成为
  数学事实不是纪律；cert 由 device key 就地签发——**同机签发自证
  环路**：device 与 instance 同机是物理事实，cert 签发不需要网络/联邦。
- **链验证方向**：消费端验签路径=记录签名(instance key)→cert(instance pubkey
  绑定+device 签名验真)→device key(pinning 注册表查 tier)——离线可构造，
  原则1 不受伤。
- **第三跳——time-valid tier 推导（v0.2 小C HIGH-1，语义核心非措辞）**：
  device tier 必须**按记录的 committed 时刻推导**（含 round-13 因果下界），
  绝不按 scan 当下时间。否则 revoke 设备后其全部历史写入（含妥协前 honest
  的）一刀切死——retroactive collective amnesia 从 cert 层重新引进，round-19
  的病以验证层形态复活。攻击形状具体化：敌对 device 妥协期内预签发
  not_after 远未来的 instance cert+预生成 keypair，revoke 后持这些 cert
  继续签——唯一防线就是按记录时间推导（T3>T2 的记录 derive revoked，
  T1<T2 的 honest 记录存活）。S1.3 validator 验收标准明文此条。

## 2. 关键语义裁定（先行陈述待攻防）

(a) **instance cert 是设备局部证据，不进联邦证据通道**。理由：instance 生命
    周期是会话级的，联邦复制 instance cert 的体量/价值比极差（piggyback 通道
    成本论证不适用——transitions 是 KB/全舰队寿命，instance certs 是
    KB/天/设备）。跨设备消费者验链时缺 cert 怎么办？——**cert 随记录走**：
    presence/claim 记录**携带**签发 cert 的副本（几百字节 piggyback 在记录内），
    消费者无需 cert 的独立传输通道。记录自证清白，通道零新机制。
(b) **instance 无独立信任 tier**。trust 推导仍止于 device 层——instance 是
    device 权威的**时分复用通道**不是权威本身。fencing/claim 的活性语义
    按 instance 粒度计算，信任 tier 按 device 粒度推导——两个轴正交。
    妥协语义：instance key 泄露（进程内存被读）的杀伤面=伪造该 instance
    活性证据；device key 不因此受损——**中间环的存在价值就是这道防火墙**。
(c) **instance 死亡语义**：进程退出即死亡，无显式 revocation——心跳 TTL
    自然吸收。instance key 复用禁止：重启=新 instance_id 新 keypair（旧
    instance 的未完成 claim 按租约到期机制自然释放——这正是租约机制的
    设计理由，死后 resource 不留扣押）。
**(d-补) 签署分工矩阵（v0.2 小C HIGH-2）**：operation_kind × cert 类型唯一映射，
重叠即仲裁规则明文，实现者不二义：

| operation_kind | 签署 cert | 理由 |
|---|---|---|
| presence（心跳） | instance cert 唯一 | 活性证据天生短命，delegate 签=短命性传染权威（反向传染正是正交性要防的） |
| mem:claim/coordination 租约 | instance cert 唯一 | 租约语义绑定活性——instance 死亡租约自然释放是设计理由 |
| mem:write/update/projection/forget/pending-erasure | delegate cert 唯一 | 权威委托语义，与活性无关——instance 签记忆写=权威随进程死亡蒸发 |
| coordination-write 其他（task-state 等事实记录） | delegate cert | 事实记录是权威行为不是活性证据 |

instance cert 的 scope 因此**剔除一切 mem:* kind**——重叠不入 scope 从源头
消灭二义性，round-13 病类（scope 缺 kind=修复死于部署）在此处反向应用：
scope 多 kind=二义性生于部署。

(d) **delegate cert 与 instance cert 的正交性**：delegate cert 是跨设备/跨
    进程的**权威委托**（distiller 写记忆权），instance cert 是同机进程的
    **活性身份**。一个 agent 进程可以同时持两者（写记忆用 delegate 链，
    心跳用 instance 链）——不合并，合并会把活性语义的短命性传染给权威
    委托的长命性，或反过来。

## 3. sybil 控制（沿用 presence spec v1 小C MEDIUM-7 裁定）

instance 生成零成本是设计性质不是漏洞——准入闸在消费端：presence stream
仅接受 cert 链可溯到已 pin 设备的 instance。未知 device 签的 instance cert
=未知 instance=quarantine 区不进 fencing 计算。攻击者持有一台已 pin 被
攻陷设备可以无限刷 instance——但每台设备的杀伤面本来就以其 device tier
封顶，instance 刷量不提供跨设备放大，洪泛控制按 device 粒度 quota 即够。

## 4. 攻击面预审（自咬）

- **cert 伪造**：无 device 私钥不可构造——验签 fail-closed。
- **cert 重放**：跨设备重放合法 cert？cert 绑定 issuer_device_id，在别的
  设备上下文出现不影响语义（cert 是证据不是能力——能力是 instance 私钥）。
- **instance 冒充**：需要 instance 私钥——进程内存级攻击，杀伤面限该
  instance 活性证据，见 §2(b)。
- **同机跨 instance 代写**：instance A 签 instance B 的心跳——数学上可能
  （同机进程互读内存）但零收益：伪造他人活性证据的获利形状不存在（活性
  证据保护的是写者自己的 fencing 权益）。presence spec 原裁定沿用：
  'signer≠声称 instance 的 presence 直接 quarantine'——验签时 cert 的
  instance_id 必须与记录声称者一致。
- **device key 暴露面收窄（v1.0 签署时小C 就地正法——"offline/硬件"是伪红利）**：
  instance cert 是会话级短命，每次进程启动都需要 device key 当场签发——离线
  device key=instance 无法自举=系统死，硬件 key 需人工 touch 则每次重启 agent
  都要人肉仪式，部署形状荒谬。红利诚实话术：device key 仍需在线可及，真实红利
  是**暴露面收窄**——签名次数从"每条记录"锐减到"每次进程启动"，侧信道/误用
  窗口收窄。不是离线化。

## 5. 实施分解

S1.1 instance cert schema+签发 CLI（instance-init，复用 delegate-init 仪式形状）
S1.2 presence/claim 记录形状升级（携带 cert 副本+instance_id 字段）
S1.3 validator 两跳验链+time-valid tier 推导+quarantine 面。**scope enforce 的
   消费者闭合（v0.2 小C MEDIUM-3，教义 v2.2 直接适用）**：cert scope 检查必须
   闭合于全部消费路径——presence 验签/claim 验签/coordination 写入验签/memory
   写入验签各自独立 enforce，漏一个消费点=scope 成装饰。验收按消费者列清单，
   每消费者一条断言探针
S1.4 fencing/claim 消费端 instance 粒度化
S1.5 回归+bench（多 instance 同机共存探针：fencing 互不误判）

## 6. 不做的事

- instance cert 的联邦复制（见 §2a——记录内携带已闭合）
- instance 级 trust tier（见 §2b——tier 轴与活性轴正交）
- 跨机 instance 迁移（instance 是设备局部概念，与 owner_self 同族——
  'owner_self 不可联邦'教义的 instance 版：活性身份天然不可迁移）

## 7. deployment note 补篇（v1.0-implementation 小C 裁定）：time-valid 适用边界

**presence 豁免 time-valid 第三跳——豁免形状="易腐性吸收"**：presence 语义是纯当下
活性，无人为历史信任决策消费旧心跳（TTL 窗外心跳=噪声），retroactive 精确切割
问题的存在前提（历史记录的 tier 影响当下判决）对 presence 不存在。revoke 后攻击
者签当下心跳，scan-time 推导天然抓住。与 lease cap 的"上游防线覆盖"豁免不同族——
这是**语义本身无历史维度**。

**边界条件一（无条件）**：豁免仅适用 presence 本体。claim/租约是 durable ledger
记录，有 committed_ms 有历史消费——time-valid 第三跳对 claim 验证无条件适用。
实施核验：mem:claim 走 memory bank 主 commit 路径，trust derivation 经
effectiveKeyStatusAt(committedAt) 本来就是 point-in-time，r4 探针组
（test/memory-bank.test.ts write-time-valid survives/post-revocation degrades）
覆盖此性质——防线已存在且已测试，非新建。

**边界条件二（诚实代价声明，round-13 范本措辞同族）**：presence scan-time 推导的
容忍度=TTL 窗口——revoke 传播延迟内，被 revoke 设备的心跳可能在窗口期内被短期
采信。这是易腐性豁免的固有代价：构造性限制声明比假装不存在诚实。
