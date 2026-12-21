# tombstone confirmation_proof → human_authority 形状设计稿（wave-4 item 3）v0.3（小C二轮攻防修稿）
> **档案性质声明（capstone 蜕变分类）**：本文是**设计史档案**——它记录的是先于代码的设计/攻防过程，不是对现行系统行为的声明。历史记录永远不被改写（改写历史本身就是谎言）；要查系统现在实际如何行为，看对应的实现总结文档与 probe 套件。本文不受 spec-probe-lint 新鲜度规则约束——档案不会过期，正如历史不会过期。


## 0. 问题陈述（round-16 wave-4 候选确认立项原文）

CLI YES 仪式本身满足 typed_yes ceremony 构造——若 tombstone 携带 confirmation_proof
（challenge 绑定 memory_id+内容 hash），derive human_authority 比 owner_delegated
**语义更真**：擦除确实是 human ratified 不是 delegated。当前形状下 attest
--confirm-erasure 仪式的人肉 YES 只产生一个 owner 签名的 tombstone——仪式的人肉
证据**被蒸发**：key 自己签名无法区分"人肉在场逐字确认"与"设备恶意软件持 key 自签"。
human_authority 的全部语义就是程序性差异（C-1d 诚实声明：密码学增量为零，差异
在程序证据）——而当前 tombstone 连这份程序证据都不携带。

## 1. 关键设计问题：proof 绑定什么——毁灭场景的内容绑定悖论

attest 的 proof 绑 content_sha256（明文 hash）——但擦除语义是**内容将被销毁**。
绑定一个即将不存在的内容的 hash，验证侧还能验什么？

**裁定候选（v0.1 主张）**：proof 绑定的是**毁灭对象的身份链**不是内容本体：
- memory_id + requested_up_to_revision + 所见内容 hash（若能解密——undecryptable
  时绑定`null`并明文标注"operator 在未读内容情况下确认销毁"——这本身是仪式
  质量证据，知情闸 vs 人肉闸的区分，destruction chain 第二环语义）
- purpose 字段独立取值 `erasure-confirm`（不复用 memory-attest——purpose 混淆
  会让 attestation proof 被重放成 erasure proof，跨用途重放必须结构性不可能）

验证侧语义：scan 验 proof 签名有效+signer=owner key+purpose 正确+绑定 memory_id
一致→derive human_authority。**内容 hash 不可验是毁灭语义的固有性质不是缺陷**：
销毁后无人能复核内容——这正是为什么毁灭权必须是 human 级，证据在销毁前固定。
verify-after-the-fact 的部分是"operator 确认过这个 memory_id 的毁灭"，不是
"operator 读过什么"——后者只有 operator 自己当时知道，proof-of-reading 程序
证据（若实施）同理随销毁不可复核。**honest statement：proof 证明的是确认行为
的存在与绑定，不是确认的质量**。质量证据（proof-of-reading）只活在仪式当下。

## 2. 仪式形状升级

attest --confirm-erasure 循环内：
1. 展示内容（现状保留）
2. YES 后 mint proof：`{nonce, memory_id, requested_up_to_revision,
   petition_binding, content_sha256_or_null, purpose:'erasure-confirm', channel:'local_cli',
   confirmed_at, signer_device_id, public_key_spki_b64}` owner key 签名。
   **petition_binding（v0.2 小C HIGH-1a）**：proof 绑定 petition 实例——
   binding=sha256(memory_id|requested_up_to_revision|petition 最新记录的 commit_txn_id)，
   跨 petition 重放结构性失败：对同一 memory 的新 petition 产生新 binding，
   旧 proof 永远失效。没有这条，一次仪式就是终身弹药——三年前的同意不是
   当下的同意，仪式证据的时效性就是其语义本体的一部分。
   **时效窗（v0.2 小C HIGH-1b）**：confirmed_at 距 scan 执行时刻超 24h 则 proof
   无效降级——仪式-执行本来是同会话动作，小时级窗足够。双保险分工：
   实例绑定防重放，时效窗防执行漂移。**重放防御闭合于全部维度**——
   用途（purpose）/对象（memory_id）/实例（petition_binding）/时间（时效窗），
   v2.2 消费者闭合的镜像教义："绑定闭合"
3. confirmErasure 携带 proof 进 tombstone payload（confirmation_proof 字段——
   bank.write 已有同名字段机制，复用不新建）
4. tombstone scan-time derive：owner 签名+confirmation_proof present+purpose正确
   →human_authority

## 3. tier 语义后果（权力面重勘）

round-16 两步走后 ACCEPT={human_authority,owner_self,owner_delegated}——
tombstone 升 human_authority 后：
- **联邦传播语义变化**：owner_delegated 在联邦可携带（cert 链跨设备可验），
  human_authority 同样可携带（ceremony proof 跨设备可验——'联邦权威只有仪式
  与证书两种形状'教义的两翼都用上了）。擦除 tombstone 的联邦效力不降反升：
  delegated tombstone 依赖 cert 链验证，ceremony tombstone 依赖 proof 验证——
  后者无 expiry/链深度问题
- **scan 消费者兼容**：EFFECTIVE_TRUST_TIERS 含 human_authority——petition
  gate/coverage gate 全部兼容无新洞（需探针验证）
- **误 mint 面**：仪式 proof 只在 CLI 物理仪式 mint——MCP 无路径（C-1b 纪律：
  MCP YES ceiling 是 owner_self），device-resident malware 威胁模型不变
  （C-1d 诚实声明本来就覆盖）

## 4. 攻击面预审（自咬）

- **proof 重放跨 memory**：proof 绑 memory_id——重放到别的 memory 绑定不一致
  fail-closed
- **proof 重放跨 revision 范围**：绑 requested_up_to_revision——扩大毁灭范围
  需新仪式
- **undecryptable 滥用**：operator 懒得分辨就全按 undecryptable 确认？——
  content_sha256_or_null=null 的 tombstone 在 scan 面可见"盲确认"证据，
  audit 可追溯；仪式质量是程序问题不是构造问题（与 proof-of-reading 同族）
- **proof 伪造**：需 owner 私钥——威胁模型不变（C-1d）

## 4.5 毁灭范围语义钉死（v0.2 小C MEDIUM-2）

结构事实：crypto-shredding 是 **per-memory 粒度**（shredKey 销密钥=全链死）——
requested_up_to_revision 的执行语义物理上不存在，proof 绑的 rev 范围不是执行
范围。明文裁定：**执行毁灭范围永远是整个 memory 全链**。proof 的 rev 绑定语义
因此重述为"operator 审查所见范围"的证据而非授权范围。由此产生漂移闸：
**petition 到执行之间 memory 生长=出现 operator 未审查的内容——执行 fail-closed
拒绝，重新审查后重新仪式**。但漂移闸必须 **trust-filtered 计数（v0.3 小C HIGH，
修稿引入伤的修正）**：只有自身 derive effective tier（非 revoked/非未 pin/
非敌对）的写入才计为"合法生长"。不设防的闸是永久毁灭否决权赠予任何写入者——
攻击者 bot 一字节垃圾 rev+1 即可永续否决 operator 的毁灭仪式，写入权（device_
verified 级）否决毁灭权（human 级）=权力倒挂，enforcement 不得惩罚防御者的
正确动作。operator 应对 griefing 的正路：识别→revoke 攻击设备→其写入 derive
revoked_untrusted→漂移闸免疫→仪式一次到位。毁灭权 scope 精确重述：
**未审查的合法内容不被授权毁灭；未审查的敌对内容不是内容，是证据**。

**denial-of-destruction 威胁模型段（v0.3 处方次补）**：anti-forensics/勒索持续化
场景下攻击者动机是阻止毁灭。缓解链：识别 griefing 写入模式（仪式后 immediate
rev+1 重复）→ revoke 攻击设备 → 漂移闸 trust-filter 免疫 → 仪式一次执行到位。
进 deployment note。

## 5. 实施分解

T1 proof mint 进 confirm-erasure 仪式（绑 memory_id+revision+content_hash_or_null）
T2 confirmErasure tombstone 携带 confirmation_proof
T3 scan derive human_authority 路径+purpose 字段验证
T4 探针：ceremony tombstone derive human_authority/跨 memory 重放 fail/盲确认
   证据可见/联邦传播后 tier 保持

## 6. 不做的事

- proof-of-reading 进擦除仪式（质量证据值得做但独立项——毁灭批次通常小，
  疲劳威胁模型弱于 attestation 批次，体量不匹配不硬搬）
- MCP 侧 YES 升级——ceiling 纪律不动
