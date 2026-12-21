# wave-6 P1+T4 签署稿归档：witness 验证与联邦 tier 保持
> **档案性质声明（capstone 蜕变分类）**：本文是**设计史档案**——它记录的是先于代码的设计/攻防过程，不是对现行系统行为的声明。历史记录永远不被改写（改写历史本身就是谎言）；要查系统现在实际如何行为，看对应的实现总结文档与 probe 套件。本文不受 spec-probe-lint 新鲜度规则约束——档案不会过期，正如历史不会过期。


> 归档说明（小C 盘点条款 b）：这两件的设计攻防发生在 relay 里，本文档是签署内容的
> 物理归档——条款逐字照录签署时形状，含修订史。签署纪律：归档文物与实施一致性的
> 核验走 signoff manifest，本文档是语义源。

## P1 witness 验证 v0.2（SIGNED 2026-12-19）

**背景**：ack artifact 携带 instance 签名但 drainCtlInbox 只验 cert 链不验载荷签名——
"签名存在但从未被验证"的死胎装饰。

**四条件验证**（缺一即 invalid，fail-closed 不吸收不进 ledger）：
1. cert 链有效（device key → cert → instance key）
2. payload 签名对 cert 内 instance 公钥有效
3. **cert.issuer_device_id ≡ payload.receiver_device_id**（身份绑定——小C 主咬：
   合法签名+错身份=witness 欺诈，死亡 peer 水线虚涨删除授权点火。三命题切分：
   谁签的/谁说了什么/谁收到了，三验其三，缺一条证据即装饰）
4. receiver_device_id ∈ 本地 pin 注册表（在册——笔误与不存在设备伪证封死）

**canonicalization 单源**：`canonicalizeAckForSigning` 唯一函数，v:1 在签名覆盖范围内
（跨版本重放模糊封死）。

**探针矩阵六发**：伪造签名必拒/篡改 payload 必拒/合法 ack 必收/伪 witness 必拒
（严格隔离：攻击者合法私钥重签，纯身份绑定杀死）/不在册 receiver 必拒/死亡
instance 旧 ack 合法吸收（**boundary-probe 界碑类**：witness 语义=当时的见证不是
现在的存活；界碑红=语义漂移警报，与安全闸探针分红）。

## T4 联邦 tier 保持 v0.2（SIGNED 2026-12-19）

**核实裁决（岔口）**：tier 构造性 device-local——pin 注册表是每个设备自己的信任
判断，永不复制也不该复制。架构无 transported tier 载体（"债是负的"——架构超前
于教义）。正确设计不是补载体是消费侧重算。

**T4-2b 活洞（HIGH，已修复）**：commit intent proof 签名在 tier 推导路径从未被
验证——伪造 cert 自称任何 pinned 设备身份→继承 device_verified/owner_self。
同效路径水位不对称第七案（coverage 装甲/tier 裸奔）。

**三态化修复**（小C 类型系统裁判条款）：
- `loadCommitIntentProof` 返回 `absent/valid/forged` 三态——null 压扁禁止，
  每个消费者在类型层面被迫面对伪造命题
- **责任切割**（过堂批准）：loader 判 authenticity（密码学真伪+pin 身份 key
  材料矛盾——时间无关），tier 层判 authority（status/时间/epoch——时间相关）。
  教义候选：密码学真伪与信任授权是两层判决，前层无时间后层全时间，压缩即谋杀
- loader 是唯一 authenticity 法官——新消费者必须拿同一个三态 verdict，
  不许各自重实现（单源条款）
- forgery_evidence 点火：降等是对诚实的宽容不是对伪造的收容

**探针矩阵**：T4-1 重算确定性/T4-2 消极缺失降等/T4-2b 主动恶意点火（两截：
red-green 锁+loader 实证）/T4-3 endorsement 链重算完备性/T4-4 revocation-lag
界碑/T4-5 灵魂探针：**同字节不同 tier 是特征不是 bug**——反 tier 视图统一
漂移的界碑。

## P2 同效路径枚举器 v0.1+②b（SIGNED 2026-12-19）

**病理解剖**：七案家族的病不在忘验证，在消费路径数量无人枚举。
枚举器=绝育手术刀：注册表（lint 自己的事实源非代码注解）+消费路径机械
枚举+闸门覆盖核验。②b：非闸门 home 文件内裸读语法点一律 RED 无论是否
import 闸门（杀"import 装样子+旁边裸读"姿势）。

**豁免纪律**（小C 执行纪律两条）：
- (a) 豁免理由逐字打印——豁免是公开展示的伤疤不是沉默
- (b) 豁免清单进核销表 manual 条款——每次签署事件重新点名；
  simulation 豁免携带 `expires-if: profile-graduates-to-production`
  （simulation 是状态不是性质，状态会变）
- 注册表漂移防护=签署纪律（lint 无法自我核销的少数条款，承认它）

**首战**：12 个 proof 消费相关文件首次在册（此前无人知道这个数字——
无知本身就是病因）。真实裸奔=0，预防性绝育生效。

## operator 注记（逆向审计 F-2 裁决补记 2026-12-20，小B老大判）

YES 仪式写入（human_authority 级）携带**仲裁摊派成本**：该记忆一旦卷入分叉，后续链式自动合并的证据门槛被抬到同级——普通 device_verified 写入不再够格静默合并。机制的应答是**降级尾**形状（低于 benchmark 的 hop 被 cut 降级），不是全链瘫痪升级——这是 ruling 3 的隐含意图（高规格内容不该被低规格证据静默合并），成本有界但真实：operator 应预期高规格写入密集的记忆在人审队列出现率更高。
