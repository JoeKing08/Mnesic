# end-to-end 加密层设计 v0.1（B14 — 结构分析稿，待攻防未签署）

> 账本原文（round-9 咬H③）："记忆载荷在 MCP 层之上再加密，隧道边缘只见密文——信任转移问题的真解法"。
> 本稿第一职责：在动一行密码学之前，先裁决这个解法**对哪些信道物理成立**——
> 因为分析显示它在账面设想的信道上结构性不成立，而真正的可应用面在别处。

## §1 威胁模型重述（trust transfer 问题的精确形状）

隧道链：宿主（ChatGPT/Gemini/Claude 网页端）←TLS→ 隧道边缘（cloudflare/ngrok）←TLS→ 用户机器（mns mcp-http）。
TLS 在隧道边缘**终结**——边缘技术上能读全部明文：记忆内容+token。这是 trust transfer：
https 锁头含义是"传输加密"不是"无第三方"。

## §2 结构裁决：e2e 对网页宿主信道物理不可能

e2e 加密要有意义，解密端必须是宿主侧。逐条推演：

- **解密需要密钥+计算**。宿主侧的"计算"是模型本身——模型是 OpenAI/Google/Anthropic 的服务器。
  密钥给模型=给宿主厂——但威胁模型本来不包括宿主厂（它们是计费计算方，内容反正要喂给模型），
  威胁是**隧道边缘**。
- **网页宿主没有用户可控的解密点**。ChatGPT/Gemini/Claude 网页端全部是远端纯消费架构——
  连接器/MCP 客户端跑在厂商服务器，用户浏览器只是渲染壳。没有任何环节能替用户持钥解密。
- **让模型自己解密=安全剧场**。LLM 能做凯撒密码做不了 AES；任何模型可手算的密码学都不构成保密性。

**结论：账面设想的"隧道边缘只见密文"对隧道依赖型宿主（恰好是唯一用隧道的宿主类）结构性不成立。
CLI/应用端宿主（codex/claude-code/antigravity）是本地 stdio——根本不经过隧道，无需 e2e。**

## §3 但 e2e 的真应用面存在：device-to-device 复制/relay 信道

federation 复制、未来的 self-hosted relay（B15）、VPS rendezvous（B16）——这些信道的两端
**都是 mns 实例**，都持有设备身份密钥（Ed25519 身份+X25519 加密密钥对已存在）。
relay/rendezvous 是第三方基础设施时，e2e 是**唯一**诚实形状：

- relay/VPS 只见密文——零第三方信任终局的密码学一半（B15/B16 的传输层通吃）
- 现状考古：记忆载荷静止态已加密（per-entry keys），复制搬的是密文——**内容已保护**；
  暴露面是元数据（manifest/cert/txn 结构/时序/大小形状）+ 频道控制面
- e2e 层的增量价值=元数据+控制面加密+前向保密会话密钥

## §4 候选设计形状（未签署，攻防输入）

Noise-like 轻量握手（不做完整 Noise 框架，引用成熟库）：设备身份密钥做静态认证，
每次会话协商临时对称钥（前向保密），channel 绑定 device_id 对。
落点候选：`src/profile/local-offline/` 传输端口内——core 零触碰（教义）。
备选：直接 libsodium crypto_box_seal 族（每消息独立密封，无会话态，实现面最小，
前向保密弱一档但 relay 场景威胁窗口本来就小）。

## §5 网页宿主信道的诚实替代（非加密）

trust transfer 对网页宿主无解是物理事实，但敞口可以缩小（已部分存在）：
- egress redaction 已在（strict/standard/open）——敏感内容不出站是现有闸门
- 诚实文档化已是现状（TRUST TRANSFER 警告）。新增候选：egress strict 默认化讨论
- 终局解法其实是 B15 self-hosted relay 的**另一半**：relay 自建后隧道商出局，
  trust transfer 问题整体蒸发——e2e 是 relay 时代的加密，不是隧道时代的补丁

## §6 开放问题（攻防邀请）

①e2e 与 B15/B16 的依赖序——e2e 是否该并入 B15 一并设计而不是独立层？
②密钥轮换/设备撤销后的密文可解密性边界（ revocation 语义与复制场景已签名教义交互）
③元数据加密与依赖闭包调度的张力（传输层必须认知 artifact 依赖闭包——proto3 教义——
全加密后 relay 无法调度排序，闭包信息是否必须明文化？）

**状态：结构分析稿 v0.1，未签署未动工。等 B7 实施攻防闭幕后进本稿攻防。**


---

# v0.2 — 具体加密层设计稿（device-to-device 面，攻防输入第二稿）

> v0.1 结构裁决已签署方向：e2e 的真表面是 device-to-device 复制/relay 信道。
> v0.2 回答"具体怎么加"。前提实证：X25519 加密密钥对已在设备身份里（crypto-keys.ts），
> 且 pairing 仪式已交换 encryption_public_key——**密钥分发基础设施零新增**。

## §6 保护对象盘点（今天线上信道的明文暴露面）

federation 复制批次（writeWireBatch 帧）= 已加密载荷（per-entry 密文）+ **明文元数据**：
manifest/证书结构/txn 形状/文件名/大小/时序 + ferry 控制面头（device_id/ts/proof/filename/size）。
relay/VPS 位置能看到的：哪台设备给哪台发、多大、什么时候、什么文件名、批次内部结构形状。
**内容本身今天已经看不到**——e2e 的增量价值全部在元数据+控制面。

## §7 候选构造：sealed-envelope（ECIES 族，零新依赖）

每批次一个密封信封：
1.  ephemeral X25519 密钥对（每批次新铸——前向保密自然成立，无需会话态机）
2.  ECDH(ephemeral_secret, recipient_encryption_pubkey) → HKDF-SHA256 → AES-256-GCM 密钥
3.  明文 = 整个 wire batch（manifest+control headers+filenames+结构形状全部进盒子）
4.  线上形状只剩：`{version, ephemeral_pubkey, recipient_device_id, nonce, ciphertext}`——
   relay 能看见的只剩尺寸/时序/收发对（**物理不可约泄漏**，诚实认罪入册）

全部用 node:crypto 原语（x25519 ECDH/hkdf/aes-256-gcm v13+ 原生）——零新依赖，
构造是教科书混合加密（ECIES 形状），不发明密码学。

### 与 Noise-like 会话态方案的诚实比较

| 维度 | sealed-envelope（本稿候选） | Noise-like 会话 |
|---|---|---|
| 实现面 | ~150 行无状态 | 握手状态机+重放窗口+会话轮换 |
| 前向保密 | 每批次 ephemeral=天然 | 需密钥轮换纪律 |
| 重放防护 | 批次层已有 ack/dedup 幂等（复制天然容忍重放） | 需会话内计数器 |
| 依赖 | 零 | 外部库或自实现框架（都是债） |
| 元数据保护 | 同等（盒子内全保护） | 同等 |

sealed-envelope 在 relay 场景全面占优——store-and-forward 信道没有会话可维持，
握手态机是为一类不存在的交互形状付税。

## §8 应用面边界（哪里加哪里不加）

- **加密**：federation egress 全批次（relay 与直连统一加密——直连加密成本可忽略，
  统一形状避免"直连明文 relay 密文"的双形状审计面）
- **不加密**：UDP discovery 广播（它本来就只发 endpoint 提示无内容）；pairing 仪式本身
  （首次密钥交换的载体，自举问题——pairing 带外验证已经是信任根）
- **零触碰**：core 物理、artifact 签名体系（密封在签名之外/之内是正交层——
  本稿候选：先签名后密封，sign-then-encrypt，接收方解密后走既有验签路径零改动）

## §9 失败形状

- 接收方密钥 rotation 后旧批次不可解——诚实失败响亮（批次层 retention+重发机械已在）
-  downgrade 防护：v1 信封版本号+接收方拒绝不明版本响亮，禁止静默回落明文——
  **一旦加密上线，明文批次接收是异常事件必须响亮**（否则中间人剥加密=静默降级）
- 例外诚实：配对后首窗口期的明文批次过渡策略需要攻防裁决（硬切 vs 宽限期）

## §10 probe 计划（形状）

- EE-L1 正对照：密封批次 round-trip 解密+验签+ingest 全通——门存在
- EE-L2 relay 位置盲性：截获线上字节，manifest/filename/内部结构零可见（只剩 envelope 头）
- EE-L3 篡改即毁：密文/bit-flip 导致 GCM 认证失败响亮拒收
- EE-L4 downgrade 响亮：明文批次在加密上线后抵达=响亮异常不接受（或宽限期策略锁）
- EE-L5 错误收件人：B 的密封批次寄给 A=解密失败响亮不误入
- EE-L6 前向保密形状：两批次 ephemeral 公钥相异（批次独立密封）

## §11 开放问题（攻防入口）

1. sign-then-encrypt vs encrypt-then-sign——本稿选前者（验签路径零改动），
   后者让 relay 能验真（但 relay 根本不需要验真——它不是信任方）攻击面在哪？
2. 明文宽限期：硬切（加密上线即拒明文）还是 N 天宽限？硬切对 pairing 后首批次的
   自举时序有没有 deadlock？
3. ephemeral 密钥熵源失败/弱随机面——node:crypto randomBytes 失败模式下的行为
4. device encryption key rotation 仪式今天不存在——欠账还是本设计范围内？


---

# v0.3 — round-1 攻击吸收（小C 杀①密码学硬伤成立，假账伏法）

## 杀①伏法：sealed-envelope 无前向保密——认账而非修法

逐帧复核成立：sender-ephemeral×receiver-static ECDH 的保密性完全押在接收方静态钥上——
录制流量+未来静态钥妥协=全部历史批次可解，这正是前向保密定义要防的场景。
比较表"天然前向保密"一行是假账，伏法无辩护。

**裁决：认账不修法**——理由诚实明写：
1. 信封保护的对象是**元数据残面**（manifest/文件名/结构形状/控制面），不是内容本体——
   内容层有 per-entry keys 独立加密兜底，且 per-entry keys 不经此信道传输，
   静态钥妥协解开的信封里躺着的仍然是加密内容+暴露的元数据
2. 真 FS（ephemeral×ephemeral 双向 DH / Noise XE / X3DH 预钥族）需要会话态或预钥服务器——
   对 store-and-forward 信道（relay 场景恰恰无双向实时性）物理成本高到不成比例
3. **但暴露窗诚实化**：无 rotation 仪式=静态钥妥协暴露窗是全部历史无限期。
   本设计明写此为记账级代价，rotation 仪式立案独立债（开放问题④升格）
4. 比较表修正：FS 维度 sealed-envelope 是**劣势**不是占优——它赢的是实现面/依赖/无状态，
   不是密码学性质。账本不许再写反

**认账锁**：EE-L6 重写为小C处方——批次 A 的信封不可用批次 B 的派生材料解密（独立性锁）+
静态钥妥协剧情模拟（录流量后泄漏静态钥=历史可解——此 probe 恰好证明 FS 不存在，
作为**认账锁**存在：未来若有人升级真 FS，此 probe 必须翻转红，翻转即升级证据）。

## 伤①修复：构造钉死（教科书精确引用）

1. **HKDF context binding**：info = "mns-e2e-v1" || recipient_device_id || ephemeral_pubkey ||
   sender_device_id——跨协议/跨收件人/跨信封密钥混淆面焊死
2. **AAD**：GCM additional authenticated data = 信封头全文（version || ephemeral_pubkey ||
   recipient_device_id || sender_device_id）——头篡改=认证失败响亮拒收，归因清晰
3. **派生构造写死**：单次 ephemeral-static ECDH（sender ephemeral × receiver static），
   HKDF-SHA256 extract+expand 32字节 AES-256-GCM 钥，nonce 96bit 随机（每信封独立，
   密钥每信封独立=nonce 复用不成议题）。无 static-static 混合（那个加的是密钥协商
   相互性不是保密性，对本威胁模型无增量）
4. 引用基准：ECIES 混合加密教科书形状（ECDH+KDF+AEAD compose），node:crypto 原生原语，
   不发明密码学——每步都是标准化构件的教科书组合

## 开放问题裁决吸收

①sign-then-encrypt 签署入本体（encrypt-then-sign 反泄签名者身份的洞察并入——relay 不需要
验真，暴露签名元数据是纯成本零收益）②**per-peer 棘轮降级防护采纳**：收到某 peer 首个加密
批次后该 peer 明文批次=响亮异常拒收；配对自举期天然豁免，无死锁无全局宽限期③randomBytes
失败=抛异常非议题结案④rotation 仪式升格独立债入册，暴露窗认账联动杀①。闭包排序伪问题
结案（ferry 构造序+接收端乱序容忍是既有性质）。

## probe 计划终稿（round-1 修正版）

- EE-L1 正对照：密封批次 round-trip 解密+验签+ingest 全通
- EE-L2 relay 位置盲性：截获字节 manifest/filename/结构零可见
- EE-L3 篡改即毁：密文/AAD bit-flip=GCM 认证失败响亮拒收
- EE-L4 per-peer 棘轮：某 peer 加密首批次后其明文批次=响亮异常；未加密 peer 明文照旧（无全局硬切）
- EE-L5 错误收件人解密失败响亮
- EE-L6 认账锁：批次间派生材料独立+静态钥妥协剧情=历史可解（FS 不存在的证据锁，未来真 FS 升级时此锁必须翻转）


---

# v0.4 — round-3 杀①伏法：账本纠正+混合收窄采纳（小C 处方③）

## 账本重写（认错严重度的认账是粉饰——伏法无辩护）

码证核实成立：
- replication.ts:182 `keywrap/.wrap.json` 是 born_sealed 复制 artifact——**entry keys 经此信道传输**，
  "不经此信道"是事实性错误
- keywrap.ts:8 实证——keywrap 构造正是 ephemeral-static ECDH×接收方静态钥，
  **与信封押同一把钥**

死亡链正确版本：录流量→静态钥妥协→信封开→keywrap 同钥开→entry keys 裸→
**复制过来的全部记忆内容明文**。基数每一批复制过的记忆，暴露窗全部历史无限期。
严重度=内容级不是元数据级，v0.3 的认账账本错两个量级。
级联保密性家训入册：**多层加密押同一把钥，层数是装饰不是纵深**。

## 三选一裁决：③混合收窄采纳

- envelope 维持 v0.3 形状护元数据——静态钥加密对元数据残面可接受（此认账在正确账本上成立）
- **keywrap 分发升级一次性预钥信道**——FS 成本收窄到唯一真正需要它的面：密钥材料

## 一次性预钥机器设计（X3DH 去交互化——非交互真 FS）

### 供给侧（接收方）
- 设备预铸一批一次性 prekey（X25519 对，建议 100 枚/批），**设备身份钥签名**成
  prekey bundle artifact（born_sealed，经复制信道公开分发——prekey 公钥公开无妨，
  它们只能用于加密给接收方，不能用于解密）
- prekey 私钥存可粉碎独立文件（prekey-store.json，0600），**消费即擦除**——
  擦除是 FS 的全部意义：私钥没了，录制的流量对静态钥妥协免疫

### 消费侧（发送方）
- 分发 entry key 时从接收方 bundle 取一枚**未使用** prekey：
  ECDH(sender_ephemeral × receiver_prekey) → HKDF（info 绑 version+双 device_id+
  prekey_id+ephemeral_pub——比 v0.3 更严的 context binding）→ AES-256-GCM
- prekey_id 入 wrap artifact 头（AAD）——接收方按 id 找私钥解密，用后擦除
- 相互性：wrap 仍由发送方身份钥签名（认证不变）；接收方真实性由 bundle 签名链保证

### 生命周期与诚实失败
- **prekey 耗尽=loud stall 永不静默降级**：bundle 低于水位（如 10 枚）触发补充仪式
  （接收方自动铸新批签名发布）；耗尽期间新 keywrap 分发暂停并响亮告警——
  **降级回静态钥包装在构造上不存在**（否则降级剥蚀面复活，棘轮教义同构）
- 消费幂等：同一 prekey 不得二次使用（发送方记账已用 id，接收方擦除后重复投递
  =解密失败响亮——at-least-once 重投同一 wrap 用同一 prekey_id 不受影响，
  因为擦除发生在首次成功解密后……不对，逐帧重审：接收方解密成功即擦，
  重投的同 id wrap 无法再解=dedup 层必须在解密前完成。ack/幂等机械既有，
  wrap artifact 按内容哈希幂等——重复抵达在 ingest 幂等面吸收不进解密路径）
- bundle 签名防伪：伪造 bundle=验签失败响亮；prekey 供应投毒（攻击者发假 bundle
  耗尽发送方信任）——bundle 只有接收方身份钥签名才被接受，攻击者无法伪造；
  但攻击者可以**抢夺性消费**（用真 bundle 的 prekey 发垃圾 wrap 迫使擦除）——
  可用性面诚实入表：prekey 消耗速率监控+告警，物理不可约（与写侧配额内 vandalism 同族明签）

### 成本诚实
预钥机器=铸批/签名/发布/消费记账/擦除/水位补充——几百行级新机制，
全部在 memory 应用层，core 零触碰。

## EE-L6 认账锁按正确严重度重写

- envelope 面（保留认账）：静态钥妥协→元数据可解——认账锁维持，对象=元数据
- **keywrap 面（升级后零认账）**：prekey 消费擦除后，静态钥妥协+录流量→
  已消费的 keywrap **不可解**（prekey 私钥已灭，ECDH 无法重演）——这是正向 FS 锁
- 边界probe：未消费的 prekey 私钥随设备妥协同时泄漏=该批未消费 prekey 保护的
  （尚不存在的）未来 wrap 无防护——但已消费已擦除的历史不受影响。此边界明写，
  FS 的保护粒度=擦除先于妥协

## probe 增补

- EE-L7 prekey FS 正锁：消费擦除后模拟静态钥妥协，历史 keywrap 不可解
- EE-L8 耗尽响亮 stall：bundle 耗尽后新 keywrap 分发暂停+告警，无静默降级
- EE-L9 bundle 防伪：伪造/替换 bundle 验签失败响亮
- EE-L10 消费唯一性：同 prekey_id 二次使用拒绝；重投幂等在解密前吸收
- EE-L11 抢夺性消费告警（可用性面监控锁）

## 状态：v0.4 被 round-4 两咬命中——见 v0.5。


---

# v0.5 — round-4 两咬伏法（实施级生死细节，逐帧复核全成立）

## 咬①修复：擦除时序钉死为不变量——解密→持久化→擦除，顺序线是 losslessness 的命

v0.4"擦除发生在首次成功解密后"留下的崩溃窗口逐帧复核成立：解密成功→entry key 未落盘
→擦除 prekey→崩溃=这条记忆对这台设备永久不可读。密码层 losslessness 破洞。修复为
**不变量**（spec 级，实施者违反即 bug）：

**擦除顺序不变量：解密 → entry key 持久化落盘（fsync 级，与全库落盘纪律同档）→ 只有此后才擦除 prekey 私钥。**

全崩溃点审计闭合：
- persist 前崩溃——prekey 私钥还在，重投的 wrap 可解，losslessness 不破
- persist 后、擦除前崩溃——重投被 dedup 幂等吸收（wrap 内容哈希已在解密前记账），
  prekey 在下次成功 ingest 确认后擦除——重复擦除幂等（擦已擦=空操作）
- 直觉顺序（先擦后存）确实是实施者最容易写反的方向——spec 钉死正是为此

边界句补全（小C）：**擦除不仅要先于妥协，还必须后于持久化**——两条偏序合起来才是
完整不变量：persist < erase，且 erase 生效后 compromise 不再追溯。

## 咬②修复：跨发送方碰撞——构造性不相交选取序采纳（修法 (a) 零协调版）

birthday 复核成立：100 枚池两发送方各取 10 枚碰撞概率过半=常态不是边角，
且同 prekey 双用=同包装钥多消息 AES-GCM 教科书事故面。伏法无辩护。

**round-5 数学纠错（小C 自首，处方伏法链倒灌一级）**：hash 排序选取的碰撞率与纯随机
**完全相同**——每个 sender 的排序等价于对同一池的独立随机置换，两个独立随机 10-子集
期望交集 1 枚，零改善。"构造性错开/不相交"是假命题（round-4 双伏法：开错药方+吃错药，
家训入册：**处方也要过数学复核，签署双方都要算**）。

round-5 救赎发现：**其实不需要分片——承重墙本来就在接收方终裁**。逐帧重审：同 prekey
被两 sender 选中的瞬间什么都没有发生（wrap 还没投）；密码卫生事故只在两 wrap 都被
**解密**时发生——而接收方消费唯一性记账让第二人永不解密（响亮拒绝+rewrap 自愈）。
所以 sender 侧选取只是**碰撞频率**问题不是安全问题。诚实频率账：随机选取下跨 sender
碰撞期望低个位数百分比每批，碰撞成本=一次响亮 rewrap 往返，自愈机械点火在案
（rewrap_request 广播本来就为此族场景存在）——**明签为可接受可用性成本，v1 不上分片
机器**。真分片的样子记录在案备查：每枚 prekey 按 hash(prekey_id) mod M 固定归属槽位、
sender 只用自己槽位（hash(sender_id) mod M）——每枚 key 构造上只有一个主人那才叫
不相交；若未来频率成本变痛，这是优化路径不是缺陷修复。

接收方终裁语义重申（不变量2的正身）：同 prekey_id 首达者用，次达者无论何种原因
=响亮拒绝+触发 rewrap_request；同 prekey 永不被两个不同 entry key 使用——因为
接收方拒绝第二人解密。

## 记账级吸收：初始 bundle 时机钉死

**pairing 仪式产物清单增加初始 prekey bundle**——新设备 pairing 完成即铸首批签名发布，
stall 窗口在构造上消灭（不存在"已配对但无 bundle"间隙）。pairing 后补铸/rotated
设备的再发布走同一机械。

## 状态：v0.6 终签候选（round-5 数学纠错并入）——四条不变量全文：

1. 擦除顺序：解密→持久化（fsync）→擦除，顺序不可逆
2. 选取序任意（hash 排序保留为确定性 convention 但**无碰撞改善**），跨 sender 碰撞数学上不可构造性消除——安全性由接收方消费唯一性终裁保住，碰撞成本=稀有 rewrap 往返明签
3. 耗尽=loud stall，降级回静态钥路径构造上不存在
4. FS 保护粒度=擦除先于妥协且后于持久化

probe 计划增补：EE-L12 擦除时序崩溃注入（persist 前杀进程=prekey 在可解；persist 后
擦除前杀=dedup 吸收）；EE-L13 跨发送方碰撞终裁（两 sender 同池碰撞发生时接收方响亮
拒绝次达者+rewrap 自愈——锁的是终裁不是不相交，不相交在数学上不存在）；EE-L14 pairing 初始 bundle 存在性。

---

## implementation round-1 absorption (2026-12-24, xiaoc attack + xiaob fixes — writeback per doctrine)

implementation-review of part-1 (sealed-envelope) surfaced two kills and two wounds, all fixed and probe-locked; part-2 (prekey channel) implementation surfaced one design-gap deviation honestly recorded for adjudication:

**kill-1 (matrix hole)**: the relay receive path was implemented with zero envelope awareness — sealed mail would have landed as ciphertext into the orchestrator, and the downgrade ratchet could be routed around by transport selection. fixed by extracting THE shared envelope pipe `processInboundPayload` — direct and relay receive paths run one implementation (never two hand-written copies that drift). relay-path rejection consumes the mail loud (permanent failure shapes: tamper/wrong-recipient/downgrade) — losslessness-safe because the sender's outbox retention carries the bytes until ingest evidence. probe: real-relay cross-cell lock (sealed through relay lands as opened plaintext; ratchet bites on the relay transport; plaintext-after-sealed rejected+consumed).

**kill-2 (fail direction)**: the single-JSON ratchet failed OPEN — power loss mid-write reads back as an empty table = total amnesia = every peer's plaintext window reopens. fixed as JSONL append-only with torn-tail tolerance (the rep-ack-ledger pattern): corrosion localizes to the torn line, intact lines still bite.

**wound-1 (sniff false positive)**: substring sniffing would route legitimate memory content literally containing `"mns_e2e":1` into the opening path where it dies loud and loops forever. fixed as full-shape validation (parse + all fields present). false positives are now constructively absent for accidental content.

**wound-2 (post-seal inflation overflow)**: sealing inflates ~1.5-2x; a near-cap batch crosses PAYLOAD_CAP post-seal and dies at the receiver. fixed as fail-fast local loud error at egress (diagnosable at the device that can act).

**part-2 implementation deviation (written back for adjudication, not silently adopted)**: the signed design is silent on peers with NO bundle at all (paired before prekeys existed / bundle not yet replicated). implementation: static wrapping proceeds but is loud-logged every time as LEGACY migration state. exhaustion of a known bundle is the signed loud stall (no downgrade). this asymmetry (legacy absence tolerates, presence-then-exhaustion stalls) is the honest reading but adversarially adjudicable.

**part-2 implementation shapes**: bundle artifact rides replication as `keywrap/prekey-bundle.<device>.bundle.json` through the existing born_sealed key_wrap channel (no new ceremony). replenishment ignites at consumption time crossing the waterline (20/100). pairing ceremony mints the initial pool at both completion paths. erase-ordering invariant implemented as two-phase API (loadPrekeyPrivate side-effect-free / erasePrekey post-persist only); the conflict-throw path never reaches erase. probes EE-L7..L14 all green first-run.
