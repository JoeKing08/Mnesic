# presence/claim 协调原语设计稿（proto3.1 wave-3）v1（小C首轮五咬吸收）

## 0. 立案语义（不变）

多 agent 协调的两块基石目前是**借用**的：presence 无原语，claim 借 coordination
category + valid 窗口模拟。borrowed semantics 的代价：agent 死活无可信信号；
claim 是租约却装永久记忆语义。

## 0'. v1 小C首轮吸收清单
- CRITICAL-1 身份绑定：presence/claim 的 identity 是**签名者不是 payload 字符串**——
  self-signed 原语（§1.5/§2.4 新增）
- HIGH-2 post-dated 心跳：round-12 时钟操纵防线明文援引+降级语义（§1.6 新增）
- HIGH-3 supersede 不压缩：P1(a) 否决，心跳改 **event sidecar 非记忆存储**（§1 重裁）
- MEDIUM-4 lease reader-cap + anomaly 标注（§2.2 修订）
- MEDIUM-5 round-10 per-signer 配额明文援引（§2.5 新增）

## 1. presence 原语

**定义**：presence 是 agent 实例的心跳证据链。**死亡不是写出来的，是心跳停止后
TTL 过期推导出来的**；injection 措辞永远 evidence-shaped（'last heartbeat X ago'）
不是 truth-shaped。

### 1.1 存储裁决（v1 重裁）：event sidecar 非记忆存储

v0 P1(a) 被小C否决：supersede 链只压缩 live tip，历史链随心跳单调无限增长且全部
lossless+联邦复制放大——诊断的存储洪水一滴没少。重裁：**心跳不是记忆**。
记忆的定义是 lossless 持久事实；心跳是按设计易腐的证据，它的存在理由就是被
超越和遗忘。心跳进 **coordination sidecar**（append-only 事件流，与 memory bank
同机不同域）：
- 每个 instance 一个 stream 文件，append-only，TLS 级剪裁：只保留最近 N 跳
  （比如 100）+ 一个压缩摘要行——剪裁是 sidecar 域的合法语义不是 destruction，
  因为心跳从未承诺持久
- **sybil 准入（v1 小C MEDIUM-7）**：instance 身份生成零成本，stream-per-instance
  意味着文件数无界——presence stream 仅接受**已知 instance**（cert 链可溯到已 pin
  设备的 instance；operator 注册亦可）。未知 instance 的 presence 进 quarantine 区
  不进 fencing 计算：presence 的语义消费者是协调决策，未知 instance 的活性证据
  本来就零价值，quarantine 只作攻击证据可见
- 联邦复制语义待裁：sidecar 是否复制？presence 的跨设备可见性正是多机协调的
  存在理由——**复制但保持 sidecar 域**（不进 memory bank 的 lossless 永存语义），
  复制剪裁窗口一致。这是 v1 最重的一个语义决断：presence 是**有意易腐的
  联邦证据**，memory bank 的 lossless 教条不适用——教条的对象是记忆不是心跳
- 审计价值的保留：压缩摘要行携带'instance X active window [first,last]'——
  协调史可审计，心跳尘不永存

### 1.2 P2 reader-judged TTL（不变）

writer 写'我心跳于 T'，reader 用本地时钟决定新鲜度。

### 1.3 P3 不进 associative recall（不变）

### 1.5 身份绑定（CRITICAL-1 吸收）：self-signed 唯一合法形状

presence 记录的 signer device key **必须就是该 instance 自己的密钥**：
- instance 只能写自己的心跳——用自己的 cert/密钥签名自己的 presence
- 跨 instance 代写 zero legitimate use case：signer ≠ 声称 instance 的 presence
  记录是**伪造证据本身**，scan 层 fail-closed 排除+audit 标注
  （它不是心跳，它是某人试图伪造心跳的证据——作为证据保留，作为心跳无效）
- 僵尸复活攻击链由此关闭：受害者死后攻击者无法生产受害者签名的心跳
  （密钥随 instance 死）——攻击形状A数学上死亡
- claim 同构：claimer identity ≡ signer identity（§2.4）

### 1.6 post-dated 降级（HIGH-2 吸收）：round-12 防线明文援引

心跳的 T 是 signer-claimed 不是事实。reader 侧 skew tolerance（10min 与 round-12
同窗）：future-dating 超窗的心跳**降级为 clock-manipulation 证据**——它依然是
证据（证明该 instance 在操纵时钟或时钟已坏），但不是活性证据：fencing 不计入
'last heartbeat'，injection 标注'clock-manipulation evidence from X'。
预谋性死后延寿通道关闭。

## 2. claim 原语

**定义**：claim 是任务所有权的租约证据。

### 2.1 C1 lease 必须携带（不变，fail-closed 缺失拒收）

### 2.2 lease boundedness（MEDIUM-4 吸收）：reader-side sanity cap

writer 写多长是自由，reader 信多少是判断——与 P2 同构。lease 超过 30 天按
30 天计 + anomaly 标注进审计面。无界 lease = 没失效的漏洞关闭。

### 2.3 C2 fencing 经由 presence（修订明确化）

claim 有效性 = lease 时间窗 ∧ 持有者 presence 链活性。injection 措辞
'claim by X (last heartbeat N min ago)'——接收 agent 自己判断，
机制给证据不给结论。

### 2.4 身份绑定（CRITICAL-1 吸收）

claimer identity ≡ signer identity——代他人写 claim 与代写心跳同罪，
fail-closed + audit。

### 2.4' trust tier 同门（v1 小C LOW-8）

presence/claim 证据 tier 适用 **COORDINATION_TRUST_ALLOW 同门**：revoked 排除、
unverified_import 不计入活性/所有权证据。继承关系明文写出，不留布线层默认。

### 2.5 洪泛配额援引（MEDIUM-5 吸收）

round-10 per-signer 配额**明文覆盖** mem:presence/claim 类别——coordination
写入速率审计（>5/小时形状告警）对两类原语同样生效。继承关系写出来，
不留布线层默认。

### 2.6 C3 claim 冲突不进 arbitration（不变）

## 3. 与现有体系的关系（修订）

- coordination categories 保留——claim 原语是 category='claim' 的形式化升级
- presence **不进 memory bank**——event sidecar 独立域，有意易腐的联邦证据
- distiller 压缩欠账条目**撤销**——心跳不进 lossless 域后压缩需求不存在，
  sidecar 自带剪裁

## 4. ## 机制担保谓词的如实声明（v1.1 小C裁定注记）

**claim 机制担保声称的归因（谁在何时声称了什么），不担保声称的语义真值
（该声称是否对应正当所有权）。** '我是 X' 可以密码学验证，'我拥有任务 Y'
无法密码学验证——'拥有'不是密码学谓词，这是本体论差距不是实现差距。
文本形态的语义伪装（代表他人 claim / 虚构任务对象）超出机制防御面，
由 agent 层协商与 operator 审计承担。与双轨分数/evidence-shaped injection
同族：**机制必须如实声明自己担保的谓词是什么**。

诚实边界（不变+一条）

- （原四条不变）
- sidecar 剪裁意味着 presence 历史**设计上不可完整审计**——这是有意易腐的代价，
  与 lossless 教条的交易必须明说：我们选择心跳可腐，因为心跳的真相价值密度
  随时间指数衰减而存储/复制成本线性累积
