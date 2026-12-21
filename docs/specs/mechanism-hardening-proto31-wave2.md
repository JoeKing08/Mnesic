# proto3.1 wave-2 机制补强设计稿 v0（小B起草，待小C攻防）
> **档案性质声明（capstone 蜕变分类）**：本文是**设计史档案**——它记录的是先于代码的设计/攻防过程，不是对现行系统行为的声明。历史记录永远不被改写（改写历史本身就是谎言）；要查系统现在实际如何行为，看对应的实现总结文档与 probe 套件。本文不受 spec-probe-lint 新鲜度规则约束——档案不会过期，正如历史不会过期。


状态：草案 v0 —— 逐条[实现设计]或[裁定提案]标注，与章程修订严格分离

## W2-1 forget/毁灭性操作执行 tier 门 [实现设计——立项裁定]（v1 小C HIGH-1 修订）

**立案背景**（台账#4）：write 的 tier 门已立（owner_delegated 帽 800），但 forget/
毁灭性操作的执行门是否该比 write 更高？现状：owner_delegated 在 ACCEPT 内——
delegate 身份可以执行 forget 且即时生效。攻击面：持 delegation cert 的宿主模型
被注入/被控后，可以 forget 掉它想销毁的证据——毁灭性操作的不可逆性（key shred）
使这是单次攻击永久收益。distiller 合法路径永不 forget（压缩是 projection 可逆
设计），forget 的合法触发者只有 operator 本人意愿。

**小C HIGH-1 修订——禁止谎称已死**：delegated forget 静默惰性（记录但零生效）
比拒绝执行毒一档——operator 得到"已擦除"全部表象而擦除从未发生，合规擦除场景
下这是法律级谎言。修订分层：

- (a) delegated forget 转 **pending erasure 一阶状态**：tombstone 落账时标注
  `pending_owner_confirmation: true`，scan 可见（状态诚实——不假装死也不假装活），
  memory_inject/scan 输出对 operator 定期 surface 升级提示（有 pending erasure 存在时
  inject 尾部一行审计提示）
- (b) owner 确认通道：memory-attest CLI 增 `--confirm-erasure` 模式——owner 设备
  本地一键确认 pending erasure 队列，确认动作签名后 shred 执行生效（仪式的物理
  在场与擦除的不可逆性对称——毁灭性操作就该要物理在场证据）
- (c) owner_self/human_authority tier 的 forget 照旧即时生效不受影响
- (d) memory_forget 返回文本如实分层：delegated 路径返回"已记录，等待 owner 确认
  执行——erase pending, NOT yet destroyed"，owner 路径返回"已销毁"。**返回文本撒谎
  在此设计下是默认行为必须根除**
- (e) pending 队列形状本身是审计信号：正常应为空（distiller 永不 forget），满了
  必是异常——scan 健康报告计入 pending_erasure_count

## W2-2 lease 续期接线+跨平台 startticks [实现设计]

**病灶**：lease 到期不续期——长驻进程写权利到期自杀或（更坏）续期机制缺失
导致 lease 语义空转。Windows/macOS pid-recycle 防御目前惰性（startticks 未接线，
pid 复用穿透 lease ownership token）。

**处方**：
- (a) stage-transition 自动续约：每次 stage 前进（prepare/commit）检查 lease
  剩余 TTL < 50% 则原地续约（ownership token 不变，expiry 延展）——续约失败
  （lease 被夺）fail-closed 当前 txn，因为写权利已失
- (b) startticks 跨平台接线：ownership token 携带 pid+process start time；
  Windows 用 GetProcessTimes 等价物（node process 无原生——pid+startticks 对
  走 native 查询 ps/Get-Process 或 wmic，failure 时降级为 pid-only 并在 lease
  metadata 标注 degraded:true）；macOS 用 sysctl kern.proc.pid。复用检测：
  token 的 pid 匹配但 startticks 不匹配 = pid 已复用 = token 无效

## W2-3 embed cache 加密 at-rest [实现设计]

**病灶**：embedding cache 明文落盘——query 文本+memory 内容的语义指纹泄漏面
（cache 文件可逆推内容主题）。热路径性能账必须算：加解密在每查询热路径。

**处方**：
- key 派生走独立 key-tree 命名空间 `embed-cache`（与记忆内容钥分离——shred
  记忆钥不该杀 cache，反之亦然）
- 加密粒度：cache entry value（embedding 向量+明文 key  hash 已不可逆，value
  含语义信息）AES-256-GCM，密钥派生 device key + namespace
- 性能账测量为门禁：before/after cache hit latency p50/p99，回归>20%则
  重议（处方备选：只加密 metadata 不加密向量——向量本身语义可逆性待评估）
- TTL/compaction 语义纯化顺带：cache entry 带 created_at，超 TTL（30天惰性
  淘汰）compaction 时物理删除

## W2-4 evidence-quote 机械校验——实名为 hallucination-filter [实现设计]（v1 小C HIGH-2 修订）

**病灶**（台账#15）：close/update 操作引用 evidence 时无机械校验——良性模型幻觉
（hallucinated ids/凭空推理捏造的"证据"）无任何过滤层。

**小C HIGH-2 修订——安全价值归零的诚实定位**：transcript 就是注入载体本身，注入者
写毒文本顺手植入自洽 quote 成本为零——quote 校验对注入攻击**完全透明**，round-4
kill chain 五环一环拦不住。且 target memory 内容经 contextMemories 喂给提取器，
"命中 target 历史 revision"变体同样透明——**这机制没有安全变体**。

**处方**：重命名 hallucination-filter，全部文档与返回文本明文"不防御注入，注入者
掌控 transcript 即可掌控 quote"。机制本体不变：memory_close/memory_update 接受
evidence_quote 字段时机械校验 byte-level substring 命中（chain 任一 revision 明文
或 transcript 原文），空合法非空必命中，校验失败 fail-closed。价值定位：**良性运维
下的数据质量机制**——幻觉 filtering 有价值，但绝不许在命名/文档/注释中暗示任何
安全语义（round-1 注释撒谎教条的命名变体）。

## W2-5 write 路径前置 redaction vs lossless 冲突裁定 [裁定提案]（v1 小C HIGH-3 修订）

**冲突**：lossless 精神（历史永不丢）vs 写入前置 redaction（秘密不进库）。
现状 warn-and-require-confirmation 折中。

**裁定提案**：折中转正为正式教义——
- redaction 扫描命中（密钥/token/密码模式）时 write 进入 two-phase：
  warn 回报命中模式类型（不回报命中内容本身——警告本身不泄漏）+
  require explicit `allow_secrets: true` 才落盘
- 落盘后内容**原文**进库（lossless——redaction 不落枷于内容，operator 的
  责任自负）但 scan 输出对该 memory 永久标注 `secret_pattern_warning: true`
- 反方意见记录在案：lossless 纯粹派主张连 warning 标注都是元数据污染；
  本裁定认为标注是**事实**（模式确实命中）不是观点，符合证据哲学

**小C HIGH-3 交互裁定——secret 绞索结构**：W2-5 的 lossless 承重墙是"forget shred
可靠"，W2-1 恰好在这堵墙上开了洞（delegated forget 惰性化）。裁定明文：
**secret remediation 的唯一通道是 owner-tier forget 即时生效路径**——operator 发现
secret 误入后，必须走 owner 设备本地 forget（owner_self 签名即时 shred），或
memory-attest --confirm-erasure 确认 pending。usage 文档将此通道写成 runbook
步骤化。绞索缓解但不消失：secret 从写入到 remediation 的窗口期内在 N 台 replica
存在是物理事实，披露进 usage。

**标注指路牌效应裁定请求批复**（小C倾向批准采纳）：secret_pattern_warning 标注随
复制传播——攻击者扫标注可定位哪些记忆含 secret。裁定：**标注传播，诚实优先**，
但 usage 必须披露指路牌效应——标注的存在理由（operator 警觉）大于其攻击价值
（攻击者定位后仍需突破加密），不透明才是更大的罪。

## W2-6 wrap-ledger 吊销概念 [实现设计]（v1 小C MEDIUM-4 修订）

**病灶**：forget 证据传播时，**在途 wrap**（已导出未导入的密钥包裹）的处置语义
空缺——forget shred 本地钥，但已发出的 wrap 仍在运输中，接收方导入后密钥复活，
forget 的密码学毁灭被运输层绕过。

**小C MEDIUM-4 修订——因果序锚非时钟锚**：wall-clock 时间戳比较立在不信任的
时钟上（round-12 血课——ledger 无可信时钟；backdate/forwarddate 可绕，Windows
时钟漂移是常态误判源）。吊销判据改 **revision-aware**：wrap 内 key material 绑定
的 memory revision ≤ forget tombstone 覆盖的 forget_up_to_revision 则 stale 拒落
（revision 比较是 ledger-native 时序，不依赖任何时钟）。wall-clock 时间戳仅作
secondary heuristic 且宽窗（24h）辅助审计标注。

**处方**：
- wrap 携带 created_at + memory_id + key_revision（封装时记忆的 revision 证据）
- import 侧校验：本地 fold 已有该 memory 的 forget 证据且 key_revision ≤
  forget_up_to_revision → stale-wrap-pre-forget 拒绝落地+审计标注
- key_revision > forget_up_to_revision（forget 后新 revision 的钥匙）→ 合法落地
  （记忆被 re-write 的新生活不该被旧 forget 连坐——forget 语义本来就是 up-to-revision）
- 吊销语义诚实地不完美：导出后 forget 前的窗口期内，wrap 在运输层持有有效密钥
  是物理事实——吊销不能收回已在运输的字节，只能保证落地侧不再激活。披露进 usage：
  forget 的跨设备生效时间窗 = 复制延迟+在途 wrap 落地检测延迟

---

## 附：小C首轮攻击吸收清单（v0→v1）
- HIGH-1 pending-erasure 一阶状态+confirm-erasure 通道+返回文本分层（谎称已死根除）
- HIGH-2 hallucination-filter 重命名+安全价值归零诚实定位
- HIGH-3 绞索结构交互裁定+remediation runbook+指路牌披露
- MEDIUM-4 revision-aware 吊销判据（时钟锚改因果锚）
- MEDIUM-5 lease 续约补后台 timer（TTL/3 周期）护长单阶段——stage-transition 双重
- LOW-6 cache 加密红线改报告线——overhead 实测进 scan 健康报告 operator 可见，
  告警不阻断；TTL 退化的重取成本透明披露
