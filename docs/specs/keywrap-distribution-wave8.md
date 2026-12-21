# WAVE-8 设计稿 v0.2：wrap 密钥分发二期——密码学销毁教义的 Death Sentence 清算
> **档案性质声明（capstone 蜕变分类）**：本文是**设计史档案**——它记录的是先于代码的设计/攻防过程，不是对现行系统行为的声明。历史记录永远不被改写（改写历史本身就是谎言）；要查系统现在实际如何行为，看对应的实现总结文档与 probe 套件。本文不受 spec-probe-lint 新鲜度规则约束——档案不会过期，正如历史不会过期。


> 状态：v0.2 修订稿（小C复审主咬重构：甲乙非竞争是拓扑分派）。**本文档先于代码。**

## §0 教义（小C判词原文，不可协商前提）

**wrap key in pipe = crypto-shredding doctrine death sentence。**不可变管道 artifact 是永久的密钥副本，撒向每一个 peer——forget 在数学上变为可逆。密钥分发必须走 perishable-ctl+强制销毁，或带外（out-of-band）。任何让密钥材料以不可变形态落于复制管道的设计，自出生即违反 crypto-shredding 教义，无审查余地。

## §1 现状清点（probe 实证，非回忆）

1. **wrap 不进复制管道**：replication artifact 种类仅 evidence/record/perishable 三类七种（trust_evidence/finalization_cert/txn_manifest/ctl_ack/history_shard/journal_shard/presence_stream）——pipe 本体干净，教义在 streaming 面已守住。
2. **wrap 走手工带外**：`memory-sync export` 把 wrap 落在 `<pkg>-wraps/*.wrap.json` sibling 文件，物理搬运（U盘/scp/共享文件夹）到 peer，`import` 后**接收侧自动销毁**（机制在）。
3. **洞面 A——导出侧副本是纪律不是机制**：memory-sync.ts:220 自己印了 WARNING"THIS export copy remains your responsibility: delete the directory once transport completes"——警告即自首：导出侧密钥副本的销毁靠的是 operator 自觉。备份/传输中介/共享文件夹残余全部在机制射程外。**教义死刑的正脸：warning 的存在证明机制知道自己护不住。**
4. **洞面 B——perishable 机制现成但 wrap 没用**：presence_stream 已是 perishable kind 有 sweep 机器——wrap 若进管道必须进这个桶，但当前 wrap 根本不进管道（手工带外），perishable 机器空转。
5. ~~洞面 C~~【推翻 2026-12-20：小C 树内证据驳倒小B grep 结论——洞面 C **早已闭合**且正是小C 本人在 10+10 round-4 咬修。三执法点逐行实证：bank.ts:2301 scan() 本体对每个 forgotten id 机械 shredKey（chartered invariant-4 豁免判词：erasure-as-continuously-enforced-invariant，forget evidence self-executing at every consumption point）；memory-sync.ts:244 import 路径 enforceForgetErasure() 在 wrap 应用前先跑；bank.ts:1777 wrap-import 路径同样前置 enforce。小B 的 grep 漏抓（树内调用点共五处 556/702/787/1661/2301），误判归档：证据型反驳必须用枚举全调用点验证，grep 输出截断不等于全集。**残余 LOW（wave8 正式范围行）**：scan-side 执法是 lazy 语义——orchestrated pipe 复制 apply 路径对 enforceForgetErasure 零引用（此条 grep 为真），pipe 时代 tombstone 落地后若 peer 不 scan，密钥文件躺盘上构成取证残留窗口；单 operator mesh 下 MCP server scan 高频窗口小，但取证纯粹主义下应闭合：pipe-apply 侧 eager enforcement 候补——一行调用的事。】
6. 残余事实：wrap artifact 本身设计已是硬化的（X25519 专用对/ephemeral-static ECDH/AAD 绑 memory+space+device/Ed25519 sender 签名/key_revision 因果证据/stale refuse）——问题不在 artifact 本体在**分发通道的持久性**。

## §2 设计定形：传输复数世界，机制随传输走（v0.2 重构——小C主咬裁定）

甲乙不是同一设计空间的竞争候选，是**两种传输拓扑各自的唯一解**。"倾向哪个"的提问方式本身被击碎：

### 甲：pipe 传输在→perishable 管道（构造性必然）
- wrap 密文本就按 recipient 设备密钥加密，进管道**零新增明文暴露**。
- 新增 artifact kind `key_wrap` 归 perishable 桶：perishable"投递回执即删除授权"与 wrap"消费即毁"是天造地设的同构。
- 洞面 B 重新定性（小C裁定）：sweep 机器空转不是缺陷是**未点火机制等燃料**——甲恰好是点火器。"机制存在≠机制被点火"家族良性首案：机器在、对象空缺、甲来对象就位。

### 乙：pipe 不在→仪式化确认销毁（手工带外的唯一诚实形态）
- 手工带外传输（U盘/共享文件夹）**物理上没有回传信道**——"回执触发销毁"的自动版不可构造；重建回传管道那就叫甲。
- 乙的诚实形态：**仪式化确认销毁**——operator 说"对端已导入"，机器执行 overwrite+unlink。这把"记得删"（开放义务永不闭合）变成"确认即毁"（仪式有闭合点），是真改进，但必须坦承它是纪律的仪式化不是机制的自动化。
- **超时告警不自毁**（小C开火点二裁定）：盲销毁把泄漏风险换成可用性归零风险，而可用性损失不可逆程度更高（密钥没了 forget 语义连锁死）。销毁只在确认仪式。

### 选型逻辑
传输复数世界机制随传输走：pipe 在→甲点火；pipe 不在→乙仪式。两者不是叠加是**分派**。

## §3 probe 矩阵（v0.2 小C开火点四补全）

1. **P-W1′**：pipe-apply 残留窗口实测——orchestrated 复制落地 tombstone 后不 scan，密钥文件残留窗口实证（LOW 行的证据锁）。
2. **P-W2**：crash-mid-transport 恢复语义——pipe waterline 对 key_wrap 工件的语义：消费一半崩溃重传是安全方向，但副本计数语义必须实证（perishable 的删除授权与重传安全的交互是新面）。
3. **P-W3**：导出副本销毁的**取证验证**——overwrite+unlink 后 key tree 扫描实证零残留。销毁仪式本身要 probe 锁，否则又是"文档先于机制撒谎"家族候选。

## §3bis scope 裁定：rewrap 通道（小C开火点三）

recipient 端密钥丢失（设备重装/钥匙树腐败）→rewrap 请求的通道形状是 scope 岔路，silently 不决定=实现期 improvised。裁定：**纳入 wave8 但降级为最小形状**——不新增 request/response 工件族，复用既有 ctl/presence 通道承载"rewrap-needed"信号（ presence 类轻量证据即可），源 peer 见到信号后在下一轮 export 周期重铸 wrap。完整的 request/response 仪式族明文推迟到有第二台真实设备再证伪需求。
**绑定条件（小C签署附加，不可拆）**：presence/perishable 语义=无投递保证——信号若在源 peer 行动前被 sweep 或丢失，rewrap 静默不发生，而 rewrap 是可用性关键请求，静默失败=recipient 永远等密钥且无任何报错面。因此 rewrap-needed 信号必须**每周期幂等重申直到密钥到位**（条件满足停止广播）——perishable 通道用于请求类语义的唯一诚实姿势是把"投递保证"换成"持续在场"。

**参数关系不变量（小C签署附加 v0.4）**：seq 广播的 sweep TTL 必须严格大于 answerer 最坏应答延迟（导出周期+管道往返+余量）——否则信号在源 peer 读到前被回收，虽因重申自愈但每轮慢半拍，形成永久追赶态。记：`TTL > max(export cycle, pipe round-trip) + margin`，sweep 参数选型受此约束。实现注：现行 sweep TTL=24h，管道周期为分钟级，该不变量以百倍余量天然满足；若未来调低 TTL 必须重核此式。

**实现期工件形状修订（v0.4 签署接受）**：rewrap 信号非 append-only 流而是**每周期一个不可变工件** `rewrap/<device>.seq<N>.json`（born-sealed at creation，读者按请求者取最高 seq，sweep quorum-or-TTL 回收过期广播）。根因：管道只物化完工文件进 rep-inbox，永增长流水线前进但字节永不到达；presence 流能跑是因为时钟分段封口轮换，rewrap 无分段机制。语义等价（每周期重申=持续在场），实现自决参数回填纲领案例归档。

## §4 定稿方向（v0.2）

洞面排序裁定（小C）：**A（导出残留）死刑正脸唯一真洞；B 良性未点火非洞；eager-enforcement 残留窗口 LOW 入范围行**。排序 A>>LOW>B。

落地分解：
1. **乙仪式化确认销毁**（洞面 A 闭合）：`memory-sync export` 产出即登记销毁义务；`memory-sync export-clean`（或 import 完成后 operator 一句话确认）执行 overwrite+unlink；超时**告警**不自毁。
2. **甲 perishable key_wrap kind**（pipe 拓扑点火）：artifact kind 扩展+消费即毁语义+TTL 过期毁。rewrap 通道形状见 §4bis scope 裁定。
3. **LOW eager enforcement**：pipe-apply 侧 tombstone 落地时一行调用 enforceForgetErasure。

## §5 明确不做

- 不改 wrap artifact 本体密码学（已硬化，重造是浪费）。
- 不做密钥托管/ escrow 任何形态（与 crypto-shredding 教义物理冲突）。
- peer 侧 shred 的 CoW/SSD 物理层残余（既有诚实边界，keys.ts 文档在案）。
