# Mnesic 实现总计划（implementation plan）— 单一事实源

> 立卷 2026-12-24，用户钦定：**散的挂账全收编进这一份，不许再散着**——"不然你俩到最后都不一定知道实现齐全了没有"。配套纪律：**不许留不需要用户的内容剩下不做**——非用户门控的账不是用来看的，是用来清的。
>
> 消费纪律：`docs/debt-ledger.md` 是审批级台账（为什么欠/出处/裁决），本文件是执行级队列（干什么/什么序/谁卡着）。spec 里散落的"起跑线/立案/挂账"段落是设计史档案原样保留，**执行状态以本文件为准**。每清一项：改本文件状态+probe 锁引用进 evidence 列+台账同步核销。状态词法：`待动` / `进行中` / `已清(evidence)` / `用户门控` / `条件触发`。

## 0. 愿景区（想实现但还没实现——方向性记账，落地时升格进 B）

本区回答"有什么想实现但还没实现"。B 表是执行队列，本区是方向本身。

- **多主体架构终态**（2026-12-24 用户点破"一个人一个集群不可能"后立案）：集群级多租户是终态不是边缘情形——一个集群托 N 个真人的个人库+共享黑板库。机制面已落地（B8：speaker 元数据全链+蒸馏 subject-aware+recall requester-aware，MS-L1..L4），但**单人假设仍是应用层过渡状态不是设计终态**：credential-grade speaker 是诚实代理不是真人身份证明；多主体并发协作的撞车/仲裁/可见性语义未设计；PCA core 零改动这条底线已在案。升格条件：U1 三宿主实测后连需求一起设计。
- **事实作用域绑定（fact-scope binding）**（2026-12-24 用户 Gemini/ChatGPT 订阅串味场景立案，用户批准入册）：speaker 轴（B8，"哪个用户说的"）的姊妹轴——**事实说的是哪家的什么**。宿主语境事实（订阅档位/宿主能力/厂商关系）蒸馏进库时限定词必须跟着事实走，压缩不许丢："用户的 Gemini 订阅是 Google AI Pro 5TB"≠秃瓢"用户有 Pro 订阅"。记忆跨宿主流动=事实必须自带完整语境才能活着旅行，丢限定词的事实会在另一个宿主眼里变性。落地形状：实体绑定抽取纪律+限定词压缩存活率 probe 锁。排期与多主体终态同期（U1 实测后连需求一起设计）——两轴合一才完整：谁在什么语境下说了关于谁的事。
- **传输终局三件套**（B14/B15/B16-rendezvous 已升格在 B 表，方向记此）：端到端加密层（web 宿主结构性不可能已分析入 docs/specs/e2e-encryption-v1.md——真表面是 device-to-device 复制/relay 面）、self-hosted relay=零第三方信任终局=tier-2 rendezvous 同一枚软件（设计稿 docs/specs/self-hosted-relay-v1.md v0.1 攻防中）。终局形状：信任图里没有任何第三方协调服务器。
- **witness-attestation 家族**（proto3.1 立法在案未实施）：evidence 跨 home 转译的防伪链已在（B9），但 witness 网络本身——多机互证、operator 主权见证仪式——连需求都没设计。

## A. 用户门控（机器不可动，等肉身/拍板）

| # | 项 | 卡点 | 出处 |
|---|---|---|---|
| U1 | 三宿主实测（真宿主接入+收割；autopilot v2 回执链/backfill/@mns 仪式实测并入） | 用户就位旁观+宿主账号 | round-10 |
| U2 | npm publish（mnesic 包 404，安装第一英里未闭环） | 用户裁决发不发 | Ultra 审查 |
| U3 | ~~PCA §0.1.3 冻结区措辞 hygiene~~ **已清**（用户 2026-12-24 批准，三处零语义措辞修正落地 pca 仓 bec2693：§引用统一/反例机理挪出规范条文/跨项目示例通用化） | — | — |

## B. 执行队列（非用户门控——按序清偿，不许躺账）

排序原则：小账先清止血 → 实证类（产出真实数据）→ 架构硬骨头（大骨架先立）→ 传输终局（长工期持续推）。

| 序 | # | 项 | 量级 | 状态 | evidence |
|---|---|---|---|---|---|
| B1 | 23 | ext-skills（Skills over MCP）分发 probe：服务端机制落地+规范符合性锁（capabilities 声明/skills/list/get/resources 字节同一律/digest 可验）。逐宿主实测数据并入 U1 三宿主实测（用户门控）——机制侧已清 | 小 | 已清 | SK-L1..L6（test/ext-skills.test.ts） |
| B2 | 24 | 深水线状态 probe：replication eviction-recovery 末尾断言正对照锁位 | 小 | 已清 | eviction recovery 测试正对照重写（assert.ok(true) 处决，正对照=evicted>0 实证 quota 真咬） test/replication.test.ts |
| B3 | 25 | harvestSessions TTL（ceremonies 稀少但理论无界） | 小 | 已清 | HTTL-L1..L3（test/harvest-ttl.test.ts）：活 reap+replay skip+durable ledger 不动三锁 |
| B4 | 钉5 | 传输层 session-id 回退形状：Mcp-Session-Id 桥接+birthFp 传输键 scoping 修复+显式 token 恒赢。逐宿主 echo 实测并入 U1（用户门控）——机制侧已清 | 中 | 已清 | TS-L1..L6（test/transport-session.test.ts）；probe 实证抓获 birthFp 未 scoped 真洞并修复 |
| B5 | 2 | ngrok 隧道后端点火实测 | 小 | 已清 | 2026-12-24 实证：链机械全程验证（binary发现→spawn→cloud session建立→错误诚实浮面）；host gate 三向验证（.dev suffix收/邪恶Host拒403/bearer强制）；**probe抓获真bug已修**：suffix写ngrok-free.app实际免费域名是ngrok-free.dev——隧道真通也会全403。免费层实证约束入档：一账号一dev域名（ERR_NGROK_334 占用即冲突）+自定义子域付费-only（ERR_NGROK_313）——ngrok后端语义="operator把唯一免费域名献给mns或付费"。全程 wire 点火被用户另一在线服务占用域名外卡——非实现缺口 |
| B6 | 4 | msi installer 实测 | 小 | 已清 | 2026-12-24 全壳机械实测：msiexec静默装 rc=0→AppData/Local/Programs/mns-console 落位+cloudflared.exe在包内→启动GUI六tab全渲染（截图实证，记忆目录正确指向~/.mns-memory，服务状态诚实"未运行"）→**94文件记忆家字节级零diff**（added/removed/changed全0——"installer永不碰记忆家"纪律实测成立）→msiexec /x卸载install dir干净移除 |
| B7 | 16e | stdio tokenization 设计稿攻防+逐宿主实证填 ⚪ 格 | 中 | 进行中 | v0.1 设计稿已被小C两杀三伤驳回（引力矛盾绝杀/birthFp货物崇拜杀/restart盲区）——v0.2 修订中，线索=进程即会话边界；机制未动工（签署纪律） | — **已清**（v0.6 六轮攻防终签实施后落地：session-registry 分文件持久注册表+stdio 全语义——轮换要约/惰性点火/zombie per-prefix 隔离+冷桶压实/熔断降级/跨进程 resume 重进原桶；probe ST-T1..T7 全绿；矩阵 post-script 修正案并入；回归 717/717）
| B8 | 22 | 多主体架构三改造 | 大 | 已清 | MS-L1..L4（test/multi-subject.test.ts）：①stream entry speaker 全链（append/collision/index/rebuild四面+speakers.json operator绑定，credential-grade诚实代理永不猜）②蒸馏 prompt MULTI-SUBJECT RULE（per-subject抽取，融合=编造写入禁令）+transcript speaker前缀 ③recall requester行+subjects字段双面（memory_recall+memory_turn融合recall） |
| B9 | 20 | wave-B trust 继承：tombstone 授权 scope 转译 derive 规则+目标库重 commit+evidence bundle 整链随行+转译防伪 probe | 大 | 待动 | — | — **已清**（实证：转译derive规则 relocationProofOverride 接线 scan 主路 bank.ts:1515；evidence bundle 多跳链整链随行+目标库重commit byte-copy；防伪三件套 probe WB-L1..L5 全绿——事实上本赛季 round-1/round-2 攻防期已落地，本次为考古核销）
| B10 | 18 | 分片跨文件夹放置+迁移：强一致依赖三件（stream段/sqlite/密钥），半迁移断电防腐面，片边界裁决 | 大·硬骨头 | 已清·架构退役 | 库内分片架构被 bank-sovereignty 签署教义废除（用户钦定"重点是不要片！而是把库劈开变成多个库"）；底层需求已被吸收——跨文件夹放置=registry location 自选放置（round-2 签署落地），半迁移断电防腐=relocate 两阶段意图账本+崩溃重放（probe 锁在案），存储增长管理=劈库+per-bank 放置。退役裁决 2026-12-24 标注可逆 |
| B11 | 19 | 单库分片合片：operator 可指定卷动/封口/手动合片；sqlite 主库单体分片+合片链式哈希证据续接 | 大·硬骨头 | 已清·架构退役 | 库内分片架构被 bank-sovereignty 签署教义废除（用户钦定"重点是不要片！而是把库劈开变成多个库"）；底层需求已被吸收——跨文件夹放置=registry location 自选放置（round-2 签署落地），半迁移断电防腐=relocate 两阶段意图账本+崩溃重放（probe 锁在案），存储增长管理=劈库+per-bank 放置。退役裁决 2026-12-24 标注可逆 |
| B12 | 5 | federation 编辑 GUI 化（v1 裁定 CLI-only，electron 期欠） | 中 | 待动 | — | — **已清**（fed-edit CLI 合约落地（show/remove-peer/set-banks/cycle-ms+响亮校验+原子写）+GUI 集群页联邦布线卡编排该合约零再实现；probe FED-L1..L4 全绿）
| B13 | 8 | token-out-of-path：token 从 URL path 迁 header+宿主兼容性处理 | 中 | 已清 | TP-L1..L5 全绿：header优先+path兜底Gemini类+冲突响亮401+doorplate 404；remote-chain wiring 指导 header-first 重写 |
| B14 | 7 | end-to-end 加密层（终形=device-to-device 复制/relay 面：sealed-envelope+一次性预钥双件） | 大 | 已清 | 设计+实施双签闭幕（xiaoc round-3 复验全签）：envelope/ratchet/prekey/FS 全链，EE-L1..L14+交叉格 probe 全绿，回归 752/752 |
| B15 | 9 | self-hosted relay 传输：零第三方信任终局 | 大 | 已清 | — | — **已清**（设计 v0.3 三轮攻防终签；实施：mns-relay dumb mailbox daemon（PUT/LIST/GET/ACK+per-device token 隔离+配额响亮执法+ack 免配额独立帽+TTL sweep+TLS required）+relay-client+ferry fallthrough 接线（relay is cache never durability——outbox 退休绑 ack waterline 不绑 PUT 成功）+mailbox poll 落 federation-ingress 与 direct 同形；probe RL-L1/L2/L4/L5/L6/L7 全绿，回归 728/728；tier-2 运营文档落地）
| B16 | 26 | own VPS rendezvous（tier 2 会合点）+ multi-candidate failover 排序 | 中 | 待动 | — |

## C. 条件触发（触发条件未成立，成立即升格进 B）

| # | 项 | 触发条件 | 出处 |
|---|---|---|---|
| C1 | mesh/transitive trust 引入时 role 必须迁移上 cert scope（blocking 级） | mesh trust 立项 | asymmetric-trust-v1 |
| C2 | write-only producers（sensor 形） | 传感器类生产者需求实到 | asymmetric-trust-v1 |
| C3 | QuorumArbiter 未实现 | 集群建立议题前置，届时连需求一起设计 | kernel-conformance D-4 |
| C4 | conflict-auto-arbitration R2 全形态 | 钉1钉3 落地后解除降级 | conflict-auto-arbitration-proto3 |
| C5 | mutation-acl 字段落地（刻意未落——提前落地是期货不是资产） | operator 收紧仪式立项 | stream-memory-v03 |

## D. 记录不动

- #12 GPT doctrine 观察：点火源或该独立适用于所有带 TTL/恢复语义对象——PCA 冻结区，仅记录
- bank-sovereignty spec 状态行"实现未开工"系陈旧措辞——relocate/adopt/rehome 本赛季已落地（RL 系列 probe 绿），措辞随本计划立卷修正

## E. 齐全性判据（什么时候算"实现齐全"）

1. B 表全 `已清`（或经用户裁决降级进 C/D）
2. 每项已清带 probe 锁 evidence——无锁不算清
3. 全回归绿+lint 全绿是最低心跳，不是齐全证据
4. 本文件自身入 spec-probe-lint 新鲜度守护（describes-truth-as-of 随清偿滚动）
