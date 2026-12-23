# 流水记忆（stream）实现总结 v1.0

describes-truth-as-of: 6d987b1f92
generation: 纲领蜕变 capstone——本文是**实现总结**不是纲领。它描述代码实际行为，不规定行为应该是什么。真理源是 `src/memory/` 与 `test/`；本文每个行为声明锚定实证它的 probe 锁。凡声明超出 probe 覆盖处，措辞标注"推断"。lint `scripts/spec-probe-lint.mjs` 机械守护引用活性与 sha 新鲜度——过期可接受，不知过期不可接受。

> 历史注：本文前身是流纲 v0.3 终稿（祈使句纲领）。蜕变时全部祈使句翻陈述句，无 probe 背书的条目已删除或降级标注。攻防判词档案（二十轮赛制）在 `docs/specs/signoff/` 原样保留——历史记录不是行为声明。

## 0. 谱系（历史记录，非行为声明）

用户种子（2026-12-21）：记忆库分记忆区+流水区。经小B v0.1→小C五点攻防→二十轮交替赛制收敛为现行实现。

## 1. 存储形态：一存储多投影

实现行为（probe 覆盖内）：

- 逐字流水落盘为存储真值，`memory_turn` 携带 `user_msg` 逐字时 entry 标 `verbatim:true`，digest-only 退化标 `verbatim:false` 诚实降级——锁：`S2-L1` 系列（test/stream-interlock.test.ts）
- 会话签到（check-in）签发 beacon `mns-sid-<32hex>`，签发即入账，归因证据永不构成信任提升——锁：`S2-L1`
- 无 beacon 的写入被联锁拒绝且拒绝文案教修复路径；伪造格式正确但从未签发的 beacon 同等死——锁：`S2-L1`
- 已 settled 会话的 beacon 写入被拒（僵尸死角修复）：distillation 已完成的代际不再有未来窗口，迟到写入本是归因谎言——锁：`R9-L1`
- distillation in-flight 期间的写入**接受落盘**不拒绝（accept-and-defer，存储无损第一不变量）——锁：`R11-L1`

## 2. 生命周期：设计好的遗忘

实现行为：

- TTL 起算绑定 distillation 完成态（消费语义）非落盘时刻；未消费条目不朽——锁：`R11-L1`（straggler 由 re-arm 窗口消费）
- 消费 watermark 精确到**实际骑过输入的条目集合**——被截断未入输入的条目不标 consumed（防静默流产穿孔）——锁：round-1 系列
- rearm 续命是**盘派生 continuation**非进程内存：未 settle+有 unconsumed 即 due，进程重启后由 sweep 重新点火（恢复语义故障注入实证）——锁：`R19-L1`
- per-entry 失败记忆：parse_error 单条目批次定罪计数，多条目批次降级嫌疑隔离窗（连坐防冤枉）；嫌疑条目隔离窗携带前后已消费条目作 CONTEXT 标注（上下文真空修复）——锁：`R13-L1`、`R15-L1` 家族
- 条目三次定罪标 PERMANENTLY-UNDISTILLABLE 诚实排出，operator 面可见——锁：`R13-L1`

## 3. 溯源链

实现行为：

- 每次 distillation 窗口落一行 `stream-provenance.jsonl`：beacon+consumed entry_ids↔产物 memory_ids 双向机械可答——锁：`R17-L1` 家族
- 蒸馏产物携带确定性 id `mem_d<hash(seed#index)>`，seed=sha256(beacon|sorted entry ids|xtract-v1)：同批源材料任意库蒸馏同 id，重蒸馏幂等——锁：`MB-L2`

## 4. 隐私与出站

实现行为：

- strict egress 信道拒绝 memory_export 批量出站，拒绝文案写穿推理链：strict 防的是机器面无仪式批量出站，非 operator 主权手工转交——锁：`DUMP-L1` 家族（export 面同纪律）
- 导出默认加密形态（AES-256-GCM+sibling key 0600）：毁 key 即密码学销毁导出物，forget 管辖权延伸至导出物本体——锁：`DUMP-L1`

## 5. 收割协议（防呆收取）

实现行为：

- 分页按**字符预算**整条目填充（默认 8000 字符，永不半截条目），条数为次级防爆 cap——锁：`HARVEST-L1`
- server 侧 harvest-session 页发放账本：完整性='全部页按序拉取+末页到达'机械可证，INCOMPLETE 判 protocol violation——锁：`HARVEST-L1`
- 认知消化（AI 真读了没有）不可机械验证——**诚实界限入协议文案**，防呆防的是漏拉不是漏读

## 6. 体量与封口

实现行为（推断标注：cap 数值的充足性无 probe 直接覆盖，为设计推断）：

- 蒸馏输入字符 cap 存在且每条入算（every byte budgeted or the cap is decorative——round-20 判词）；诚实标注行（PERMANENTLY-UNDISTILLABLE 等）同样在预算内——锁：`R8-L1`、`MIG-L2`（cap 装配实证）；round-20 标注预算修正共享同一 cap 记账路径——其独立 probe 缺位诚实记账（蜕变 lint 第一起自我抓捕）

## 7. 多库写入（agenda-4 新增段）

实现行为：

- 多库 server 上无声明写入被拒："silent placement is silent loss"——锁：`MB-L1`
- `targets` 显式声明（数组或 `'*'`），会话级 check-in 声明继承可覆盖——锁：`MB-L1`
- 跨密级广播（bank-spaces.json 异档）需 `accept_cross_classification`——锁：`MB-L1`
- forget/update 自动传播全持有库，残留 FORGET-ORPHANS/UPDATE-ORPHANS 响亮可见——锁：`MB-L1`
- 蒸馏产物随会话 targets 传播（union 读面不再掩盖分配错误）——锁：`MB-L3`

立法（bank-sovereignty round-1 考古裁决——补写缺席的教义）：**stream 是 home 级审计轨，不属于任何库**。流水 entry 按 beacon 键控与 space 零引用；蒸馏是会话级单管线，产物在写入时刻按 targets 扇出进各库；搬迁（relocate）操作本身作为 operator 主权动作以逐字证据进流水（锁：`RL-L6`），但流水的物理归属永不在任何 space 内——劈库不产生流水断链问题，跨 home 迁移才是流水边界（federation 面非劈库面）。

---

蜕变注：本总结的活纲领是 probe 套件本身。**删除或弱化 probe 等同于修改纲领**——删测试须同 commit 说明理由（CI 规格高于代码修改）。泛化声明越界即本文自身犯它要治的病，措辞锚定 probe 实际覆盖是强制纪律——且是唯一一处 lint 无法自验的条款，承认它。

## Appendix: in-memory registry eternal-growth census (xiaob hunt round-3, xiaoc-signed)

Every in-memory registry MUST answer "what is its TTL/bound" at review time. Current table:

| registry | key space | bound / TTL | status |
|---|---|---|---|
| sessionTokens / sessionTargets | per-conversation | 24h lazy sweep on insert (amortized O(1), no timer failure surface) | closed round-3 |
| ceremonyNonces | per-challenge | 200-entry cap + 5min expiry | already bounded |
| embedCacheKeyMemo | per-homeDir | key space inherently bounded (device count) | by construction |
| distillationInFlight | in-flight bucket keys | transient — removed on completion | by construction |
| scanIndexParseCache / segmentTurnCache | per-segment-file | size-invalidation; bounded by file count | by construction |
| beacons ledgerCaches | per-homeDir | bounded by device count | by construction |
| harvestSessions | per-harvest-ceremony | no TTL — ceremonies rare but unbounded in principle | open debt (small) |

**TTL rationale for session records (24h):** zombie-forensics need is hour-scale operator
diagnosis of cross-session incidents; the birthFp replay window is 60s and the fracture
boundary is IDLE_MS — both orders of magnitude below. Expiry therefore costs only the
settled-vs-foreign zombie classification granularity, which has no consumer: unknown tokens
segregate into the zombie bucket identically loud. Sweep is lazy (insert-triggered,
amortized O(1)) rather than timer-based — a dead timer would silently restore unboundedness.


## 狩猎二十轮立法补编（2026-12-22 封刀批）

### delegation 证书生命周期（round-9/10）
- expires_at 在签名体内、write-time 强制执行；默认永不是**选择不是缺省**——签发时必须显式论证为什么这张证可以不死
- 吊销即死亡且全域死：mns revoke-key 签发 DeviceTrustTransition 走既有信任管道，sync 载运，对端 admit 机械应用。forward-only 不可撤销——反撤销会复活妥协窗口内的全部签名
- operator 心智模型条：CLI 输出必须标注传播语义；局部机制全域误解=系统性谎言
- mutation 权威是 provenance-scoped：remote 信道可 mutate 仅 remote_delegated 级记忆，owner 级内容任何 importance 下免疫。墙在 MCP 工具面（memory_update/memory_forget），蒸馏器内墙是深防二层。**跨域必死是教义，同域限量是保险**——保险可以是速率概念，教义不能是

### stream TTL 僵尸分治（round-9）
- edge 僵尸（未消费+会话死）：骑 received_at 钟，30d 密钥级销毁。remote 内容丧失可承担——它不是 owner 记忆主权；强制蒸馏走人垃圾=把垃圾策展进 bank
- owner 僵尸：hourly force-recovery 走 continuation 管道蒸馏，consumption 钟正常起。storage-losslessness 不破——owner 的话一字不白死

### label 发放警告（round-6/7）
label 粒度即信任边界粒度，**label 一旦发出不可细分**——已发 label 内的用户无法事后剥离。运营者发证前的必读物

### 层级语义否决（round-7）
label 字符集允许连字符，前缀匹配是假墙；机制不解释层级——alice 与 alice-x 是平级不同主体，exact-core equality 是唯一合法匹配

### 赛制家训候选（入档）
1. 修复必须消费已有管道——绕过管道的修复是在管道旁边再建一条影子
2. probe 通过只证明 probe 测的东西；文档承诺必须另行审计（probe-as-witness-not-guard）
3. 缺一只手机制不存在——机制在代码深处在场但 operator 无动词，等于对唯一有权使用它的人不存在
4. 被动面消费的内容源必须与主动面同源或更窄

### 未闭合 blocking debts（封刀批诚实清单）
1. ~~**多记忆库 read-side visibility 边界**~~ **已闭合 2026-12-23**（visibility 字段+readVisibleSpaces 扫域窄化+memory_banks 存在性隐身+写侧同界+operator ceremony `mns sync bank-visibility`+审计轨入 stream+probe V1-V8）。闭合过程抓出额外真 bug：scanSpaces 空数组回退反转——edge 零可见库时回退到主库全扫，墙在最要紧时完全倒置（V1 红抓现行）。**部署承诺诚实版**：edge 部署要写入能力必须做一次显式 `bank-visibility` 仪式——不是零影响，是一次性 operator 动作；fail-closed 断写比漏读安全。写侧墙 rationale：防语料投毒非防泄漏（写是输入）。operator-* beacon 前缀=审计轨制品正面清单——蒸馏/恢复/投影一切消费面机制过滤，绝不靠 round-6 墙的副作用碰巧安全
2. ~~mutation-acl 数据驱动化~~ **收窄闭合 2026-12-23**：三执法点（memory_update/memory_forget/distiller exec墙+dup阀）归一消费单谓词 `mutationAllowedByChannel`——执法时读**当前 tier**（出生冻结 acl 与 tier 流转矛盾=晋升即洗钱，小C反杀成立）。acl 字段刻意未落地——提前落地的 schema 面是期货不是资产，随 operator 收紧仪式立项同生。行为不变锁 macltest 64/64+S2-L9 原样绿
3. ~~P-LAUNDER 正对照~~ **已闭合 2026-12-23**：probe 绿——remote 信道蒸馏 close+update remote_delegated 目标执行、owner 目标同批免疫、dup 阀降级共存三值语义显式锁（dup-coexist tag+owner byte-untouched+audit-visible）。开发期根因自省：close 候选正确形状是无 content，带短 content 被 <8 字符过滤器丢弃=静默无操作——测试 mock 形状错非机制错
4. ~~vacuum-green 普查~~ **已闭合 2026-12-23**：全测试族条件断言扫描 18 候选人工分诊——真真空 1（ATTR-L4 召回不点火则断言不跑，已迁徙正对照锁位）；装饰性真空 1（replication eviction-recovery assert.ok(true) 注释块，真牙在末尾断言，深水线状态 probe 挂账）；其余为合法锚定守卫/属性测试量化不变量/旗标模式。方法入档：条件守卫断言是第一嫌疑族，正对照先行是唯一免疫形状
5. operator 告警面：闭合——`memory-sync alerts` 落地。pull 型只读，水位线按消费序（jsonl 行号/stream 落盘序，绝不事件时间戳——集群 HLC skew 下时间戳是证据不是序）。正面清单七类：collision 证据/relocation-failure/relocation-stuck/undistillable conviction/visibility-ceremony/session-fracture/zombie-activity/coordination-burst（STATE 重建非事件回放，round-5 教义：conviction 是状态）。beacon 解析走 beacon 账本 session_base 不走随机 id 字符串匹配（开发期实捕两处假匹配）。probe 6/6 绿
6. stdio token 化+宿主进程隔离实证矩阵——**考古阶段闭合 2026-12-23**（docs/specs/stdio-attribution-matrix.md）：硬事实=resolveSessionBase 首行 edge-only 早退，stdio 全会话坍缩 stdio-local 单桶；关键洞察=tokenization 正确方向是桶内归因不是拆桶（拆碎即杀死黑板）。⚪格逐宿主实证+tokenization 设计稿攻防未开工

---

## 自教会服务器补编（self-teaching server arc，v0.2 签署 2026-12-23）

**背景裁决（用户原话压缩）**：使用者暴露面从简——用不了 skill 文件的宿主（GPT free 级）不该是二等公民；泛 skill 做成工具，"那为啥不更进一步"。不支持远程 MCP 的宿主没治，不是战场。

**三层通道**：L1 initialize/server/discover 的 instructions（已在 dd6e3f7 落地，单源双通道）；L2 memory_skill 工具+服务器督促记账（本补编主体）；L3 工具描述 bootstrap（usage-statement 文体，imperative-hijack 是 OWASP 投毒签名，lint 锁位）。

**教学单位教义（小C round-1 主攻击产物）**：纪律的物理载体是模型上下文窗口，不是会话——"文本被取过≠纪律在场"（压缩即失忆）。因此记账不是裸 bit 而是 (skill_version, countAtFetch) 二元组：SKILL.md 版本前进重催一次；衰减钟每 50 个**服务器自数响应数**重催一次。衰减钟绝不用客户端自报 turn_seq——压缩后部分宿主从 1 重数，客户端时钟会冻结衰减钟，服务器自己的账是唯一诚实时钟。50 为拍脑袋初值，实测后可调。

**静态资源法**：memory_skill 的 content[0] 与 skills/mns-memory/SKILL.md 字节一致——字节锁不只是防漂移，是封死 DATA→指令升维门（记忆内容永远不许借道进入指令级通道）。credit 笔记走独立的 content[1]，不污染字节面。

**督促文体**：单行、状态陈述、非祈使；不变式二元——教学不新则在场，新则消失，无部分学分无闪烁状态机。

**诚实边界**：①调用即算是唯一机械信号，模型可以不读全文——dumb 防不住但衰减重催使其不再致命 ②服务器重启后督促账清零，每会话复催一次（便宜且方向诚实；持久化会产生生命周期面换几乎零收益）③SKILL.md version bump 后所有现存会话下次 memory_turn 均重催——单机个人用无感，舰队级规模是一次性督促风暴，记录在案不修 ④edge 信道 credit 需传 session_token，stdio 自动记账。edge credit 路径逻辑已走查未点火（probe 设施成本不成比例，在案）。

probe 锁位：test/selfteach.test.ts ST-1~ST-7（instructions 单源/字节一致/初催-消隐-无闪烁/衰减重催端到端/版本重催/tools 面可见/文体 lint）。

**部署耦合追缴结案（小C round-2）**：v0.1 原案"构建期内嵌"与落地"repo 直读"的矛盾——直读消灭复制漂移但引入部署耦合。核查结论：package.json files 字段含 skills/，repo 与 npm 包两种形态共享同一相对布局（dist/src/memory → ../../../skills），标准部署全覆盖；仅异 exotic 局部拷贝部署会缺文件。缺失时是**腐败不是静默**：memory_skill 响亮报错+memory_turn 响应带 CORRUPTION 行+启动 console.error——静默降级恰好会剥夺最不懂的宿主（自教会通道的第一受众），rewrite 空转假绿同族已锁。
