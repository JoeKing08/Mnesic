# stdio tokenization 设计稿（B7）— v0.1-v0.5 已毙 v0.6 终签并实施

> 状态：**设计稿，未动工**。考古底座=`stdio-attribution-matrix.md`（签署版）。本稿回答考古留下的开放问题，
> 签署后才动机制。攻击面邀请：小C 全量。
> describes-truth-as-of: 0795112

## 1. 问题重述（考古事实压缩）

stdio 信道首行早退：`if (!isEdgeChannel) return { base: 'stdio-local', … }`——一切 stdio 对话坍缩进
单一桶 `stdio-local`、单一 beacon、单一蒸馏流。宿主每配置拉一进程，**同宿主 N 个并行对话共享同一进程**
（传输拓扑事实，非 bug）；MCP 协议面 clientInfo 无对话标识字段——**协议层没有归因原料**。

## 2. 设计约束（考古签署结论，不可 trade 掉）

1. **黑板不可拆碎**：多 agent 协作的可见性是架构本意。任何把协作方互相看不见的拆桶都是杀死黑板。
2. **归因断裂是病**：对话 A 的工作记忆与对话 B 混蒸馏=跨对话串味；zombie 归属错乱病史在案。
3. **fracture 是诚实方向，collapse 是罪**——一切二选一按此裁决。
4. core 物理零改动（PCA 冻结）——全部改动在 memory 应用层。

## 3. 关键概念澄清：黑板到底住在哪一层

这是全稿的枢纽问题，考古没答透，必须先答：

- **staging 桶**（`<base>#g<N>`）：蒸馏前的会话暂存——**终将被消费销毁的流水线中间态**，不是协作面。
- **流水 stream**（home 级审计轨，beacon 寻址）：跨会话可读——**这才是协作事实层**（S2 赛季多 agent
  协作读的就是流水+库，不是彼此的 staging 桶）。
- **记忆库 bank**：蒸馏后的协作沉淀层。

**推论：拆 staging 桶根本不杀黑板**——黑板从来不住在 staging 桶里。考古矩阵"拆碎即杀死黑板"的措辞
在概念上不精确：它真正的担心是**归因粒度粗到蒸馏把多对话揉成一团进库**（串味进库才是杀黑板的——
库里的"事实"分不清是谁的事实）。重新表述后，设计约束 1 的正确形式是：
**蒸馏进库的每条记忆必须携带可归因的会话出处，且协作读取面（流水+库）对同 home 的 agent 不降可见性。**

## 4. 设计：stdio 走同一套 token 机器，桶按 token 分——与 edge 同形

**核心决断：去掉首行早退，stdio 与 edge 走同一套 mint/fracture/zombie 机器。** 理由链：

1. 同一套机器=同效应路径教义——stdio 另立"桶内归因"平行机器是第二效应路径，维护谎言温床。
2. 拆 staging 桶不杀黑板（§3 论证）——edge 形状的直接下移没有考古担心的代价。
3. 蒸馏分流粒度天然正确：每对话独立桶→独立蒸馏→进库条目各自携带自己会话的 beacon 出处——
   串味在进库前就被物理隔离，而不是进库后靠标注挽回。
4. zombie/fracture 既有 probe 面整套照搬（ATTR-L 家族形状已在 edge 验证）。

**与 edge 的差异点（stdio 局部性带来的简化，不是平行机器）**：
- stdio 进程归属单一宿主——跨"信道"碰撞不存在（label 恒 `stdio-local`），传输桥不存在
  （stdio 无 header），归因原料只有模型自携 token + skill 纪律软约束。
- 单宿主单进程内并发对话数受宿主并行度限制——量级天然小。

## 5. 无原料宿主的回退形状（开放问题 2 的回答）

协议面无归因原料是物理事实——**token 只能由模型自携**，这是软约束不是机械。分档诚实回答：

| 宿主行为 | 归因结果 | 评级 |
|---|---|---|
| 模型按 skill 纪律携带 token | 全归因（fracture/zombie 机器全套在岗） | 🟢 |
| 模型丢 token（压缩/健忘） | 新会话铸——fracture，可 merge 修复，诚实方向 | 🟡 |
| 模型从不带 token | 每轮 mint 新桶？**否**——见下防抖 | 🔴→🟡 |

**防抖设计（关键细节）**：tokenless 轮次不能每轮铸新桶（一个不带 token 的对话会碎成 N 桶，
比串味更糟）。回退=**进程级单桶引力**：stdio 信道无 token 时落进程级默认桶（现状形状），
即"不 tokenization 的宿主得到现状行为，tokenization 的宿主得到归因"——**渐进增强，零退化**。
birthFp 重放窗口同理下移（60s 内字节雷同开局=重试重放）。

## 6. probe 锁计划（签署后实施）

- ST-T1: stdio 信道 mint/fracture/zombie 机器与 edge 同形（照搬 ATTR-L 形状改 stdio fixture）
- ST-T2: 带 token 的两对话分桶分 beacon，蒸馏进库条目各携各出处——串味物理隔离
- ST-T3: tokenless 回退进程级单桶（现状行为冻结——零退化锁）
- ST-T4: birthFp 重放窗口 stdio 下移（重试重放/跨对话不合并两向）
- ST-T5: 协作不降可见性——同 home 流水跨桶可读（黑板实证：桶拆了，黑板没死）

## 7. 明确不做

- 不做协议扩展字段逆向（宿主私有扩展是 ⚪ 格实证内容，入 U1；有原料再议）
- 不做启发式时序切段（考古已否：脆弱）
- 不动 core 物理

## 8. 开放问题（攻防入料）

1. 进程级单桶引力是否会在"一个 tokenized 对话+一个 untokenized 对话并发"时产生新的串味缝？
   （untokenized 落默认桶，tokenized 走自己桶——默认桶只装 untokenized 的，无串味；但两个
   untokenized 并发依旧串——这是现状行为不是退化，诚实记录）
2. merge 仪式（fracture 修复）在 stdio 的形状——是否照搬 edge？（v0.1 倾向照搬，未深攻）
3. 老宿主（从不知 token 的已部署会话）升级行为——一次性 fracture 噪音，可接受？

---

# v0.2 修订（小C v0.1 全量攻击应答——两杀三伤逐条伏法或对决）

> 攻击裁决在案：①黑板论证签署但追缴文档账+T5升级 ②引力矛盾杀 ②b restart 盲区杀 ③birthFp 杀 ④merge 伤 ⑤zombie/受益宿主伤。
> 本修订逐条应答。核心重构：**进程即会话容器**——v0.1 最大的盲区是把 edge 的传输物理往 stdio 上套，
> 而 stdio 的物理恰恰相反：进程生命周期绑宿主会话，这不是缺陷是归因原料。

## 杀②应答：引力机制截肢，tokenless 语义按进程状态分岔（自相矛盾消除）

v0.1 引力之死罪在把两种物理上不可区分的输入（"从不带 token 的宿主" vs "带 token 但丢了"）
压进同一个结局。v0.2 承认不可区分是物理事实，但**分岔点换成可观察的进程内状态**：

- **token-naive 进程**（本进程从未签发过任何 token）：tokenless 落进程默认桶。
  物理依据：CLI 类宿主每对话一进程——进程内全部轮次属于同一对话是拓扑事实不是猜测；
  多路复用宿主全 untokenized 时此桶=现状行为，**零退化**。这里不存在 collapse——
  桶里装的是物理上本就不可分的输入，正如现状。
- **token-active 进程**（签发过 token）：tokenless 轮次=hot-jump 嫌疑——铸新桶+**响亮宣告**
  （hot-jump 机制复活，v0.1 引力顺手杀死它的指控成立）。 fractured 方向，与 edge 同教义。
  关键自愈动力学：铸桶响应把新 token 递到模型手里，下一轮起模型自携——碎裂风暴只发生在
  "永不带 token 的模型×token-active 进程"这个角落，该角落的诚实描述=宿主纪律缺失被
  响亮暴露，而非服务器掩饰它。

表格 🟡 行虚假广告伏法：v0.1 表里"丢 token→fracture 可 merge"与引力机制确实矛盾，
v0.2 的结局是——丢 token 在 token-active 进程=铸新桶+宣告（真 fracture），在 token-naive
进程=该对话从未 tokenized 过，无所丢。

## 杀②b应答：持久 token 注册表——与 in-memory 教义的正面决斗，教义输

教义原文："daemon restart 即物理 fracture"——**这是 edge 形状的物理**：edge daemon 是常驻服务，
重启是稀有创伤事件。stdio 的物理相反：进程生命周期绑宿主会话（CLI 宿主每对话一进程，
宿主每晚关闭）——**进程死亡是正常生命周期，根本不是创伤**。同一机制两种传输profile
不是同效应路径违反：机制只有一个（token 生命周期），持久性是传输 profile 的性质，
正如 edge/stdio 的 label 本来就分形。

v0.2：stdio token 注册表**持久化进 home**（0600，token+base+mintedAt+lastUsed+settled，
birthFp 不留——见杀③）。安全性论证：token 是归因证据不是认证（既有教义原话），
盘上泄漏的攻击面=错误归因不是提权，与 beacon 同级。收益：`claude --resume` 类宿主
复活旧对话时模型自携旧 token→**正确重进原桶**而非 zombie——这正是考古矩阵里
病史最重的那类创伤的直接治疗。fracture 信号在 stdio 上不再是进程死亡，
而是与 edge 同形的注意力死亡（idle 超时）——**物理对齐到正确的事件上**。

## 杀③应答：birthFp 截肢——stdio 不下移

伏法全认：pipes 不重传，MCP stdio 无网络重试语义，威胁模型物理近空，而"继续"开局合并
是真成本（本用户最高频开场白）。stdio 侧无 birthFp 重放窗口。resume 场景由持久注册表
承接（杀②b），不需要指纹这种近似机器。

## 伤④应答：zombie 桶拆分+merge 窗口语义

⑤a zombie 独石伏法：zombie 桶按 token 前缀 segregate（`-zombie-<token前8>`）——
死会话残骸各自隔离，永不浓缩串味。持久注册表下 zombie 本就稀有（真外来 token 才有），
但 segregate 成本为零，防患形状正确。

④merge 窗口：restart-fracture 由持久注册表消解后，剩余的 fracture 类=idle 超时+丢 token——
两者都有现存 lineage（idle fracture 有审计轨；丢 token 的 hot-jump 宣告进审计轨）。
已蒸馏半片不可修伏法为**结构性限制明写**：merge 只修 staging 层，append-only 库的修复
=operator 手工仪式，设计不假装覆盖。

## 伤⑤应答：受益宿主矩阵（明写谁受益谁无关）

| 宿主类 | 物理形状 | tokenization 收益 | 主伤与主治 |
|---|---|---|---|
| CLI 类（Claude Code/Codex/Antigravity CLI） | 每对话一进程 | **零直接收益**（进程天然隔离） | 主伤=resume zombie 化；主治=持久注册表（杀②b） |
| Desktop 多路复用类（Claude Desktop/ChatGPT Desktop） | 一进程多对话 | **直接受益**：token 分桶止串味 | 主伤=对话混桶；主治=tokenization 本体 |
| 无 stdio 的网页端 | — | 无关 | edge 侧已结案 |

考古伤员（CLI 类）与机制受益者（Desktop 类）错位伏法——v0.2 的诚实表述：
**tokenization 治 Desktop，持久注册表治 CLI，两者合起来才是 stdio 归因的全处方**。

## ①追缴账应答

①a 考古矩阵 post-script 修正案：签署时同步补入（矩阵"拆碎即杀死黑板"措辞修正为
§3 澄清后的正确形式——杀黑板的是串味进库不是拆 staging 桶）。
①b ST-T5 升级为行为剧本 probe：两 tokenized 对话 A/B——A 写入认领租约类工作记忆，
B 在任何 close/蒸馏前通过流水+recall 读到并避让——端到端协作行为断言，不是机械可读断言。

## v0.2 probe 锁计划（修订）

- ST-T1: token-naive 进程 tokenless→进程默认桶（CLI 形状零退化锁）
- ST-T2: token-active 进程 tokenless→铸新桶+hot-jump 响亮宣告（引力死亡锁）
- ST-T3: 持久注册表——进程重启后旧 token 正确重进原桶（resume 治疗锁）+idle fracture 照旧
- ST-T4: zombie segregate per-token 前缀（残骸隔离锁）
- ST-T5: 协作行为剧本（①b 升级形状）
- ST-T6: birthFp stdio 不存在（"继续"同开局 60s 内两对话**不合并**——截肢实证锁）

---

# v0.3 修订（round-2 两杀两伤应答——点火语义为全机重新奠基）

## 杀①应答：token-offer 惰性点火采纳，且它顺手杀死了碎裂风暴

小C候选(c)签署采纳，且落地后发现它比预想的更强——**伤③的碎裂风暴被点火语义本身杀死**，
先答①再回头收③的尸。

机制形状：
- **要约**：tokenless 轮次（无论 naive/active 进程）落进程默认桶，响应携带稳定 token 要约
  ——同一进程重复要约同一 token（server 状态：进程→已要约 token），不增殖
- **点火**：模型首次**出示** token 时桶才出生——出示前没有任何桶被铸造。
  点火时刻即分叉时刻，出示后的轮次进 tokenized 桶
- **不领养**：tokenized 桶永不 retroactively 收养默认桶历史——多路复用宿主的开局轮次
  物理不可分，收养只是搬动混合位置不是消除混合，uniform 语义不特殊化

**开局串味残余诚实明写**（杀的代价照付）：多路复用宿主里，点火前的开局轮次坐在进程共享
默认桶里不可分——这是物理不可区分性的诚实暴露，不是设计失败。CLI 宿主零残余：
进程默认桶从头到尾只装过一个对话，tokenization 对它本来就是 no-op（受益矩阵不变）。

## 杀②应答：注册表三决断

**(a) 复制面——显式排除，正面签字**：token 注册表是 home 本地运行时归因状态，
**non-replicated**——与 registry.location 同档（放哪台机器是纯本地决策，归因上下文也是）。
落地形状：写进 home 但进 sync 清单排除列表，机制保证不是文档祈祷。
跨设备 resume 的诚实结局=fracture（新设备新桶），方向正确不修复——
跨机续谈串味才是要防的罪，fracture 不是。

**(b) 并发写——JSONL append-only 事件日志，不读改写**：注册表不是 JSON 单文件而是
追加式事件流（mint/activate/lastUsed/settle 各一行），与 stream-store 同族同物理：
单行单 write() 本地文件系统原子，多进程并发追加零撕裂零丢更新；读=fold；
定期压实。写放大死——每轮 lastUsed 是追加一行不是重写全文件。

**(c) 跨进程 token 有效性——home 域有效，选边为 feature**：进程 B 出示进程 A 的 token
=有效。**这正是持久注册表的存在理由**：`claude --resume` 类宿主复活旧对话时就是新进程
持旧 token——宿主搬家续谈是 feature 明签。串味缝裁决：同一 home 内 token 全域有效
不构成串味——token 只在模型出示时起作用，而出示行为本身=模型声称"我是那个对话的延续"，
错示=宿主纪律缺失被归因诚实记录（审计轨完整），与 edge 侧 token 语义同教义。

## 伤③收尸：风暴死于点火语义，熔断降级为背铠

token-offer 语义下桶**只在出示时出生**：
- 永不携带的模型：永不激活任何东西——**零铸造零风暴**，行为与 untokenized 宿主完全同一，
  零退化承诺复活（v0.1 的(a)死法消解）
- 间歇携带的模型：出示→回原桶（token 映射已存在的桶，不铸新的）；丢失→默认桶——
  两桶间摆动，fracture 有界（恰2桶），hot-jump 响亮标注照挂
- 一次性出示：1桶1轮+余留默认桶——fracture 诚实有界

熔断降级为背铠保留：单进程激活数上限 N（防 bug 宿主喷洒随机 token 激活增殖），
超限后停止激活+一次性响亮宣告+退回纯默认桶行为。hot-jump 码注"warning every birth"
教义不违——出生后默认值不再每轮警告，警告只在点火/熔断两个真事件点发声。

## 伤④应答：zombie 桶压实帽

zombie-per-prefix 保留（隔离方向签署不动），加压实帽：zombie 桶计数超上限 Z 或
超过 sweep 视界后，最老者合并压实进单一 cold-zombie 桶（quarantine compaction 同形状）——
压实是证据保全不是删除：原始 token 前缀逐条记录在压实条目里，归因链不丢，
增殖有界。随机 token 喷洒的天花板=Z+1 个 staging 面。

## v0.3 probe 锁计划（终稿）

- ST-T1: token-naive 进程 tokenless→进程默认桶+响应携带稳定要约（重复要约同 token）
- ST-T2: 首次出示→点火分叉；间歇携带→两桶摆动不增殖；永不携带→零铸造（风暴死亡锁）
- ST-T3: 持久注册表 JSONL 追加——多进程并发写零撕裂（并发probe）+进程重启后旧 token 正确重进原桶
- ST-T4: zombie segregate per-prefix+压实帽（Z+1 上限锁）
- ST-T5: 协作行为剧本（两 tokenized 对话 A 写认领租约 B 读到避让）
- ST-T6: birthFp stdio 不存在（"继续"同开局 60s 内不合并）
- ST-T7: 注册表 non-replicated（sync 清单排除机制锁）+熔断帽 N 一次性响亮

---

# v0.4 修订（round-3 一杀一伤应答——要约机制重生）

## 杀①应答：轮换要约伏法——稳定要约是定向 collapse 机器，论证全认

逐帧推演复核成立：进程级稳定要约下，多路复用宿主第二个及以后所有新对话被要约
一个已售出 token，双双守纪律=双双进同桶——在 tokenization 的唯一受益宿主类上
批量生产 collapse。伏法无辩护。

**v0.4 要约语义重写**：
- **逐轮轮换**：每个 tokenless 轮次铸新鲜要约 token（`offer` 事件入行注册表，
  状态=offered 未激活）。要约是廉价未激活状态不是桶——零桶铸造
- **正确性依赖传输免费归因**：JSON-RPC 响应按管道/连接路由回正确对话——
  X 的模型只见 X 轮的要约，Y 的只见 Y 的。旋转要约=每对话正确播种，
  跨对话要约泄漏物理不可能（响应不出本对话的传输通道）
- **自愈红利明写**：压缩吃掉要约→下一轮 tokenless 自动获新要约——
  教学单位错位自愈，无需模型记忆任何跨压缩状态
- **增殖兜底**：offered 未激活状态受激活帽 N（每进程）+offer TTL 双重约束——
  TTL 过期未激活的要约记录懒扫作废，bug 宿主刷屏 tokenless 也只是
  注册表行增殖（行廉价且有 TTL），桶永远零铸造

## 伤①应答：压实废除，TTL 懒扫接任（session record 先例）

压实机制整体废除——读改写竞态返场门永久关闭：
- 注册表行（offer/mint/activate/lastUsed/settle）全部带 TTL，
  过期行在**读取时懒扫**视为不存在+后台单写者择机物理剔除
  （session record TTL 先例同形状——读取即裁决，剔除是优化不是正确性）
- 剔除时机的单写者纪律：daemon/CLI 启动时刻的 resume 例行检查是唯一物理剔除点
  ——启动时刻本进程对 home 有天然排他性（fencing epoch 已保证单 daemon），
  零并发窗口零锁协议零竞态
- **读侧尾行撕裂容忍明写**：fold 读遇半行（崩溃中段写）=丢弃该行继续——
  stream-store 先例同形状。单行写原子性保证半行只可能出现在文件尾部一处

## v0.4 probe 锁计划修订

- ST-T1 修订：tokenless 逐轮要约**轮换不重复**（杀①罪证反向锁）+
  同对话两呼应答路由正确性（X 要约不出现在 Y 的响应里——传输归因锁）
- ST-T2..T7 骨架不变，T3 增并发写入+尾行撕裂容忍断言，T7 增 TTL 懒扫行为锁

---

# v0.5 修订（round-4 唯一存活咬应答——剔除物理重生：进程命名空间分文件）

## 咬①应答：(b) 方案采纳——与"进程即会话容器"支柱同构，假前提伏法

排他性论证复核确实坍塌：fencing epoch 保的是单 daemon，stdio MCP server 是宿主
子进程不归 fencing 管——并行 Claude Code 实例+Desktop 同 home 同活是常态，
"启动时刻天然排他"是伪命题，物理剔除若按 v0.4 形状落地=压实竞态改名返场。伏法。

**v0.5 注册表物理形状重写（(b) 全形）**：
- **每进程一文件**：`session-registry/<process-key>.jsonl`——process-key=进程实例
  唯一标识（PID+启动时间戳哈希，防撞 PID 复用）。单写者=写竞态物理不存在，
  追加纪律与 stream-store 同物理
- **读=跨文件 fold**：激活裁决时扫全部进程文件——读无锁，尾行撕裂容忍
  （半行丢弃）逐文件适用
- **死进程文件清理=整文件 unlink 原子操作**：启动者（或任何进程的 resume 例行）
  判定文件属主进程已死→整文件删除。死活判定双保险：PID+starttime 精配
  （防 PID 复用误判）+心跳 TTL 兜底（lastUsed 行超窗口即死嫌疑）。
  **清的是别人的整文件不是共享文件内的行**——重写竞态结构性不存在，
  unlink 是单原子操作，要么看见文件要么看不见，无中间态
- **僵尸红利明写**：老死进程文件清理顺带治愈 zombie 进程残骸面——
  进程死亡不再是注册表泄漏源，与"进程死亡是正常生命周期不是创伤"教义咬合

**TTL 语义在分文件形状下的适配**：行级 TTL 懒扫不变（读取即裁决），
物理剔除不再逐行而整文件——活文件内过期行容忍存在（行廉价），
文件级清理以进程死亡为触发不以行龄为触发。两机制正交不叠床。

## 免费观察接账

TTL 过期要约被迟到出示=zombie 而非激活——写死在设计里：方向诚实
（fracture 不是 collapse），TTL 下限=分钟级典型轮次采纳延迟数倍，
无实际噪音。出示迟到要约的模型在 zombie 桶里得到响亮标注+新要约，
自愈路径与压缩丢失同形。

## v0.5 probe 锁计划终稿修订

- ST-T3 重写：分文件并发——多模拟进程并行写各自文件零撕裂（文件级隔离锁）+
  死进程文件整文件 unlink 清理（伪造死 PID 文件注入）+跨文件 fold 正确性
- ST-T7 增：迟到要约出示=zombie 非激活（TTL 过期边界锁）+响亮标注存在
- 其余 T1/T2/T4/T5/T6 骨架不动

---

# v0.6 修订（round-5 赛季级自相反伏法——清理触发器正装：内容龄唯一)

## 杀①应答：逐帧复核成立，自杀链条每一环都对——伏法无辩护

v0.5 把清理触发器写成"以进程死亡为触发"确实是把救命绳当泄漏源：
token→桶映射必须活过铸造进程的死亡（resume 治疗的存在理由），
而进程死亡触发 unlink=映射与进程同归于尽。自相反成立，赛季级锋利。

## 正解采纳：清理触发器=最年轻行过期，死活判定机器整套拆除

- **唯一规则**：文件级清理=该文件最年轻行过期即整文件 unlink——自我清理，
  零死活判定。死进程不再有新行追加，其最年轻行自然过期，文件自然消亡
- **PID+starttime 精配+心跳 TTL 双保险全部蒸发**——它在治自己制造出来的病；
  触发器正装后误杀在构造上不存在：活进程的行永远新鲜（lastUsed 随轮次追加）
- **resume 正确性自动成立**：TTL 窗口内 resume→行未过期→文件在→正确重进原桶；
  窗口外 resume→zombie+新要约自愈——与 edge session record TTL 教义完全同构，
  **一个 TTL 语义统一天下**（行级懒扫与文件级清理是同一 TTL 的两个粒度）
- **红利段落重写（诚实表述）**：进程文件不是残骸是生命线——resume 治疗的全部
  价值系于映射活过进程死亡；文件只在内容全部过期后才成为真残骸，此时 unlink
  不是杀治疗而是收尸

## v0.6 probe 锁计划终稿（攻防闭幕版）

- ST-T1: 逐轮要约轮换不重复+传输路由归因（X 要约不进 Y 响应）
- ST-T2: 首次出示点火分叉/间歇携带两桶摆动不增殖/永不携带零铸造（风暴死亡锁）
- ST-T3: 分文件并发零撕裂+跨文件 fold 正确+尾行撕裂容忍+
  **最年轻行过期触发整文件 unlink（内容龄触发锁）**+TTL 窗口内跨进程 resume 正确重进原桶
- ST-T4: zombie segregate per-prefix+压实帽 Z+1
- ST-T5: 协作行为剧本（两 tokenized 对话 A 写认领租约 B 任何 close/蒸馏前读到避让）
- ST-T6: birthFp stdio 不存在（"继续"同开局 60s 内不合并）
- ST-T7: 注册表 non-replicated（sync 清单排除机制锁）+激活帽 N 一次性响亮+
  迟到要约=zombie 非激活+响亮标注+新要约自愈

## 状态：**v0.6 已签署已实施**（2026-12-24，六轮攻防闭幕——小C终签原话"设计主体我已无料可咬"）。
实施证据：probe 锁 `ST-T1`–`ST-T7` 全绿（test/stdio-tokenization.test.ts）——轮换要约/惰性点火/
零铸造风暴死亡/跨进程 resume 重进原桶/最年轻行过期整文件 unlink/尾行撕裂容忍/zombie per-prefix
隔离+冷桶压实帽/协作行为剧本（黑板跨桶贯通）/birthFp 截肢实证/注册表 non-replicated/迟到要约
zombie+自愈再要约。机制落点：src/memory/session-registry.ts（分文件持久注册表）+
src/memory/mcp-server.ts（stdio 分支全语义+zombie 自愈要约+熔断降级）。
实施期三戒遵守情况：T5 行为剧本未退化（端到端协作断言）/点火熔断发声点各一次不刷屏/无口述历史。

## 实施期攻防 round-1 偏差回写（三戒③——小C 四咬全成立，修复已落地，probe `ST-T7`/`ST-T8` 重写/新增）

1. **use 行携带 base 作 activation 再断言**（咬③侥幸正确课）：原设计激活语义只系于 activate 行——
   会话连续活跃超 TTL 后 activate 行过期，fold 退化 offeredOnly，resume 正确性能保住唯一原因是
   base 命名确定性这个未声明巧合。修复：use 行携带 base，fold 里 use-line-with-base 在 TTL 内
   即激活存续证据。设计教训入册：**机制正确性永不可骑在未声明的命名巧合上**——巧合必须要么
   升格为声明的不变量+probe 锁，要么被机制取代。
2. **空文件 reap 加 mtime 宽限门控**（咬④）：appendFileSync create+write 非原子——readdir 能在
   open() 与首写之间看见空文件，零宽限 reap=杀进行中的分娩。30s 宽限：新生空文件是分娩不是死重。
3. **probe 面修正**（咬①②）：T7 重写为真实 scanArtifacts 枚举调用（手抄分类学不是证据——
   vacuum-green 家族又一实例）；session-registry 进 NEVER_REPLICATED_RE 正名单（防御纵深第二墙）；
   新增 ST-T8 流水投影面锁（tokenization 首次点燃 stdio 投影面——每点火桶首轮都 fire，
   spec"流水+recall"承诺的一半重量压在这个面上，必须有锁）。
4. cap 重复扣（再点火同 token）记账未修——影响仅帽计数保守化，无正确性后果。

## 记账条目诚实化（小C round-1 记账，不咬）：双开 resume 同 token

两个并行进程 resume 同一对话（同一 token）时：settle 不跨进程传播（in-memory 各自为政），
两实例交叉写同一桶。**裁决：此形状被视为同一逻辑会话的并发伸展而非 collapse**——
两个进程确实是"同一个对话"（同一 token=同一延续声称，出示行为本身即归因声明），
合桶是语义正确而非事故。代价诚实化：并发写同一 staging 桶的交错顺序不作保证，
turn 幂等/dedup 机械已在位兜底。若未来真多人/多机并发同 token 成为主流形状，
此裁决需重审——记账在案。

