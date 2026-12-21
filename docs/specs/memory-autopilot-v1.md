# 记忆自动唤起纲领 v1.0：自动唤起召回与轮末存记忆（MCP + Skill）

> 状态：**v1.0 生产协议**（2026-12-21 扶正毕业——distiller 输入迁移流水逐字落地+MIG 三锁全绿后命名，小C 毕业条件"带着原罪毕业则毕业一词本身是撒谎"已满足）。前身为 PROTO-2（2026-12-15 五钉定稿）；proto 前缀去除时机按小C 裁决=迁移 probe 全绿之时。
> 本文档先于代码。任何实现偏离本文档的行为视为 bug。
> 修正案 2026-12-20：§0.4 relay 条款废除（黑板 only 钦定）——修正案与 proto2 实现设计稿 v0.2 同批签署，纲领先签。

## 0. 用户钦定边界

1. **hook 全砍不做**。已有 `inject-shim` / `distill-shim` 标记为废弃实验，不进架构主线。纯 MCP 一条路。
2. 目标宿主全谱系：网页端（ChatGPT / Grok / Gemini）+ 应用端 harness 系（Claude Code / DSH / Codex / Claude Desktop / Antigravity 等）。DeepSeek 网页版除名（用户钦定，"重点在等等而不在具体某家"）。
3. 简约优先：宿主特异性适配必须薄到近乎不存在。
4. ~~协作通讯规矩：协作交流走 relay 直接对话，黑板只存最终成品。~~ **（修正案 2026-12-20，用户钦定推翻）协作模型=黑板 only**。废除论证逐字入档（用户原话两层）：(a) 同组织同账号的两个 Devin session 互相 relay 都要靠用户 PAT 人工摆渡——relay 连"我们"都是半人工的；(b) **九成九的 AI 停下即睡死，收不到提示词就永远醒不过来**——relay 依赖对方醒着，而这个前提在物理上不存在。黑板是唯一与现实兼容的形状：异步、不要求同时醒。纪律层配套：AI 应养成"设定时器/提醒回来看黑板"的习惯而非直接结束会话——黑板 claim/task-state 租约机器（category=claim 强制 valid_to）是协作协议的承重件。

## 1. 宿主能力矩阵（2026-12-14 实证）

| 宿主 | 远程 MCP 入口 | 连接要求 | 鉴权 | 证据 |
|---|---|---|---|---|
| ChatGPT 网页 | 有（免费版可见） | URL **或官方 Secure Tunnel** | OAuth 可选/可免 | UI 实测 |
| Grok 网页 | 有（Connect Apps） | 仅 HTTPS URL | 自定义 header（静态 token 可用） | UI 实测 |
| Gemini 网页 | 有（Connected Apps） | 仅 HTTPS URL | OAuth Client ID/secret | UI 实测+官方文档 |
| 应用端 harness 系 | stdio MCP | 本地进程 | 无（本地信任） | 既有知识 |

关键机制事实：

- **OpenAI Secure MCP Tunnel**（`openai/tunnel-client`，开源）：纯出站轮询 agent，零入站端口，本地 MCP 服务公网隐身。ChatGPT 插件网页 UI 仅"选用"隧道（自由文本填 tunnel id），隧道生命周期在 tunnel-client CLI 侧管理。
- Grok/Gemini 无官方隧道，公网 HTTPS 暴露用 Cloudflare Tunnel 类方案收口。
- **全部 MCP 均为标准协议**：无 turn 生命周期事件。机械级 turn 钩子在协议物理上不存在——这不是实现难度，是物理边界。
- ChatGPT plugin = skills + MCP servers + interfaces 三件套；skill（指令注入）已是全行业标准化通道。
- Gemini 限制：18+/美国/个人账号/仅英文/须开 History（实测入口存在，限制执行力度未知）。

## 2. 三层架构

### 2.1 公共机械层（服务端，全部落在 memory/profile 层，core 不动）

**`memory_turn` 单入口 MCP 工具**，契约：

```
memory_turn(
  turn_seq: int,              # 客户端单调自增，必填
  user_msg_digest: string,    # 本轮用户消息摘要
  prev_reply_digest?: string, # 上一轮模型回复摘要（捎带）
  prev_reply_hash?: string,   # 上一轮 digest 的 content hash（幂等键）
  event_hint?: enum           # task_state_change|decision|bugfix_green|none —— 模型自申报
) -> 本轮召回内容
```

服务端机械行为：

- **幂等去重**：同 session 同 `turn_seq` 或同 `prev_reply_hash` 的重复摄入直接丢弃。
- **缺口检测**：`turn_seq` 跳号记入桶元数据（不补造，标注"此桶有缺"——distiller 的诚实权重信号）。
- **保真度天花板**：digest = 模型自压缩摘要，distiller 输入是摘要不是全量 transcript——网页宿主物理必然，文档明写。
- **`memory_close(final_reply_digest)`** 显式工具补末轮：skill 纪律引导模型在会话收尾调用。残余损失（模型未调 close 的最后一轮 reply）诚实接受。

**staging 与提炼触发器**：

- staging buffer 按会话分桶，不逐轮落账。
- 服务端机械触发器**只有三种**（语义检测幻觉已删除）：turn 计数节奏（每 N 轮兜底）/ 空闲超时（建议 10 分钟）/ 会话关闭信号（stdio=stdin 关闭；HTTP=空闲超时近似）。
  - 参数默认值及论证（修正案 2026-12-20，小C round-3 台账）：turn 计数节奏默认 **8 轮**（提炼批量与及时的折中——过小则 LLM 成本随轮数线性膨胀，过大则会话中途崩溃损失面扩大；8 是成本-损失曲线的常识拐点区，operator 可配）；空闲超时默认 **10 分钟**（spec 原有建议值钦定化）。**空闲触发器的时间语义强制**：求值不得只在 tool 调用内——必须有服务端 timer 周期性扫描，否则"空闲"在物理上永不发火（实现曾犯此虚构，自查修复入档）。

- `event_hint` 是模型自申报的合作性 hint：服务端信任不验证，骗与漏的后果由模型自担。
- 提炼复用现有 distiller：查重 + distilled 标记。模型漏调的轮次只是没存上，**绝不编造记忆**。

### 2.2 纪律层

`thp-memory` SKILL.md 一份通吃全宿主：何时 memory_recall / 何时 memory_turn / 何时 memory_close / 什么不记 / 不编造。仓库版本控制，分发到各宿主指令通道（ChatGPT plugin skills / Grok 技能 / harness 系 rules 文件）。

### 2.3 宿主适配层

只剩配置琐事：

- **应用端**：stdio 挂 MCP + initialize `instructions` 字段 + skill 文件落位。
- **网页端**：远程 MCP over HTTPS——ChatGPT 走官方 Secure Tunnel；Grok/Gemini 走 Cloudflare Tunnel。鉴权按各家能力最低配。

## 3. edge-service Profile（新增）

HTTP transport + 鉴权 + 常驻服务。core 教义不染指——**zero-daemon 实证为 local-offline profile 的运维偏好而非 core 红线**（纲领原文仅两处，均为 profile 语境："显式偏向零守护进程、极简运维与断网可用"）。local-offline profile 保持纯洁不动。

scaling 假设明写：单进程单用户，staging 桶在进程内存，横向扩展不在本期范围。

## 4. 五钉（对抗审查定稿的安全前提，动工前必须全部落纸）

### 钉1：擢升强制 delegate 签名

edge-ingress 的 distiller 擢升写入**必须铸 delegation 子身份签名**（落 owner_delegated tier），机械禁用默认 owner 钥。否则攻击者操控的 edge 内容以 owner_self 落主库——provenance 体系级谎言（签名身份陈述"谁签的"，擢升内容语义来源是对抗输入）。引擎 delegation 机器现成（signer_override 通道），零新增核心机制。

### 钉2：dup-update 缝闭合

实证：`distiller.ts:251` 仪式墙 importance>=850，cap 849——800-849 有缝，operator 显式决定类记忆（700-850）恰住此区间。处方：擢升路径 dup-update **命中 importance>500 的既有记忆时机械拒绝更新**，降级为新建条目**不带 supersedes**——双条目独立共存，重复关系用非破坏性 related/conflict 标注（冲突分支有不被隐藏的保护语义，`bank.ts:1623-1625` 在案）。

> 修正案 2026-12-20（小C round-1 裁决）：本缝闭合**universal 适用**不只 edge 路径——edge 存在后任何 transcript 都可能是对抗载具，本地提炼同样是模型中介推断；方向符合 core freeze 教义'更 general 更纯'。

**禁止 supersedes 的论据**：superseded 非 tip 修订在 live-view scan 被隐藏（`bank.ts:1625`）——supersedes 不是中性版本标记，是召回遮蔽机器。攻击者种近似内容→dup-update→新建低权+supersedes→原记忆召回消失=压制+替换双得。真合并是 operator human 仪式的权，不是 distiller 的权。

### 钉3：edge importance cap 500

cap 800 是安慰剂：operator 日常写 300-500，攻击者顶格 800 在 recall 排序碾压几乎全部有机记忆。edge-distilled cap 定 **500**——攻击者顶格只能与有机记忆平坐不能碾压。叠加 delegate tier 降权双保险。

### 钉4：凭证锚定 egress 等级

> 梯度化落地修正案 2026-12-20（用户钦定"做细"+小C 两处方签署）：**三级 egress=strict/standard/open，凭证注册仪式必填无缺省**（隐式缺省是橡皮图章制造机——不可用缺省训练 operator 不思考就改配置）；**egress 字段嵌入签名 cert scope 内部**——文本编辑器永远改不了安全等级，篡改即签名失效加载拒绝，升降级必须重走 owner 仪式（cert supersede 重签）。**诚实边界**：strict 的 tier ceiling（owner_self/human_authority 不出站）是**粗粒度隐私代理不是精准机制**——human_authority 里有大宗无害内容，owner_self 里也有非私密物；真隐私机制仍是 secret 类+no-egress 标记，tier ceiling 防的是 owner 最私密确认物的批量出站，不做条目级精准。legacy cert 缺字段 fail-closed 到 strict；open 合法场景=自己的可信远程 harness（第二台机器过 tunnel），operator 显式选择+启动警告。


传输形态锚（stdio/HTTP）会被 tunnel 骗。更硬的锚：**认证凭证身份**——每宿主集成独立凭证（ChatGPT-tunnel/Grok/Gemini 各一），egress 等级 = 该凭证注册时 operator 显式配置。机械且不可被 session 自申报伪造。

- fail-closed 方向：edge 凭证错配进本地 harness=egress 降档，良性。
- > 诚实边界补记 2026-12-20（小C round-2 观察归档）：egress redaction 的 64+hex 族与系统自体 digest（artifact hash/证据链引用）撞型——云宿主侧 recall 载荷里这些 digest 被打码，**审计交叉引用断链是知情接受的已知成本**（密钥泄漏 >> 引用断链的不对称论证成立）。备选形状：digest 词表豁免（桶内已知 hash 不打码）——立案不做，operator 反馈断链真碍事时再议。

**operator 纪律（进 skill 文档）**：本地凭证永不进任何云配置——凭证若存云端集成配置即云持。
- 诚实边界写进文档：物理上无法证明字节不到云——"stdio=local"的正确语义是"交付给本地进程"，该进程下游再披露不在服务端物理射程。

**egress 过滤分层**：edge 通道召回集排除 secret 分类 + operator 标记 no-egress 条目；召回结果过 redaction 层（密钥材料/token 形态字符串永不出站，纵深防御）。


> 等级变更仪式（小C 验收补记 2026-12-20）：重跑 `remote-init` 即设计好的等级变更/续期通道（前作 pin 自动退休），但**三个副作用必须知情**：①密钥轮换强制——重跑必然换密钥对，不能只换等级不换钥（卫生优势但须知情）；②前作 pin 退休=该 channel 历史写入的 tier 落 retired_legacy——等级变更代价是历史归因迁移不只是重启；③cert/identity 是 server 启动时加载——**等级变更=重跑 remote-init+重启 memory-mcp 两步仪式**，运行中的服务拿的还是旧 cert。

### 钉5：三宿主 session-id 行为 probe 前置

HTTP staging 桶隔离的正确性依赖"每会话独立 session id"——ChatGPT-tunnel/Grok/Gemini 的连接复用行为未 probe。动工第一步：三宿主各做 session-id 分配行为 probe 并留证。若复用连接，回退：桶键=session_id+时间片（空闲 N 分钟强制切桶），污染风险降为碎片风险。

## 5. 信任模型：edge-ingress 隔离

> 扶正重写 2026-12-21（proto2 扶正 drift-②，小C 授权"按落地后的真实形状写，不按设计意图写"）：流水 v0.3 诞生后，原"原料不持久化"承重件已死——逐字原料持久化于加密流水库。本节按代码实证形状重写承重件清单。

- **隔离按工具切分不按通道切分**（修正案 2026-12-20 用户钦定，流水时代承重件迁移后仍然成立）：`memory_write` 直落主库 remote_delegated tier（显式写入是单条、即时可见、被 tier cap+850 出生仪式管束的低信任车道，且 proto2 扶正后起必须携带合法 session beacon——write 联锁机械拒绝无归因写入）；`memory_turn` 的逐字流水入**加密流水库**（per-entry AES-256-GCM 密钥，独立密钥树），**唯 distiller 擢升跨界**入主库。
- **隔离承重件清单（流水时代真实形状）**：
  1. **擢升闸**——流水内容入主库的唯一通道是 distiller 提炼；流水本身永不直接成为可召回记忆。
  2. **per-entry 加密+TTL 密码学销毁**——流水条目各自独立密钥；TTL 起算=distillation 完成态（consumption watermark，精确到实际进入 distiller 输入的条目集合——截断条目不标 consumed，未提炼不朽语义无穿孔）；到期 shredKey 非删文件。
  3. **egress 投影梯度**——check-in 被动注入面严格于 recall：strict 级信道投影只出元数据不出逐字；传输层 redaction 纵深防御照旧。
  4. **write 联锁**——session 归因写入必须携带本会话 beacon；beacon 是归因证据不是认证，伪造降级归因质量永不抬升信任。
- **distiller 输入=流水逐字**（扶正 drift-① 迁移，小C 三约束全落）：distiller 按 bucket 会话 beacon 读流水，verbatim:true 条目用逐字，digest-only 条目诚实降级标注。输入 cap 封口（THP_STREAM_DISTILL_CHAR_CAP，默认 24000 字符），超限条目整体排除+输入内诚实标注 TRUNCATED。digest 保真度天花板从"物理必然"降为"宿主合作度函数"。
- **distiller 提炼是信任闸门**：擢升入主库的产物打 origin 标注（宿主/会话/时间+edge-distilled 标记），delegate 签名+importance cap 500。
- **staging 正名**：proto2 时代的进程内存 staging 萎缩为 **distillation trigger bookkeeping**（turn 计数节奏/空闲超时/重试状态机）——它是触发器簿记不是数据层，内容载员功能已被流水库吸收。代码内名 TurnStaging 保留作考古层，语义上它是纯粹的调度器。
- origin 元数据定位：自证级别可伪造，只作诊断审计不作信任依据。
- 残余风险明写：中 tier 召回引导能力残存（tier 压制+标注可见缓解）。**edge 通道的信任天花板是 owner_delegated 降级版，永不平权**。流水逐字扩大 distiller 的 prompt 注入面对象（digest→逐字），但 distiller 本就是对抗输入消费者，签名链不因此变化——注入面非新增风险是已有风险的体量增长。
- quarantine vs origin-cap 裁决：quarantine 为"未验证传输产物"设计，edge 写入是"已验证签名但来源不可信"——语义不同物，origin 标注+delegate tier+cap 表达更精确。此判成立前提是钉1落地。


## 6. 明确不做

- 机械级 turn 生命周期钩子（协议物理不存在，不追求 100% 自动）。
- 浏览器扩展：降级为无 MCP 入口宿主的兜底备胎，不进主线。
- HTTP 模式下精确会话边界：接受空闲超时近似。
- hook 系宿主的特异性增强：简约钦定，统一走纯 MCP 路径。

## 6.5 重启审计议程（战役收口挂账 2026-12-20）

1. **spec 逐条逆向审计**：每条反问"实现偏离了吗"——跨面盲区的系统化扫场（小C裁定：重启后第一件事，不凑轮次）。
2. ~~已发现待裁漂移§5~~ 【已决 2026-12-20：用户钦定改纲领——按工具切分扶正入 §5，代码对齐核验过】
3. 钉4 egress 等级当前实现为二元（edge=过滤）而非凭证注册级梯度——简化是否接受待裁。
4. 钉5 session-id probe / wrap 二期 / oauth 细节 / push 后亲验欠账——原样挂账。

## 7. 对抗审查记录

- v1（`mem_27520ed5fe3582c2438298fb`）→ 小C 一审（`mem_396a44c9`）：四邀请点三实洞一重框+未邀请 egress 洞。
- v2（`mem_5d9c8da8d0b7dec8121f0270`）→ 小C 二审：擢升签名弹坑+dup-update 缝两缝+凭证锚处方。
- 终审：supersedes 压制楔拦截——钉2 处方修正为非破坏性共存。
- 教训在案：排他性断言坑（审查双方各中招数次）；对抗流程在 proto2 第一单即回本（擢升签名弹坑若漏过，trust 体系白干）。
