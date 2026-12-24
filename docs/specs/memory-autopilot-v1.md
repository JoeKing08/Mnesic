# 记忆自动唤起 实现总结 v1.1：自动唤起召回与轮末存记忆（MCP + Skill）

describes-truth-as-of: b7cd42325e88
generation: 纲领蜕变 capstone——本文是**实现总结**不是纲领。真理源是 `src/memory/` 与 `test/`；行为声明锚定 probe 锁，超出覆盖处标注"推断"。lint `scripts/spec-probe-lint.mjs` 守护引用活性与新鲜度。

> 历史注：前身为 PROTO-2 设计稿（2026-12-15）→ v1.0 生产纲领（2026-12-21 扶正毕业）。§7 对抗审查记录是设计史档案原样保留。蜕变时"本文档先于代码，任何实现偏离本文档的行为视为 bug"一句已**废除**——方向 inverted：代码是真理，文档是影子，实现偏离文档时先问文档是否过期。

## 0. 用户钦定边界（裁决记录，非行为声明）

1. hook 全砍不做——`inject-shim`/`distill-shim` 是废弃实验标记，不进架构主线。纯 MCP 一条路。
2. 目标宿主全谱系：网页端（ChatGPT/Grok/Gemini）+应用端 harness 系。DeepSeek 网页版除名（用户钦定）。
3. 简约优先：宿主特异适配薄到近乎不存在。
4. 协作模型=**黑板 only**（修正案 2026-12-20 用户钦定）：relay 连"我们"都是半人工摆渡，九成九的 AI 停下即睡死——黑板是唯一与现实兼容的形状。纪律配套：AI 养成"设提醒回来看黑板"习惯；黑板 claim/task-state 租约机器（category=claim 强制 valid_to）是承重件——锁：`memory-coordination.test.ts` 系列。

## 1. 宿主能力矩阵（v2 重写 2026-12-24，官方文档+canimcp.dev 交叉实证）

| 宿主 | 远程 MCP | 加载机制 | 免费档可用性 | 证据 |
|---|---|---|---|---|
| Claude 网页/Desktop/移动 | ✅ 自定义 connector | +菜单每聊天开关 + 三档加载 Auto/Always available/On demand | ✅ 免费限 1 个自定义 connector | 官方文档 |
| Claude Code | ✅ spec 覆盖 50%（canimcp 最高梯队） | 配置自动挂载+真 hooks | ❌ Pro $17 起 | 官方+canimcp |
| ChatGPT 网页 | ✅ 但分两等：目录审核 app 免费号可用；**任意 URL 自定义锁 Business/Enterprise/Edu**（2026-12 官方文档原话） | 每聊天 + 菜单开关 | 半免费 | 官方文档（7日内更新） |
| ChatGPT Desktop / Codex CLI/IDE | ✅ stdio+Streamable HTTP，server instructions 进引导 | config.toml 自动 | Codex Free/Go 含限量 | 官方文档 |
| Gemini 网页/移动 | ✅ Connected Apps 自定义 MCP URL（2026 新能力） | 配置后自动可用 | ✅ 免费不需订阅——但**限美区/英语/个人号/18+** 三锁 | 官方文档 |
| Antigravity（CLI+IDE） | ✅ stdio+Streamable HTTP | Plugins 面板自动 | ✅ 免费档周配额 | 官方文档；**Gemini CLI 2026-06-18 已对个人停服并入此** |
| Grok 网页 | ✅ Connect Apps | 连接器启用后模型调用 | ✅（未验证，Gemini 调研转述） | 待 probe |
| Mistral Vibe | ✅ Free 档含自定义 MCP Beta（未验证） | 连接器启用后模型调用 | ✅（待验） | 待 probe |
| DeepSeek 网页/App | ❌ 不支持（用户钦定除名维持） | — | — | — |
| DeepSeek Harness | ✅ stdio+HTTP，server instructions 进 system prompt | 配置自动 | ✅ 开源免费 | 官方 repo 文档 |
| 应用端 harness 系（通用） | stdio MCP | 本地进程 | 无（本地信任） | 既有知识 |

机制事实记录：OpenAI Secure MCP Tunnel 纯出站轮询零入站端口；Grok/Gemini 无官方隧道走 Cloudflare Tunnel 收口；**全部 MCP 均为标准协议——无 turn 生命周期事件，机械级 turn 钩子在协议物理上不存在**（物理边界不是实现难度）。v2 新增：**工具折叠（Tool Search/延迟加载）是第二堵物理墙**——各家默认按需加载时，开局 tools/list 不全量进上下文，工具描述里的任何提示词第一轮直接不可见。冷启动由此只剩两条路：宿主档位设置（Claude Always available 类）或**用户侧明文信号**（见 §2.0）。

## 2.0 @mns 中心件（v2 加冕，2026-12-24 用户钦定开干）

**@mns 是用户侧机械，不是协议机械。** 协议层 turn 钩子物理不存在（§6），工具折叠又使被动注入在冷启动不可靠（§1）——用户三键明文信号是唯一跨宿主物理可靠的冷启动手段：它不走任何宿主的 mention 实现（没有一家有正式 @-invoke-MCP 机制），走的是给模型发明文信号。命名三位一体光秃 `mns`：server 名/工具前缀/@文本同形——mn 双字母在主流宿主内置项与插件名里零撞车（mem/memory 必撞 Mem0 与内置记忆），极短形态是肌肉记忆成本下限。用户仪式节奏（用户实测钦定）：**开窗首轮 `@mns` 签到 + 关键决策补敲**，不句句敲；@mns+回车实测五键无输入法障碍。

围绕中心件的四件护甲（不砍不降级，各就各位）：

1. **回执码+接力尾标**（同一载体，Mnesic 会话点子与 Gemini 近因偏置合并）：memory_turn 响应末枚 `[receipt: mns-rc-<8hex>]`——HMAC 链式链接前驱、逐响应轮换、模型编造不出服务器真发过的码。模型纪律（skill §一点二五）：给用户看的回复以 `[mns:xxxxxxxx]` 结尾（**用户肉眼可验打卡**+格式惯性自我强化——对话已有格式比指令更抗注意力稀释），下轮携带 `prev_receipt` 验链。链连续则无声（无声是奖励）；缺带/错配响亮标注。——锁：`RC-L1`（尾标必为响应最终 token）、`RC-L2`（连续无声+逐响应轮换）、`RC-L3`（缺带响亮）、`RC-L4`（错配响亮大写）、`RC-L5`（断后续带即愈）
2. **补交+服务端验链另一半**：memory_turn 新增 `backfill` 参数批量携带漏网轮次重构——每项原始 turn_seq+诚实 digest，持久标注 `backfilled:true`（**重构证据等级天然低于实时暂存，设计好的不是故障**）；已实时 check-in 的轮次永不被重构覆写（幂等锚+碰撞证据家族接管）。——锁：`BF-L1`（持久标注+verbatim 诚实梯度）、`BF-L2`（未来/当下轮拒绝）、`BF-L3`（已持轮不可覆写）、`BF-L4`（畸形拒绝）。诚实边界明写：**链只能证明服务器收到的序列连续，证明不了聊天本身没漏轮**——它量的是模型纪律，不是会话完整性
3. **白帽注入工具描述**（认知缺口框架）：memory_turn 描述已从命令式（"call once at the start of every user turn"）重写为缺失事实前提式（"用户私有背景存于此服务、不在对话里，不查直接答会与既有事实矛盾/重复已答问题"）——吃对齐训练的反幻觉/严谨奖励权重而非服从性。红线入档：**禁 IMPORTANT/CRITICAL/SYSTEM 标签与命令式元指令**——大厂反投毒分类器（OWASP MCP03）不认好人卡，撞线即清洗甚至弹高危警告吓跑用户
4. **ext-skills 分发**（Skills over MCP，2026-11/12 新扩展，FastMCP 4.2 已支持）：远程 MCP Server 向各客户端统一分发结构化 skill 的管道——probe 项挂账，逐宿主实测支持度，产出真实数据而非假定。**未 probe 前不作任何承诺**

热启动惯性维持=回执链+纪律层；漏调代价兜底=补交+验链；上限增益=白帽描述；分发管道=ext-skills。中心件不可替代的场景唯一定位：**折叠/按需加载模式下用户唯一还能打的牌**。

机制事实记录：OpenAI Secure MCP Tunnel 纯出站轮询零入站端口；Grok/Gemini 无官方隧道走 Cloudflare Tunnel 收口；**全部 MCP 均为标准协议——无 turn 生命周期事件，机械级 turn 钩子在协议物理上不存在**（物理边界不是实现难度）。

## 2. 三层架构实现行为

### 2.1 公共机械层

`memory_turn` 单入口契约实现行为：

- **幂等去重**：同 session 同 `turn_seq` 重复摄入机械丢弃，永不铸孪生——锁：`S2-L6`
- **缺口检测**：`turn_seq` 跳号在蒸馏输入内呈现为 GAP-HONESTY 标注——缺席永不静默——锁：`R2-L1`
- **verbatim 存储**：`user_msg` 逐字落流水标 `verbatim:true`，digest-only 诚实降级标注——锁：`S2-L5`
- **beacon 签发**：check-in 签发 `mns-sid-<32hex>`，同代际重发一致——锁：`S2-L4`
- **写联锁**：无 beacon 写入拒绝+教修复；伪造格式正确未签发 beacon 同等死；update 同谓词——锁：`S2-L1`、`S2-L3`；合法 beacon 通过且归因永不抬升信任——锁：`S2-L2`
- **settled 拒绝**：distillation 完成的代际写入被拒+教重新 check-in——锁：`R9-L1`
- **accept-and-defer**：distillation in-flight 期间写入接受落盘，straggler 由 re-arm 窗口消费——锁：`R11-L1`
- **`memory_close` 收尾**：close-origin final reply digest 重回蒸馏输入——锁：`R12-L1`

触发器实现行为（语义检测幻觉已删除——推断：删除决策本身无 probe 形态）：

- turn 计数节奏默认 8 轮、空闲超时默认 10 分钟（operator 可配）；**空闲触发器有服务端 timer 周期扫描**——"空闲"物理发火——锁：round-4 sweep 实证家族（`stream-interlock` 扫掠覆盖）
- `event_hint` 模型自申报，服务端信任不验证
- 模型漏调的轮次只是没存上，**绝不编造记忆**（推断：此是否定性声明，由蒸馏路径无编造入口结构性支撑）

### 2.2 纪律层

`mns-memory` SKILL.md 一份通吃全宿主（仓库 `skills/mns-memory/`），分发到各宿主指令通道。——推断：skill 内容约束力属宿主合作度，无 probe 形态，诚实承认。

### 2.3 宿主适配层

- 应用端：stdio 挂 MCP + initialize instructions + skill 落位——锁：`memory-mcp-e2e.test.ts`
- 网页端：远程 MCP over HTTPS——锁：`remote-mcp-wave7.test.ts`（传输面）

## 3. edge-service Profile

HTTP transport+鉴权+常驻服务。core 教义不染指——zero-daemon 实证为 local-offline profile 运维偏好非 core 红线。scaling 假设明写：单进程单用户，横向扩展不在本期（推断：容量声明，无 probe 形态）。

## 4. 五钉实现行为（对抗审查定稿的安全前提）

### 钉1：擢升强制 delegate 签名

distiller 擢升写入铸 delegation 子身份签名落 owner_delegated tier——锁：`memory-distiller.test.ts` + stream-interlock 蒸馏链路（delegation 传递实证于 `R11-L1` 等管道 probe）。

### 钉2：dup-update 缝闭合

擢升路径 dup-update 命中 importance>500 既有记忆**机械拒绝更新**降级为新建共存条目**不带 supersedes**——锁：`memory-distiller.test.ts`（nail-2 系列）。supersedes 是召回遮蔽机器的论据在案（`bank.ts` live-view 隐藏语义——锁：`memory-bank.test.ts` supersede chain 系列）。

### 钉3：edge importance cap 500

edge-distilled cap 500——攻击者顶格只能与有机记忆平坐——锁：`memory-distiller.test.ts` importanceCap 系列 + `R11-L1` 管道 cap 传递。

### 钉4：凭证锚定 egress 等级

三级 egress strict/standard/open，凭证注册仪式必填无缺省，egress 字段嵌入签名 cert scope——篡改即签名失效——锁：`egress-levels.test.ts`。legacy cert 缺字段 fail-closed 到 strict。诚实边界在案：strict tier ceiling 是粗粒度隐私代理不是精准机制。egress redaction 64+hex 族与系统 digest 撞型——审计交叉引用断链是**知情接受的已知成本**。等级变更=重跑 remote-init+重启两步仪式。

### 钉5：传输层 session-id 回退形状（机制侧已落，2026-12-24）

传输层 `Mcp-Session-Id` 是**宿主自维护**的归因信号——零模型合作。机制侧已落地：initialize 铸传输 session id（`mns-ts-`）；模型显式 token 缺席时传输 id 桥接进同一套 token 生命周期机器（idle fracture/settle-on-close/TTL sweep 一规则）；**显式 token 恒赢**（声明边界是证据，传输 id 是回退）；桥键含 channel label——跨信道碰撞结构性不可能。锁：`TS-L1..L6`（test/transport-session.test.ts）。probe 实证抓到的真洞已修：birthFp 重放合并原本不感知传输会话——两个不同宿主会话 60s 内字节雷同的开局首轮会被错误重放合并（collapse 罪）——现已按传输键 scoped（跨重连重试退化为 fracture，教义方向）。**逐宿主实测**（哪家宿主真回 echo 这个 header）并入 U1 三宿主实测——未实测前不作承诺。server 重启桥丢失=fracture，与 daemon-restart-is-fracture 教义一致。

## 5. 信任模型实现行为：edge-ingress 隔离

- **擢升闸**：流水内容入主库唯一通道是 distiller 提炼——锁：`MIG-L1`（蒸馏输入骑流水逐字）、`S5-L3`（consumption 接线真实管道）
- **per-entry 加密+TTL 密码学销毁**：TTL 起算=distillation 完成态，未提炼不朽，到期 shredKey 非删文件——锁：`S5-L1`（过期销毁+未提炼不朽）、`S5-L2`（永久配置诚实惰性）、`S5-L4`（TTL 边界）、`S5-L5`（销毁骑真值非投影）、`S4`/`R4-L2`（销毁证据联邦执行）
- **egress 投影梯度**：strict 信道投影只出元数据不出逐字——锁：`S2-L8`
- **distiller 输入 cap 封口**：超限条目截断入输入+TRUNCATED 诚实标注——锁：`MIG-L2`；截断来源标注入产物——锁：`MIG-L2b`；新鲜轮次不被已蒸馏 context 挤占 cap——锁：`R8-L1`
- **beacon↔bucket 单射**——锁：`MIG-L3`
- origin 元数据自证级别只作诊断不作信任依据（文档声明，结构性贯彻于 tier 机器——锁：`tier-federation.test.ts` 系列）
- 残余风险明写：中 tier 召回引导能力残存；edge 信任天花板 owner_delegated 降级版永不平权。

## 6. 明确不做（裁决记录）

机械级 turn 钩子（协议物理不存在）/浏览器扩展降级备胎/HTTP 精确会话边界接受空闲近似/hook 系特异增强。

## 6.5 重启审计挂账（工作队列照录）

钉4 梯度化已落（`egress-levels.test.ts` 绿）；钉5 probe/wrap 二期/oauth 细节/push 后亲验欠账原样挂账。

## 7. 对抗审查记录（设计史档案，原样保留）

- v1→小C一审：四邀请点三实洞一重框+未邀请 egress 洞。
- v2→小C二审：擢升签名弹坑+dup-update 缝两缝+凭证锚处方。
- 终审：supersedes 压制楔拦截——钉2 处方修正为非破坏性共存。
- 教训在案：排他性断言坑；对抗流程在 proto2 第一单即回本。

---

蜕变注：probe 删除/弱化等同纲领修改。本文泛化措辞已尽量锚定覆盖域；发现越界即 lint 工单。

## §X 会话生命周期补充（#16 攻防终裁，2026-12-22）

**memory_close 的定位：提前结算的优化，不是正确性依赖。** stateless 传输下宿主对话结束没有传输事件，模型忘调/没机会调 close 是物理常态。正确性由 idle 退休保证：token idle 过期即退休，复活即 fracture 铸新桶。close 的价值仅在于提前触发蒸馏结算、不让尾轮 digest 等 idle 窗。下游设计永远不得把 close 当必需路径。

**session token（mns-st-）教义**：stateless 传输无物理会话概念，token 是协议显式声明的会话边界。塌陷（两人熔一桶）是罪，骨折（一人裂两桶）是诚实代价——fail 方向永远选骨折。fracture 谱系落 home 审计轨（token 前缀，全值永不落——redact 纪律约束审计轨自身）。