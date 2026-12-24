# stdio tokenization 实证矩阵（议题C 考古先行——签署版）

> 签署纪律：先考古后动工。本矩阵是 tokenization 立项的证据底座，不动任何机制。
> 每格标注"此共享是谁的需求"——**设计内共享**（黑板架构本意：多 agent 同桶协作）vs
> **意外共享**（归因断裂：不同对话撞进同一桶、僵尸归属错乱）。归因粒度与协作可见性
> 是同一个桶的两个正交需求——tokenization 若不分这两种，会把黑板顺手杀死。

## 考古硬事实（码证，非推测）

1. **stdio 信道零 token 化**：`mcp-server.ts` resolveSessionBase 首行即
   `if (!isEdgeChannel) return { base: sessionBaseStd, … }`——所有 stdio 会话
   无论来自哪个宿主、哪个对话、哪个 agent，全部坍缩进单一桶 `stdio-local`。
   token 铸造/分fracture/僵尸判定机器整套存在，但**只为 edge 信道点火**。
2. edge 信道归因链完整：token 自报→会话桶 `edge-<label>-<token切片>`；IDLE 超时
   fracture 有审计轨；无 token 直落 `-zombie` 桶。
3. stdio 传输的物理形态：宿主**每服务器配置拉一个子进程**。同一宿主内 N 个并行
   对话共享同一进程、同一桶——这不是 bug 是传输的拓扑事实。
4. 宿主是否在 MCP 协议面自报"哪个对话在调用"：initialize 握手的 clientInfo 只有
   宿主名+版本，**无对话/会话标识字段**——协议面没有可消费的归因原料（截至考古日）。
   各宿主是否有私有扩展字段：**未实证**，矩阵待填。

## 宿主×传输矩阵

归因状态图例：🟢机制在岗 🔴机制缺位 ⚪宿主能力未实证（需逐宿主实测补齐）

| 宿主 | stdio 本地 MCP | 远程 HTTP MCP | stdio 归因状态 | 远程归因状态 |
|---|---|---|---|---|
| ChatGPT 网页端 | 不可能（浏览器沙箱无子进程） | ⚪ 免费层不支持/企业层有 Deep Research 连接器 | — | 🟢 edge token 链完整（若挂得上） |
| Claude 网页端 | 不可能 | ⚪ 付费层支持远程 MCP（claude.ai integrations） | — | 🟢 同上 |
| Gemini 网页端 | 不可能 | ⚪ 未见公开 MCP 支持——大概率挂不上 | — | 🟢 服务器侧已就绪 |
| DeepSeek 网页端 | 不可能 | ⚪ 未见公开 MCP 支持 | — | 🟢 同上 |
| ChatGPT Desktop | ⚪ macOS 版有"连接器"但形态未实证 | ⚪ | 🔴 若能挂：全对话坍缩 stdio-local | 🟢 |
| Codex (CLI) | ⚪ 支持 stdio MCP（配置文件面） | ⚪ | 🔴 同上 | 🟢 |
| Claude Code | 支持 stdio（已实证，本 repo 开发即经此） | 支持远程 | 🔴 全对话坍缩 stdio-local（实测创伤：zombie/fracture 病史全在此列） | 🟢 |
| Claude Desktop | 支持 stdio（claude_desktop_config） | ⚪ 新版支持远程 | 🔴 同上 | 🟢 |
| Gemini Desktop | ⚪ 未实证 | ⚪ | 🔴 若可挂则同病 | 🟢 |
| Antigravity | ⚪ 未实证 | ⚪ | 🔴 若可挂则同病 | 🟢 |
| DeepSeek harness | ⚪ 未实证 | ⚪ | 🔴 若可挂则同病 | 🟢 |

## 共享性质分析（每格"是谁的需求"）

**stdio-local 单桶的共享成分分解**：

| 成分 | 性质 | 证据/威胁 |
|---|---|---|
| 同宿主多 agent 黑板协作可见性 | **设计内共享**——黑板架构本意 | 黑板纪律（认领租约/撞车检查/决策理由）预设协作者看得到彼此工作 |
| 同宿主不同对话的内容混桶 | **意外共享**——归因断裂 | 对话A的工作记忆与对话B混蒸馏，跨对话串味；zombie 归属错乱病史在此 |
| 多宿主共用一机的桶混淆 | **意外共享**——归因断裂 | 宿主X与宿主Y各自拉的进程其实是不同进程不同桶？否——同配置名同 home 即同桶 |

关键洞察：**设计内共享要的是"同桶"，意外共享病的是"同桶里分不清谁"**。
tokenization 的正确方向不是把桶拆碎（拆碎即杀死黑板），而是**桶内归因**：
同桶多对话各自带 token，蒸馏/审计/僵尸判定按 token 分流，黑板可见性不降。

> **post-script 修正案（2026-12-24，stdio-tokenization v0.2 攻防追缴账）**：上文"拆碎即杀死黑板"
> 的措辞在 v0.6 签署设计下需要精确化——杀死黑板的是**串味进库**（多对话内容不可分地混进
> 同一份蒸馏产物），不是 staging 桶的分叉本身。staging 桶是流水线中间态不是协作面：
> 协作面（流水投影/recall/黑板库）跨桶照常可读——ST-T5 行为剧本 probe 锁的就是这个
> （两 tokenized 对话 A 写认领租约 B 在任何 close/蒸馏前读到并避让）。v0.6 的分桶恰恰
> 是黑板的治疗不是杀害：tokenized 对话各自 attribution 干净，协作面跨桶贯通。
> 原签署结论的正确形式应为：**拆碎进库即杀死黑板；拆碎 staging 不治本但也不致命，
> 关键在协作面是否跨桶贯通**。

## tokenization 立项的开放问题（考古产出，设计待答）

1. stdio 宿主有无任何可 hook 的归因原料（协议扩展字段/环境变量/进程参数）？
   ——逐宿主实证是第一课，⚪ 格全在此列
2. 无原料宿主怎么办：labelling 自报（现状，靠 skill 纪律软约束）vs
   服务器侧按调用时序启发式切段（脆弱）vs 接受单桶？
3. token 机制下移 stdio 的最小改动面：resolveSessionBase 首行早退去掉，
   stdio 也走 mint/fracture/zombie 机器——行为变化面=蒸馏分流粒度，
   probe 面=zombie/fracture 既有测试照搬 edge 形状

## 状态：考古完成，机制未动工（签署纪律遵守）。下一步=逐宿主实证填 ⚪ 格+设计稿攻防。
