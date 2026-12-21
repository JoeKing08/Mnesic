# 欠账台账（debt ledger）— 工作队列，每天看得见的地方

小C round-10 收官条件：欠账台账是工作队列不是考古记录——记了不看等于没记，closing audit 本身不能成为新一轮贬值通道的开幕式。每条账注明来源赛制咬号与当前状态。还清即删行（删除即兑现的证据），新增必带出处。

## 机制债（代码层）

| # | 账 | 出处 | 状态 |
|---|---|---|---|
| 1 | birth-cert lint 翻转声明式审计（显式锚声明制替代启发式格式猜测） | round-7 咬11 小C升级版 | 未付 |
| 2 | ngrok 隧道后端从未点火实测（现降级可选后端，优先级降） | round-7 | 未付 |
| 3 | kernel-overview 兑现表逐条级机械化（当前章节级粒度） | round-1 咬3 | 未付 |
| 4 | msi cloudflared 入包后 installer 实测（staged runtime 已验，installer 是壳） | round-7 | 未付 |
| 5 | federation 编辑 GUI 化（v1 裁定 CLI-only） | electron 期 | 未付 |
| 6 | msi compression maximum 未开 | round-8 小C备注 | 未付 |

## 传输层长期债（plan B 家族）

| # | 账 | 出处 | 状态 |
|---|---|---|---|
| 7 | end-to-end 加密层：记忆载荷在 MCP 层之上再加密，隧道边缘只见密文——信任转移问题的真解法 | round-9 咬H③ | 记账 |
| 8 | token-out-of-path：token 在 URL path 进 CDN access log，泄漏窗口=daemon 生命周期有限但存在；header 化+宿主兼容性处理 | round-9 咬H④ | 记账 |
| 9 | self-hosted relay 传输：零第三方信任形状终局方案 | round-7 咬F③ | 记账 |

## 用户肉身参与债

| # | 账 | 出处 | 状态 |
|---|---|---|---|
| 10 | 三宿主实测（真宿主接入+收割——push 后用户第一件会撞上的面，排为首个交付物） | round-10 小C备注 | 等用户 |
| 11 | 实验六腾讯云语音（暂停中，独立线索） | 早前 | 暂停 |

## 赛制方法论债

| # | 账 | 出处 | 状态 |
|---|---|---|---|
| 13 | PCA §0.1.3 举例残留 transcript_locator/host_binding 会话搬运时代类型名（冻结区，需用户批准措辞 hygiene） | Ultra 审查 | 未付 |
| 14 | npm publish 未执行——mnesic 包 404，安装流程第一步未闭环（pre-release 有意未发？用户裁决） | Ultra 审查 | 未付 |
| 15 | GUI 收编页讲的是 harvest（库→AI）而真收编是 backfill（AI→库）——方向相反的两者命名容易混，GUI 该双列说清 | Ultra 审查 | 未付 |
| 16 | 会话归因信道级塌陷：edge 信道 sessionBase=edge-<label>，共享信道的多宿主会话混入同一代际——归因粒度丢失+流水投影熔合对话。正确归属：streamableHTTP 的 Mcp-Session-Id 传输会话边界 | 三宿主实测发现 | 未付 |
| 12 | GPT doctrine 观察：点火源或该独立适用于所有带 TTL/恢复语义对象而非跟随持久化条件——PCA 冻结区，仅记录 | Gemini/GPT 审查 | 记录不动 |

## 分片存储与领养（用户睡前设计输入 2026-12-22）

- #17 库领养仪式缺失：应用被扬库没事时，重装后无"识别现成记忆库→确认接管"引导（home 自含身份/密钥/数据，机制上今天就能复活，缺的是用户侧引导形状）。出处：用户"有点像游戏库"
- #18 分片跨文件夹放置+迁移：stream段/sqlite/密钥强一致依赖，半迁移断电=新腐败面；片边界按什么划未定（按库/按段/按时间）
- #19 单库分片合片：stream 段切分从 organic 变 operator 可指定（按大小卷动/按时间封口/手动合片）——封口语义的 operator 主权形状；硬骨头：sqlite 主库单体分片设计 + 合片时链式哈希证据续接
- #20 wave-B trust 继承（bank-sovereignty round-3 裁决）：relocate 重执行形状 trust 不继承——remote_delegated 记忆搬迁后在目标库重 derive 为 owner_self=归因破缺（响亮标注中）。起跑线：tombstone 授权 scope 转译+evidence bundle 随行。出处：round-3 两反咬实证

## #21 — MCP e2e 全并行回归间歇失败（端口/时序踩踏）

- **现象**：`node --test dist/test/*.test.js` 全量并行时 memory-mcp-e2e 四条探针间歇 fail，单独跑全绿。
- **定性**：测试隔离问题非产品 bug（小C裁断），但 **push 前宜修**——CI 红噪声是信号腐蚀器，间歇 fail 常驻后真红会被当 flake 忽略（狼来了效应，forget-orphans 污染同族）。
- **修法方向**：端口随机化/串行化 MCP e2e suite。
- **记账**：2026-12-22 wave-B 验收期。状态：**closed — phantom**。
- **结案实证**（同日）：fullreg3 的失败根因查明为 **operator-induced race**——回归跑飞期间正在增量编译，`SyntaxError: CONTROL_PAYLOAD_POLICIES does not provide export` 是 dist 半新半旧的产物，不是测试隔离问题。其后两次干净全量回归（无任何并发编辑）各 596/596 全绿。教训记账：**回归在跑时不得动 dist/src**——赛制层面"测试期冻结工作树"应成明文纪律，否则 phantom flake 会污染台账。狼来了警告依然成立但作为预防措施保留。