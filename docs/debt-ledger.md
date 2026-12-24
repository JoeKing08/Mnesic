# 欠账台账（debt ledger）— 工作队列，每天看得见的地方

小C round-10 收官条件：欠账台账是工作队列不是考古记录——记了不看等于没记，closing audit 本身不能成为新一轮贬值通道的开幕式。每条账注明来源赛制咬号与当前状态。还清即删行（删除即兑现的证据），新增必带出处。

> 2026-12-24 大修：用户点破"不知道里面有啥没实现这对吗"——台账本身烂了（b7cd423 债务批已还的四笔还挂着"未付"）。本次按纪律核销+新账入册。#1/#3/#6/#15（birth-cert 声明式翻转、kernel-overview 逐条机械化、msi compression maximum、GUI harvest/backfill 双向说明）已随 b7cd423 还清删行；#17（领养仪式）已随 bank-sovereignty 赛季落地（mns adopt+单方面 fencing probe 绿）删行；#11（实验六）已交付删行；#21 已结案删行（教训已入赛制记忆：回归在跑不得动 dist/src）。

## 机制债（代码层）

| # | 账 | 出处 | 状态 |
|---|---|---|---|
| 2 | ngrok 隧道后端从未点火实测（现降级可选后端，优先级降） | round-7 | 未付 |
| 4 | msi cloudflared 入包后 installer 实测（staged runtime 已验，installer 是壳） | round-7 | 未付 |
| 5 | federation 编辑 GUI 化（v1 裁定 CLI-only） | electron 期 | 未付 |
| 16e | 会话归因 edge 侧已付（session token+ATTR-L1..L8 全绿）——余账=stdio 侧 tokenization 设计稿攻防+逐宿主实证填 ⚪ 格（正确方向=桶内归因不是拆桶，拆碎即杀死黑板） | stdio-attribution-matrix 考古 | 部分已付 |
| 18 | 分片跨文件夹放置+迁移：stream段/sqlite/密钥强一致依赖，半迁移断电=新腐败面；片边界按什么划未定 | 用户睡前设计输入 | 未付·硬骨头 |
| 19 | 单库分片合片：operator 可指定卷动/封口/手动合片；硬骨头=sqlite 主库单体分片+合片链式哈希证据续接 | 同上 | 未付·硬骨头 |
| 20 | wave-B trust 继承：relocate 重执行形状 trust 不继承——搬迁后重 derive 归因破缺（响亮标注中）。起跑线：tombstone 授权 scope 转译+evidence bundle 随行+转译防伪 probe | round-3 两反咬实证 | 未付 |
| 22 | 多主体架构三改造点：①stream entry 落 speaker 元数据（channel_label 最后一厘米）②蒸馏器提示词 subject-aware（"alice偏好X"entities 标注取代单人"user"融合）③recall requester-aware。单人假设是应用层临时状态不是设计终态——schema 本身多主体就绪（entities 字段），病在提示词与召回框架。core 物理零改动 | 2026-12-24 用户裁决对话 | 挂账·等多宿主实测后动 |
| 23 | ext-skills（Skills over MCP）分发 probe：FastMCP 4.2 级管道逐宿主实测支持度，产出真实数据而非假定——未 probe 前不作任何承诺 | autopilot v2 | 未付 |
| 24 | 深水线状态 probe：replication eviction-recovery 末尾断言的正对照锁位（vacuum-green 普查遗留） | vacuum-green 普查 | 未付 |
| 25 | harvestSessions 无 TTL（ceremonies 稀少但理论无界，小账） | stream-memory-v03 §水位表 | 未付 |

## 传输层长期债（plan B 家族）

| # | 账 | 出处 | 状态 |
|---|---|---|---|
| 7 | end-to-end 加密层：记忆载荷在 MCP 层之上再加密，隧道边缘只见密文——信任转移问题的真解法 | round-9 咬H③ | 记账 |
| 8 | token-out-of-path：token 在 URL path 进 CDN access log，泄漏窗口有限但存在；header 化+宿主兼容性处理 | round-9 咬H④ | 记账 |
| 9 | self-hosted relay 传输：零第三方信任形状终局方案 | round-7 咬F③ | 记账 |
| 26 | own VPS rendezvous（tier 2 会合点）+ multi-candidate failover 排序 | cluster-transport-v1 | 记账 |

## 信任模型长期债

| # | 账 | 出处 | 状态 |
|---|---|---|---|
| 27 | write-only producers（sensor 形）v1 拒收 | asymmetric-trust-v1 | 记账 |
| 28 | mesh/transitive trust 若引入，role 必须迁移上 cert scope（blocking 级——引入即触发） | asymmetric-trust-v1 | 记账·条件触发 |

## 用户肉身参与债

| # | 账 | 出处 | 状态 |
|---|---|---|---|
| 10 | 三宿主实测（真宿主接入+收割——push 后用户第一件会撞上的面，排为首个交付物；autopilot v2 回执链/backfill/@mns 仪式实测并入此账） | round-10 小C备注 | 等用户 |
| 14 | npm publish 未执行——mnesic 包 404，安装流程第一步未闭环 | Ultra 审查 | 等用户裁决 |
| 13 | PCA §0.1.3 举例残留 transcript_locator/host_binding 会话搬运时代类型名（冻结区，需用户批准措辞 hygiene） | Ultra 审查 | 等用户批准 |

## 记录不动

- #12 GPT doctrine 观察：点火源或该独立适用于所有带 TTL/恢复语义对象而非跟随持久化条件——PCA 冻结区，仅记录
