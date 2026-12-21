# 设计债务：记忆库发现机制缺失（bank-discovery）

来源：用户提问（2026-12-21）"现在ai怎么知道自己能访问哪些记忆库？"

## 现状答案
不知道，也没办法知道。当前机制是**接线即授权**：宿主连上哪个 MCP 端点就用哪个库，
端点本身即访问授权（capability 语义）。多记忆库场景下：
- AI 没有"我是谁、我能访问哪些库"的自我认知接口
- 没有库清单/发现原语
- 跨库检索（scanAcrossBanks 存在）的边界对 AI 不可见

## 教义锚点
"共享/隔离是多记忆库和单AI可访问多记忆库该管的事情"——用户钦定教义指向的
正是这个未建层。访问控制层的地基：发现（discovery）先于授权细化（authorization refinement）。

## 待设计问题清单
1. discovery 是 MCP 原语（memory_banks_list）还是通道带外知识？
2. 库间信任边界如何在 discovery 应答中表达（egress tier/tier ceiling per bank）？
3. 一个端点后挂多库 vs 多端点各挂一库——两种形态的发现语义是否同构？
4. 发现应答本身的信息泄露面（库存在性=元信息）是否需授权前置？
5. 与 stream-memory v0.3 的交互：流水的跨库连续性（check-in 跨库投影？）

## 状态
记账未攻。排队于流水实现之后或与流水实现合并攻防。

## post-round design agenda (user-seeded 2026-12-21, four items)
1. **防呆式收取全部记忆** — guided step-by-step capture ceremony (anti-context-overflow, anti-loss); reversal of passive injection into active harvest.
2. **export 全部记忆动词** — mechanical verbatim dump, never recall-dependent; the cross-session remembrance of web hosts is the feature, export is orthogonal.
3. **纲领→总结** — after the 20 rounds close, regenerate thp docs FROM the verified implementation (code is truth, docs are description); PCA paradigm doc stays upstream prescriptive纲领 by design, unpolluted.
4. **多记忆库写入指向** — default-write-every-writable-bank vs targeted vs AI-decides; leaning default-every-bank (deciding-where delegates server burden to AI discipline — round-11 genus), but a real design fork for owner+xiaob+xiaoc trilateral ruling.

## post-round hard rule (xiaoc round-19 closing, adopted): artifact birth certificate
Every new artifact/evidence/ledger kind is born with THREE pieces or it is not born at all:
**replication classification + closure semantics + ignition source**. Rounds 16/18/19 were the
same-shaped self-bite three times — a process gap, not a memory problem. Candidate: lint or SKILL hard entry.
