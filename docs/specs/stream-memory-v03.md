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
