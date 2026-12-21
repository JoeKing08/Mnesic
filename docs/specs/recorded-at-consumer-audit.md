# recorded_at 消费者全集审计表（教义 v2.2 第一个操作化产物）

describes-truth-as-of: 3fd5858625b4
generation: 纲领蜕变 capstone——本表是**防御现状审计**（描述性产物），天然符合总结形态。真理源是 src/ 与 test/；表中"已防"行的机制锚定 probe 套件（recencyAgeMs 系列见 retrieval 测试、cert 因果下界见 trust 测试、dedup 数值化见 scanAcrossBanks 实证）——锁：广谱覆盖于 `memory-bank.test.ts`/`retrieval-quality.test.ts`/`tier-federation.test.ts` 家族，逐行精确锚定在案待补（诚实记账：行级锚定精度不足处是已知缝隙不是假装不存在）。

裁定来源：campaign-2 round-18 升 HIGH 时小C 处方——"recorded_at 是全系统被消费
最广的不可信字段，它的消费者清单本轮就该建表"。本表是正式化产物，随防御移动
持续维护：任何新消费者采信 recorded_at 必须登记，任何豁免必须指认真实防线位置
（豁免⑦教训：豁免论证不指认防线=防线移动时豁免静默失效）。

## 字段性质

recorded_at 是 **signer-claimed 不可信事实**：写入者自报时间，攻击者完全控制。
一切消费者必须回答"我怀疑它吗"。

## 消费者全表（七行，round-18 状态 + wave-4 piggyback 后更新）

| # | 消费者 | 消费方式 | 防御状态 | 防御/豁免论证 |
|---|--------|---------|---------|--------------|
| 1 | scoring/recency（retrieval lexical+semantic 两路） | 越新分越高 | **已防**（round-18） | recencyAgeMs：skew 窗（10min）内正常，窗外钳到最老（MAX_SAFE_INTEGER）——postdate 操纵=排名自杀。两路共用同一函数，无碎片 |
| 2 | cert 时间窗验证（trust-derivation） | cert valid_from/valid_to 对照记录时间 | **已防**（round-13） | 因果下界 cross-check：recorded_at 不得早于 ledger 父母 anchor 的 created_at——倒填时间的 commit 其 cert 窗 fail-closed。精度上限=联邦 honest anchors 时钟质量（机制注释明文） |
| 3 | coordination lease cap（valid_to ≤ recorded+30d） | cap 计算 | **豁免**（已指认防线） | 防线位置：parseableHonest 在同一通道**上游**——postdate 超 skew 的条目进不了 cap 计算集合。**豁免监控条款**：parseableHonest 任何修订必须连带 review 本豁免（wave-4 item 5） |
| 4 | dedup（scanAcrossBanks 跨库去重） | 同 id 记忆取较新者 | **已防**（round-17 后审计） | 数值化 Date.parse 比较+skew 外视为操纵证据降权——字符串比较的欺骗面已修 |
| 5 | eviction/cap 淘汰（channel cap 保新逐旧） | 保留最新 N 条 | **部分豁免+洪泛组合已审**（round-14 核验） | cap 本身不防御但驱逐方向是自暴露——洪泛者挤掉的是自己的条目。诚实条目受影响属可用性非完整性问题，已记入设计权衡 |
| 6 | display/审计展示 | 向用户/operator 呈现时间 | **无防御需求** | 展示层不改变语义——误导性展示的风险由上层消费者的防御覆盖。采信即展示，无派生判决 |
| 7 | streaming admit/activation 排序 | activation 顺序依赖因果链非时钟 | **免疫**（结构性） | activation/piggyback admission 全部按因果链+水线组织，不消费 recorded_at 作判决输入——结构性免疫不是豁免 |

## 审计方法（v2.2 操作化模板）

对每个 signer-claimed 字段：枚举消费者全集→逐行问"怀疑它吗"→已防的指认机制，
豁免的指认真实防线位置+监控条款，无防御需求的论证为何无派生判决。一处无条件
采信=防御碎片=HIGH。

## 监控条款

- parseableHonest 修订 → 连带 review 行 3 豁免
- cap eviction 适用类型集合任何扩张 → 连带 review 行 5 豁免——行5论证隐含 cap 只
  作用于 loss_tolerant 通道的前提；lossless 类型进 cap=挤掉诚实条目即存储无损违反，
  "可用性非完整性"当场死亡，豁免自动失效升 HIGH（小C 验收补丁）
- recencyAgeMs 的 skew 窗参数修订 → 连带 review 行 1 与行 3 的窗口一致性
- 新消费者出现 → 本表加行后才许合入（门禁进 review 纪律）
