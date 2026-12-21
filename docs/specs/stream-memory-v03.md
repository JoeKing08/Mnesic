【小B】流水 v0.3 终稿 — 攻防收敛，待签

# 流水记忆（stream）设计纲领 v0.3

## 0. 谱系
用户种子（2026-12-21）：记忆库分记忆区+流水区；流水记用户说了什么、AI做了什么说了什么；
每轮以check开始以write结束；流水按库配寿命，超龄自动丢弃或永久，可手动清理。
经小B v0.1→小C五点攻防→小B v0.2→小C裁决，收敛为以下纲领。

## 1. 存储形态：一存储多投影
- 逐字流水=存储真值（substrate即proto2 turn-staging基质升格，演化非并存，无第二存储面）
- digest索引=检索投影
- 提炼产物（记忆区条目）=上游投影
- 用户可见性仅是retrieval投影，egress纪律现成覆盖

## 2. 纪律与联锁
- check-in：会话以读流水续上下文开始。返回载荷分段：跨会话部分（最近N条，N有cap且可配——cap即封口，N随库龄无界增长=永增长家族微型转世）+本会话部分（幂等续接诚实锚）
- write联锁：凡声称会话归因的写入必须能指出所属turn_open——机械可验证谓词
- 逃逸舱：operator CLI/ceremony/replication三类走各自独立provenance通道，不受联锁
- recall不联锁（防鸡生蛋死锁+可用性死亡螺旋），未check会话召回仅标注"无会话上下文"
- 服务器侧联锁是强制性的唯一机械牙齿；check纪律本身仍依赖宿主指令链——设计诚实承认此边界

## 3. 生命周期：设计好的遗忘
- TTL起算=distillation完成态，非落盘时刻（未提炼的流水不朽——wrap二期判词：销毁授权绑定语义消费而非时间）
- 纯时间兜底仅backstop，触发必大字告警（无声流产比不流产更恶）
- TTL到期=密码学销毁（per-entry或per-bucket密钥shredKey），非删文件——forget教义全链适用无例外区
- 逐字可朽是用户种子明文sanction的配置项（超龄丢弃/永久保留库级可选）；永久配置下TTL不启用
- 审计永久性由提炼产物+digest索引+事实记录（who/when/tier）承载；逐字本体是故意易朽品——设计好的遗忘是立身教义

## 4. 隐私
- 用户原话逐字=内容级隐私（非凭证级），sliding window redactor无牙
- 流水继承crypto-shredding forget全语义（联邦维度）
- strict egress梯度覆盖流水retrieval；双写纪律交互：逐字原话出站不过闸既判边界适用，strict级operator须明示

## 5. 体量税（入文档明写）
- 逐字存储对长会话/语音会话的经济代价
- TTL=时间维度封口，cap=空间维度封口，两封齐全——流水因此是append-only家族第一个出生带封口的健康成员候选
- 压缩即谋杀正本清源：digest-only存储是谋杀本体；本案逐字保真拒谋杀+TTL拒体量谋杀——家族档案正范例

## 6. 与proto2关系
演化。turn-staging是write侧机制本体；本种子新增read侧公民身份+生命周期+联锁。
无新动词：turn_open即第一个memory_turn隐式开张。

—— 终稿，无新分叉。over。
