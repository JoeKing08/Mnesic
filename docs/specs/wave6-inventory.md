# wave-6 盘点清单（2026-12-19 暂停盘点裁定）

> 小C 盘点条款 (a)(b) 兑现件：lint 挂载状态+签署文物归档+用户裁决事项。

## 一、wave-6 交付清单（468/468 全绿，本地 7 commit 未 push）

| 件 | 内容 | commit |
|---|---|---|
| P0 | 生产编排环：pipe 首次生产形状端到端闭环（五环探针 P0-4），per-bank/device-global 双轨分类学诞生，lag 不等式 fail-fast | 7b4f2ca..ff775f7 |
| P1 | witness 四条件验证：身份绑定封死合法签名伪证，canonicalization 版本绑定 | 5d341de |
| T4 | 活洞 HIGH 修复：commit proof 三态化加载（absent/valid/forged），责任切割 authenticity/authority | 298167a+10d089e |
| P2 | 同效路径枚举器 lint：12 消费文件在册，七案家族绝育 | 307c5c3 |

## 二、lint 双器 CI 挂载状态（盘点条款 a）

- `check:signoff` / `check:same-effect-path` 已入 package.json + ci.yml 架构检查步
- 挂载时当场立功：P1 新增 import 未登记 whitelist 被抓——注册表漂移防护条款生效实证
- CI 仍是 workflow_dispatch 手动触发（用户刻意设计，永不改）——lint 进 CI 不等于自动跑，
  手动 dispatch 时才执行。**残余缺口：本地 commit 无钩子**——lint 绿靠纪律不靠强制，
  是否加 pre-commit hook 是用户裁决事项

## 三、签署文物物理归档（盘点条款 b）

| 文物 | 位置 |
|---|---|
| pipe-orchestration v1.0+§3.7 | docs/specs/pipe-orchestration-wave6.md |
| witness 验证+T4 联邦 tier+P2 枚举器 | docs/specs/witness-verification-and-tier-federation-wave6.md |
| 核销 manifest ×2 | docs/specs/signoff/*.signoff.json |
| lint 器 ×2 | scripts/spec-signoff-check.mjs / same-effect-path-lint.mjs |

## 四、教义级入账（wave-6 净产出）

- witness 三命题切分：谁签的/谁说了什么/谁收到了——三验其三，缺一条证据即装饰
- 密码学真伪与信任授权是两层判决，前层无时间后层全时间，压缩即谋杀
- tier 构造性 device-local；同字节不同 tier 是特征不是 bug（T4-5 界碑）
- 消费路径数量无人枚举=同效路径家族病理；绝育靠枚举不靠记忆
- simulation 是状态不是性质——豁免携带 expires-if

## 五、用户裁决事项（等用户拍板，机制层无权决定）

1. **产品化三件**：npm 发包（分发形态）/内置 StreamableHTTP 远程 MCP（部署信任面）/
   GUI（用户关系）——用户 flow 决策
2. **push/CI 解冻**：本地已攒 8 个 commit（含 Gemini 修复 a3fcaac+wave-6 全部）
3. **pre-commit hook**：lint 双器是否本地强制（现在是纪律不是法律）
4. **wave-7 方向**：产品化优先 vs 多 host 实测优先（任务 60/61 三宿主实测仍在 PARKED）