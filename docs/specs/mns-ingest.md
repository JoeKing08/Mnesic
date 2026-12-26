# Mnesic 批量旧会话收编规范（`mns ingest`）

## 1. 运行时前提与设计目标

- **最低运行时基线**：Node.js `>= 22.18.0`（与仓库 `package.json` `engines.node` 及 CI 矩阵一致），零第三方运行时依赖。SQLite 只读查询使用 Node 原生 `node:sqlite`（当前上游标注为 Release Candidate，在只读采集路径按需启用）。
- **核心原则**：
  - **采集与提炼物理分离**：原宿主模型仅产生对话，不参与旧记忆搬运与总结。所有外部来源先经确定性提取转为统一无损事件流（Canonical Event IR），再由 Mnesic 配置的指定 Distiller 离线统一提炼。
  - **统一编排 + 可插拔物理获取**：对外保留唯一入口 `mns ingest <source>`，底层按资源形态拆分为极简可插拔获取模块（本地文件/目录、公开 URL、只读 SQLite、浏览器扩展直推、纯文本兜底）。
  - **声明式配方作为唯一内置自动执行通道**：默认仅执行声明式配方（JSON/JSONL 路径规则、CSS 选择器与内嵌 JSON 路径、只读 SQL `SELECT`），无任意代码执行面。若未来扩展模型合成脚本兜底，需运行在 OS 级隔离环境（受限容器或独立低权限账户、断网、显式 `env: {}`、内存与超时上限），`node --permission` 仅作纵深防御而非恶意代码沙盒。

## 2. 五段式编排管线

1. **Source Acquisition（物理获取层）**：
   - 本地文件与目录递归展开，按来源哈希与游标支持增量续扫；
   - 公开 URL 采集执行内网/回环地址拦截（SSRF 防护）与响应体上限控制，网页渲染配合滚底与轮数收敛检测（未收敛标 `completeness: "incomplete"`）；
   - SQLite 使用 `node:sqlite`（`readOnly: true`）按只读 `SELECT` 语法白名单与行数上限流式查询；
   - 需登录态或重度虚拟滚动的云端页面优先通过浏览器轻扩展在已登录标签页完成展开后直推本机 `127.0.0.1`。
2. **Structural Shape Sketching（全文件异构采样）**：
   - 扫描全文件或数组，对出现过的每种异构节点结构各抽 1 条短样本（附带 `current_node`、`mapping` 等顶层控制字段），暴露后半段才出现的 `tool_result`、thinking 块与分叉树；
   - 复合指纹绑定来源类型、全路径 Shape 哈希（或 URL 路由模板 + DOM 骨架哈希 / SQLite 表结构哈希）、配方哈希与 Event IR schema 指纹。
3. **Declarative Recipe Execution（声明式配方执行）**：
   - 内置并支持缓存的声明式配方覆盖 Claude Code `.jsonl`（分离 `role: "user"` 中嵌套的 `tool_result`）、ChatGPT `mapping` 树（从 `current_node` 沿 `parent` 回溯主干丢弃废弃重生成分支）、通用消息数组、只读 SQLite 查询及 HTML 实体/内嵌 JSON 提取。
4. **Validation Gate & Cache Governance（验证门与缓存治理）**：
   - **按 `locator` 逐条回源核对**：每条事件携带精确 `locator`，验证器按 `locator` 回源复核文本与角色字段；
   - **解码叶节点文本池保序覆盖率**：在解码反转义与折叠空白后的叶节点池上计算覆盖率，作为异常检测指标；
   - **首次新指纹强制人工预览**：按异构节点类型各展示代表性预览（标注角色归属），确认后固化进本地配方缓存；
   - **运行期金丝雀不变量**：结合来源预期与 `completeness` 检测单边角色塌陷、覆盖率骤降与顺序错乱，异常时熔断缓存。
5. **Canonical Event IR & Offline Distillation（无损事件流与离线提炼）**：
   - 无损保留 `event_id`、`parent_event_id`、`branch_id`、`actor { kind, id }`、`event_type`、`channel`、`ts`、`content[]`、`text`、`locator` 与 `raw_payload_ref`；
   - 去重优先使用来源原生事件 ID，缺失时组合稳定位置与内容哈希，保留相邻位置内容相同的独立事件；
   - 已含 `mns-sid-...` Beacon 的本地会话仅跳过 `verbatim: true` 且非 `backfilled` 的已结账轮次；低保真（`verbatim: false`）或 `backfilled: true` 轮次在离线收编时允许补升为逐字原稿；
   - 跨会话批处理按 `session_ts` 升序（缺失时保导出顺序）送入 Distiller 辅助理解演进脉络，实际覆写与冲突仍遵循 Mnesic 双时态有效期与冲突裁决机制；
   - Distiller 输入强制包装为 `[SPEAKER=HUMAN_OWNER | ...]` 与 `[SPEAKER=AI_ASSISTANT | ...]`，输出统一第三人称，并通过机械证据锚点校验：
     - **直陈模式**：`human_quote` 命中对应 `human` 事件原文；
     - **提议 + 拍板成对模式**：`ai_proposal_quote` 命中拍板前有限窗口（默认 1–3 轮或显式 `proposal_event_id`）内的 `assistant` 事件原文，且 `human_ratification_quote` 命中人类拍板事件原文。仅有 AI 提议而无人类拍板的条目被拒绝。
   - 常规偏好与事实（300–700 分）带溯源锚点以 `owner_delegated` 自动落库（纯无结构兜底为 `unverified_import`），850+ 高风险地板候选与冲突项汇总进入待审队列集中确认。
