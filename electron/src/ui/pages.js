/* page modules — init wizard, cluster, connect tutorial, ingest, harvest, browse, adopt.
   orchestration discipline: every action spawns the existing CLI through
   window.mns.syncRun / ingestRun — zero re-implemented logic in the GUI. dangerous-goods
   ceremonies keep type-YES text friction, never buttons (ritual semantics). */

async function initWizardPage(body) {
  const exists = await window.mns.homeExists();
  const home = await window.mns.homePath();
  if (!exists) {
    body.innerHTML = `
      <p>记忆库尚未初始化。初始化会：生成本机设备身份、建立空的信任注册表与联邦骨架（默认封闭集——不手动加 peer 则哪里都不复制）。</p>
      <p class="status">目录：${esc(home)}</p>
      <button class="act" id="btn-init">初始化记忆库</button>
      <pre id="init-out" style="display:none"></pre>`;
    body.querySelector('#btn-init').addEventListener('click', async () => {
      body.querySelector('#btn-init').disabled = true;
      const r = await window.mns.syncRun('init', []);
      const out = body.querySelector('#init-out');
      out.style.display = '';
      out.textContent = (r.stdout + '\n' + r.stderr).trim();
      if (r.ok) setTimeout(() => initWizardPage(body), 800);
      else body.querySelector('#btn-init').disabled = false;
    });
    return;
  }
  // initialized — remote channel step: the chain needs a delegate cert before it can
  // serve. egress is an operator-sovereignty decision — the GUI presents the honest
  // tradeoff and the operator picks explicitly; there is no default.
  const hasChannel = await window.mns.remoteInitialized();
  const r = await window.mns.syncRun('device', []);
  body.innerHTML = `
    <p>记忆库已初始化。</p>
    <pre>${esc((r.stdout || r.stderr || '').slice(0, 1200))}</pre>
    <div class="card" style="margin-top:12px">
      <h1>远程通道（接入宿主前必须）</h1>
      ${hasChannel
        ? '<p class="status">远程通道 default 已就绪——总览页可直接启动服务。</p>'
        : `<p class="status">选择 egress 纪律（出站内容的审查强度——这是你的主权裁决，无默认值）：</p>
      <label><input type="radio" name="egress" value="strict"> strict — 每次出站都需人工确认（最安全，宿主每次读都要你点）</label><br>
      <label><input type="radio" name="egress" value="standard"> standard — 凭据/密钥类拦截，普通记忆放行（推荐）</label><br>
      <label><input type="radio" name="egress" value="open"> open — 全部放行（仅当你完全信任所有接入宿主）</label><br>
      <button class="act" id="btn-remote-init" disabled style="margin-top:8px">铸造远程通道证书</button>
      <pre id="ri-out" style="display:none"></pre>`}
    </div>
    <p class="status" style="margin-top:8px">下一步：集群页 pin 信任对端，或宿主接入页接线第一个宿主。</p>`;
  const btn = body.querySelector('#btn-remote-init');
  if (btn) {
    body.querySelectorAll('input[name=egress]').forEach((radio) => {
      radio.addEventListener('change', () => { btn.disabled = false; });
    });
    btn.addEventListener('click', async () => {
      const egress = body.querySelector('input[name=egress]:checked').value;
      btn.disabled = true;
      const rr = await window.mns.syncRun('remote-init', ['--label', 'default', '--egress', egress]);
      const out = body.querySelector('#ri-out');
      out.style.display = '';
      out.textContent = (rr.stdout + '\n' + rr.stderr).trim().slice(0, 1500);
      if (rr.ok) setTimeout(() => initWizardPage(body), 1200);
      else btn.disabled = false;
    });
  }
}

async function clusterPage(body) {
  body.innerHTML = `
    <div class="card">
      <h1>信任设备</h1>
      <div id="dev-list"><span class="status">读取中…</span></div>
    </div>
    <div class="card">
      <h1>pin 对端设备</h1>
      <p class="status">把对端 <code>mns sync device</code> 输出的 JSON 完整粘贴于此（它是对方设备的身份凭证——确认来源真实再 pin）。</p>
      <textarea id="pin-json" rows="5" style="width:100%"></textarea><br>
      <button class="act" id="btn-pin">pin 这台设备</button>
      <pre id="pin-out" style="display:none"></pre>
    </div>
    <div class="card">
      <h1>联邦布线（federation.json）</h1>
      <p class="status">复制是有线不是无线——只有这里列出的 peer 才会收到你的库字节。全部编辑经 CLI 合约（fed-edit）落盘，GUI 只是编排。</p>
      <div id="fed-state"><span class="status">读取中…</span></div>
    </div>`;
  const r = await window.mns.syncRun('device', []);
  body.querySelector('#dev-list').innerHTML = `<pre>${esc((r.stdout || r.stderr || '（无输出）').slice(0, 3000))}</pre>`;
  body.querySelector('#btn-pin').addEventListener('click', async () => {
    const json = body.querySelector('#pin-json').value.trim();
    if (!json) return;
    // write through a temp file — pin-file is the CLI contract, GUI orchestrates it
    const r2 = await window.mns.pinFile(json);
    const out = body.querySelector('#pin-out');
    out.style.display = '';
    out.textContent = r2.ok ? '已 pin。' + (r2.stdout || '') : '失败：' + (r2.stderr || r2.stdout || 'unknown');
  });
  // B12 federation editing — every mutation rides the fed-edit CLI contract through
  // syncRun; the GUI parses fed-edit --show output for display only (read-parsing is
  // presentation, mutation is always the CLI).
  async function renderFed() {
    const r = await window.mns.syncRun('fed-edit', ['--show']);
    const el = body.querySelector('#fed-state');
    let fed = null;
    try { fed = JSON.parse(r.stdout || 'null'); } catch { fed = null; }
    if (!fed) {
      el.innerHTML = `<span class="status">federation.json 不可读——${esc((r.stderr || 'home 未初始化或文件损坏').slice(0, 200))}</span>`;
      return;
    }
    const peers = fed.peers ?? [];
    let html = `<p class="status">同步周期 cycle_ms=${fed.cycle_ms ?? 30000} <button class="act" id="btn-cycle" style="margin-left:8px">修改周期</button></p>`;
    if (peers.length === 0) {
      html += '<p class="status">（无 peer——封闭集默认，哪里都不复制。配对用 mns sync pair 流程产生 peer。）</p>';
    }
    peers.forEach((peer, i) => {
      html += `<div class="card" style="margin:8px 0;padding:8px">
        <strong>${esc(peer.peer_device_id ?? '?')}</strong>${peer.role ? ' <span class="status">role=' + esc(String(peer.role)) + '</span>' : ''}<br>
        <span class="status">banks: ${esc(JSON.stringify(peer.banks ?? []))}　egress: ${esc(String(peer.egress_dir ?? '—')).slice(0, 80)}</span><br>
        <input type="text" id="banks-${i}" value="${esc((peer.banks ?? []).join(','))}" style="width:40%" placeholder="逗号分隔的库id">
        <button class="act" data-banks-i="${i}" data-peer="${esc(peer.peer_device_id ?? '')}">改 banks</button>
        <button class="act danger" data-remove="${esc(peer.peer_device_id ?? '')}">移除 peer</button>
        <pre id="fed-out-${i}" style="display:none"></pre>
      </div>`;
    });
    el.innerHTML = html;
    el.querySelectorAll('button[data-banks-i]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const i = btn.getAttribute('data-banks-i');
        const peer = btn.getAttribute('data-peer');
        const banks = body.querySelector(`#banks-${i}`).value.trim();
        const rr = await window.mns.syncRun('fed-edit', ['--peer', peer, '--banks', banks]);
        const out = body.querySelector(`#fed-out-${i}`);
        out.style.display = '';
        out.textContent = (rr.stdout + '\n' + rr.stderr).trim();
        if (rr.ok) setTimeout(renderFed, 700);
      });
    });
    el.querySelectorAll('button[data-remove]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const peer = btn.getAttribute('data-remove');
        if (!confirm(`确认移除 peer ${peer}？——移除后它不再收到你的库复制（已发出的字节追不回，停止的是未来）。`)) return;
        const rr = await window.mns.syncRun('fed-edit', ['--remove-peer', peer]);
        if (!rr.ok) alert('移除失败：' + (rr.stderr || rr.stdout).slice(0, 300));
        setTimeout(renderFed, 500);
      });
    });
    const cycBtn = el.querySelector('#btn-cycle');
    if (cycBtn) {
      cycBtn.addEventListener('click', async () => {
        const v = prompt('新的同步周期（毫秒，>=1000）：', String(fed.cycle_ms ?? 30000));
        if (!v) return;
        const rr = await window.mns.syncRun('fed-edit', ['--cycle-ms', v]);
        if (!rr.ok) alert('失败：' + (rr.stderr || rr.stdout).slice(0, 300));
        setTimeout(renderFed, 500);
      });
    }
  }
  renderFed();
}

const HOST_GUIDES = [
  {
    id: 'chatgpt', name: 'ChatGPT 网页',
    steps: [
      '启动记忆服务（总览页大按钮），等 capability URL 出现并复制',
      '打开 chatgpt.com/plugins → 添加自定义 MCP 服务器',
      '粘贴 capability URL，身份验证选 NONE（大写）',
      '勾选风险提示 → 创建为插件 → 连接（纯接 MCP，服务端自教会，免装泛 Skill）',
      '验证：日常开窗首轮 @mns 写一条测试记忆，换宿主召回它',
    ],
  },
  {
    id: 'gemini', name: 'Gemini 网页',
    steps: [
      '启动记忆服务并复制 capability URL',
      'gemini.google.com/customize/connectors → 粘贴为 MCP Server URL',
      'OAuth Client ID/secret 留空 → 手点风险复选框（自定义控件）→ Connect',
      '纯接 MCP，免装泛 Skill；日常开窗首轮 @mns 调用即可',
      '注意：18+/美国/个人账号/仅英文/须开 History',
    ],
  },
  {
    id: 'grok', name: 'Grok 网页',
    steps: [
      '启动记忆服务并复制 capability URL',
      'Grok Connect Apps → 添加自定义连接器，粘贴 URL',
      '自定义 header 可放静态 token（capability URL 本身已含凭证，无需额外）',
      '纯接 MCP，免装泛 Skill；日常开窗首轮 @mns 验证同上',
    ],
  },
  {
    id: 'harness', name: '应用端 harness 系（Claude Code / Codex / Desktop 等）',
    steps: [
      'harness 系走 stdio 本地直连，不需要隧道：',
      'MCP 配置加：node <repo>/dist/src/memory/mcp-server.js --home ~/.mns',
      '纯接 MCP 即可（服务端工具描述自带完整行为规范，无需手工装泛 Skill）',
      '本地信任无鉴权——物理边界诚实：字节是否到云不在服务端射程',
    ],
  },
];

// bite-H trust-transfer declaration — the https lock is a presentation, not a trust
// boundary. quick tunnels terminate TLS at the cloudflare edge: memory content
// (egress-redacted but still memory content) and the capability token physically
// pass cloudflare in plaintext-inside-their-edge. this is the REAL price of
// zero-config, and the operator must see it BEFORE wiring, not discover it after.
const TRUST_TRANSFER_NOTE = '接入前必读的信任声明：经云隧道（cloudflare）中转时，传输加密在 cloudflare 边缘终止——cloudflare 技术上能看到传输内容（你的记忆条目与接入凭证）。' +
  'egress-redact 防的是 AI 宿主乱说话，管不到隧道中转这一段，两件事别混。' +
  '介意者：用 harness 系本地直连（不经过任何第三方），或高级用户自备隧道/中继。这个选择权是你的，不是产品的。';

function connectPage(body) {
  body.innerHTML = `<div class="card" style="border:1px solid #e65100">
    <p style="color:#e65100;margin:0">${esc(TRUST_TRANSFER_NOTE)}</p>
  </div>` + HOST_GUIDES.map((h, i) => `
    <div class="card">
      <h1>${i + 1}. ${esc(h.name)}</h1>
      <ol>${h.steps.map((s) => `<li style="margin:6px 0">${esc(s)}</li>`).join('')}</ol>
    </div>`).join('') + `
    <div class="card">
      <h1>当前 capability URL</h1>
      <div id="conn-url" class="status">服务未运行——总览页启动后此处显示</div>
    </div>`;
  window.mns.chainStatus().then((st) => {
    if (st.capabilityUrl) body.querySelector('#conn-url').textContent = st.capabilityUrl;
  });
}

function harvestPage(body) {
  body.innerHTML = `
    <div class="card">
      <h1>收割与导出——与「旧会话收编」区分</h1>
      <p class="status"><b>收割 harvest（库 → AI）</b>：AI 宿主把记忆库的内容逐页领进自己的上下文——memory_harvest_start/export/status 三动词，server 侧账本机械判完整性。本页面承载库导出方向。</p>
      <p class="status" style="margin-top:6px"><b>旧会话批量离线收编（AI → 库）</b>：已升级为独立的「旧会话收编」标签页（<code>mns ingest</code>）——采集与提炼物理分离，先解析原记录再由你配置的 Distiller 离线提炼，并支持按批一键撤回。</p>
      <h1 style="margin-top:14px">operator 导出（mns sync dump）</h1>
      <p class="status">导出默认加密形态（毁 key 即销毁导出物）。明文导出是危险品仪式——需要键入 YES 的文本摩擦，永不按钮化。</p>
      <button class="act" id="btn-dump">加密导出全部记忆</button>
      <pre id="dump-out" style="display:none"></pre>
      <div style="margin-top:12px;border-top:1px solid #ddd;padding-top:10px">
        <p class="status" style="color:#b71c1c">危险品：明文导出（包含逐字流水需另确认）</p>
        <label class="status">键入大写 YES 确认你理解导出物不受 forget 管辖、物理销毁责任在你：</label><br>
        <input type="text" id="yes-input" placeholder="YES" style="margin:6px 0;padding:4px;width:100px">
        <button class="act stop" id="btn-dump-plain" disabled>明文导出</button>
      </div>
      <pre id="dump-plain-out" style="display:none"></pre>
    </div>`;
  const yesInput = body.querySelector('#yes-input');
  const plainBtn = body.querySelector('#btn-dump-plain');
  yesInput.addEventListener('input', () => {
    plainBtn.disabled = yesInput.value !== 'YES';
  });
  body.querySelector('#btn-dump').addEventListener('click', async () => {
    const r = await window.mns.syncRun('dump', []);
    const out = body.querySelector('#dump-out');
    out.style.display = '';
    out.textContent = (r.stdout + '\n' + r.stderr).trim().slice(0, 3000);
  });
  plainBtn.addEventListener('click', async () => {
    const r = await window.mns.syncRun('dump', ['--plaintext', '--yes']);
    const out = body.querySelector('#dump-plain-out');
    out.style.display = '';
    out.textContent = (r.stdout + '\n' + r.stderr).trim().slice(0, 3000);
    yesInput.value = '';
    plainBtn.disabled = true;
  });
}

function browsePage(body) {
  body.innerHTML = `
    <div class="card">
      <h1>记忆浏览（只读）</h1>
      <p class="status">只读面继承 memory-gui 姿势：内容经转义、零写路径。完整检索体验用 <code>mns sync gui</code> 的独立浏览器实例；此处为内嵌精简版。</p>
      <input type="text" id="q" placeholder="搜索内容或标签…" style="width:60%;padding:5px">
      <button class="act" id="btn-q" style="margin-left:8px">搜索</button>
      <div id="browse-out" style="margin-top:12px"></div>
    </div>`;
  async function run() {
    const q = body.querySelector('#q').value.trim();
    const r = await window.mns.bankScan(q);
    const out = body.querySelector('#browse-out');
    if (!r.ok) { out.innerHTML = `<span class="status">${esc(r.error || '读取失败')}</span>`; return; }
    if (r.entries.length === 0) { out.innerHTML = '<span class="status">无匹配记忆</span>'; return; }
    out.innerHTML = '<table><tr><th>重要度</th><th>类别</th><th>内容</th><th>tier</th></tr>' + r.entries.slice(0, 100).map((e) =>
      `<tr><td>${e.importance}</td><td>${esc(e.category || '')}</td><td>${esc((e.content || '').slice(0, 120))}</td><td class="tier">${esc(e.trust_tier || '')}</td></tr>`
    ).join('') + '</table>';
  }
  body.querySelector('#btn-q').addEventListener('click', run);
  run();
}

function esc(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}


async function adoptPage(body) {
  // bank-sovereignty §4 wizard: unilateral fencing takeover of a copied home.
  // orchestration discipline: zero re-implemented logic — every step spawns the CLI;
  // dangerous-goods friction is type-YES text, never a button (ritual semantics).
  const home = await window.mns.homePath();
  const exists = await window.mns.homeExists();
  body.innerHTML = `
    <p>换机/重装后的接管仪式：把旧机器的 <code>.mns</code> 文件夹完整复制到本机标准位置，然后在此执行领养——
    领养会把每个库的 fencing epoch 单方面跳变 +1000：<b>旧机器就算还活着，它之后的所有写入在数学上全部作废</b>，无需旧机器配合。</p>
    <p class="status">标准位置：<code>${esc(home)}</code> ${exists ? '（已存在）' : '（当前不存在——先把旧 home 复制到这里）'}</p>
    <div class="card" style="margin-top:8px">
      <h1>第一步：预检（只读，什么都不动）</h1>
      <button class="act" id="btn-adopt-dry">预检这个家</button>
      <pre id="adopt-dry-out" style="display:none"></pre>
    </div>
    <div class="card" id="adopt-exec-card" style="margin-top:8px;display:none">
      <h1>第二步：执行领养（危险品仪式）</h1>
      <p class="status">确认旧机器上的服务已停止。输入 YES 执行单方面 fencing 接管：</p>
      <input id="adopt-yes" placeholder="输入 YES" style="font-size:14px;padding:4px 8px">
      <button class="act stop" id="btn-adopt-exec" disabled>执行领养</button>
      <pre id="adopt-exec-out" style="display:none"></pre>
    </div>`;
  body.querySelector('#btn-adopt-dry').addEventListener('click', async () => {
    const out = body.querySelector('#adopt-dry-out');
    out.style.display = '';
    out.textContent = '预检中…';
    const r = await window.mns.syncRun('adopt', ['--dry-run']);
    out.textContent = (r.stdout + '\n' + r.stderr).trim();
    if (r.ok) {
      body.querySelector('#adopt-exec-card').style.display = '';
    }
  });
  body.querySelector('#adopt-yes').addEventListener('input', (e) => {
    body.querySelector('#btn-adopt-exec').disabled = e.target.value.trim() !== 'YES';
  });
  body.querySelector('#btn-adopt-exec').addEventListener('click', async () => {
    const btn = body.querySelector('#btn-adopt-exec');
    btn.disabled = true;
    const out = body.querySelector('#adopt-exec-out');
    out.style.display = '';
    out.textContent = '执行中…';
    const r = await window.mns.syncRun('adopt', []);
    out.textContent = (r.stdout + '\n' + r.stderr).trim();
    if (!r.ok) btn.disabled = false;
  });
}

async function ingestPage(body) {
  body.innerHTML = `
    <div class="card">
      <h1>1. Distiller 离线提炼端点配置</h1>
      <p class="status">采集与提炼物理分离：解析仅用确定性/声明式配方，不向原对话宿主请求摘要；仅在需要离线提炼成长期记忆时调用你配置的 OpenAI 兼容端点。</p>
      <div id="ing-cfg-status" class="status" style="margin:6px 0">读取配置中…</div>
      <div style="display:grid;gap:8px;max-width:640px">
        <label class="status">API Endpoint URL：<br><input type="text" id="ing-url" placeholder="https://api.openai.com/v1/chat/completions" style="width:100%;padding:5px"></label>
        <label class="status">Model：<br><input type="text" id="ing-model" placeholder="gpt-4o-mini" style="width:100%;padding:5px"></label>
        <label class="status">API Key（留空表示保留已存密钥）：<br><input type="password" id="ing-key" placeholder="sk-..." style="width:100%;padding:5px"></label>
      </div>
      <div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap">
        <button class="act" id="btn-ing-save">保存配置</button>
        <button class="act" id="btn-ing-test">连通性自检</button>
      </div>
      <pre id="ing-cfg-out" style="display:none"></pre>
    </div>
    <div class="card">
      <h1>2. 选择来源、异构预检与批量收编（mns ingest）</h1>
      <p class="status">支持本地导出文件（<code>.jsonl/.json/.html/.txt/.md</code>）、目录、SQLite 数据库（<code>.vscdb/.sqlite/.db</code>）或公开 <code>https://</code> 分享链接。首次遇到新格式指纹会强制展示按角色抽样的预览确认。</p>
      <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
        <input type="text" id="ing-target" placeholder="输入文件/目录路径，或 https:// 公开链接" style="flex:1;min-width:260px;padding:6px">
        <button class="act" id="btn-pick-file">选文件</button>
        <button class="act" id="btn-pick-dir">选文件夹</button>
      </div>
      <div style="margin-top:8px;display:flex;gap:14px;flex-wrap:wrap">
        <label class="status"><input type="checkbox" id="ing-force"> 忽略增量游标重扫（<code>--force</code>）</label>
        <label class="status"><input type="checkbox" id="ing-single"> 允许单边残卷（<code>--allow-single-sided</code>）</label>
      </div>
      <details style="margin-top:8px">
        <summary class="status" style="cursor:pointer">自定义 SQLite 查询（仅非标准表结构时填写）</summary>
        <div style="display:grid;gap:6px;margin-top:6px;max-width:640px">
          <input type="text" id="ing-sql" placeholder="SELECT id, role, text, ts FROM messages ORDER BY id ASC" style="padding:4px">
          <div style="display:flex;gap:6px;flex-wrap:wrap">
            <input type="text" id="ing-role-col" placeholder="role 列名" style="flex:1;padding:4px">
            <input type="text" id="ing-text-col" placeholder="text 列名" style="flex:1;padding:4px">
          </div>
        </div>
      </details>
      <div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap">
        <button class="act" id="btn-ing-preview">1. 预检与预览样本</button>
        <button class="act" id="btn-ing-confirm">2. 确认指纹（仅缓存配方）</button>
        <button class="act" id="btn-ing-distill">3. 确认并离线提炼入库</button>
      </div>
      <div id="ing-run-hint" class="status" style="margin-top:8px"></div>
      <pre id="ing-run-out" style="display:none"></pre>
    </div>
    <div class="card">
      <h1>3. 收编批次记录与一键撤回</h1>
      <p class="status">每批离线提炼都会分配唯一 <code>batch_id</code>；发现误提取可一键整批遗忘并重置对应文件增量游标。</p>
      <div id="ing-batches"><span class="status">加载批次中…</span></div>
      <pre id="ing-undo-out" style="display:none"></pre>
    </div>`;

  const cfgStatus = body.querySelector('#ing-cfg-status');
  const urlInput = body.querySelector('#ing-url');
  const modelInput = body.querySelector('#ing-model');
  const keyInput = body.querySelector('#ing-key');
  const cfgOut = body.querySelector('#ing-cfg-out');

  async function loadCfg() {
    const r = await window.mns.ingestRun(['config', '--show']);
    try {
      const cfg = JSON.parse(r.stdout || '{}');
      if (cfg.url) urlInput.value = cfg.url;
      if (cfg.model) modelInput.value = cfg.model;
      cfgStatus.textContent = cfg.configured
        ? `当前已配置：${cfg.model || '(default)'} @ ${cfg.url}${cfg.key_present ? '（密钥已保存）' : '（无密钥）'}`
        : '尚未配置离线提炼端点（预检/预览不需要端点，仅 --distill 需要）。';
    } catch {
      cfgStatus.textContent = '配置读取失败：' + (r.stderr || r.stdout || 'unknown').slice(0, 200);
    }
  }

  async function loadBatches() {
    const box = body.querySelector('#ing-batches');
    const r = await window.mns.ingestRun(['batches', '--json']);
    let list = [];
    try { list = JSON.parse(r.stdout || '[]'); } catch { list = []; }
    if (!Array.isArray(list) || list.length === 0) {
      box.innerHTML = '<span class="status">暂无离线提炼批次记录。</span>';
      return;
    }
    box.innerHTML = list.map((b) => {
      const active = !b.undone_at;
      const count = Array.isArray(b.written_ids) ? b.written_ids.length : 0;
      const badge = active ? '<span class="pill on">ACTIVE</span>' : `<span class="pill off">UNDONE ${esc(String(b.undone_at))}</span>`;
      const btn = active ? `<button class="act stop" data-undo-batch="${esc(String(b.batch_id))}">撤回此批</button>` : '';
      return `<div class="card" style="margin:8px 0;padding:10px">
        <div><strong>${esc(String(b.batch_id))}</strong> ${badge}　<span class="status">写入 ${count} 条 · ${esc(String(b.created_at || ''))}</span></div>
        <div class="status" style="margin:4px 0;word-break:break-all">${esc(String(b.target || ''))}</div>
        ${btn}
      </div>`;
    }).join('');
    box.querySelectorAll('button[data-undo-batch]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const batchId = btn.getAttribute('data-undo-batch');
        if (!confirm(`确认撤回批次 ${batchId} 写入的全部记忆并重置游标？`)) return;
        btn.disabled = true;
        const ur = await window.mns.ingestRun(['undo', batchId]);
        const uOut = body.querySelector('#ing-undo-out');
        uOut.style.display = '';
        uOut.textContent = (ur.stdout + '\n' + ur.stderr).trim();
        await loadBatches();
      });
    });
  }

  body.querySelector('#btn-ing-save').addEventListener('click', async () => {
    const u = urlInput.value.trim();
    const m = modelInput.value.trim();
    const k = keyInput.value;
    if (!u) { alert('请填写 API Endpoint URL'); return; }
    const args = ['config', '--url', u];
    if (m) args.push('--model', m);
    if (k) args.push('--key', k);
    const r = await window.mns.ingestRun(args);
    cfgOut.style.display = '';
    cfgOut.textContent = (r.stdout + '\n' + r.stderr).trim();
    keyInput.value = '';
    await loadCfg();
  });

  body.querySelector('#btn-ing-test').addEventListener('click', async () => {
    cfgOut.style.display = '';
    cfgOut.textContent = '连通性自检中…';
    const r = await window.mns.ingestRun(['config', '--test']);
    cfgOut.textContent = (r.stdout + '\n' + r.stderr).trim();
  });

  const targetInput = body.querySelector('#ing-target');
  body.querySelector('#btn-pick-file').addEventListener('click', async () => {
    const p = await window.mns.pickFile();
    if (p) targetInput.value = p;
  });
  body.querySelector('#btn-pick-dir').addEventListener('click', async () => {
    const p = await window.mns.pickDirectory();
    if (p) targetInput.value = p;
  });

  async function runIngest(mode) {
    const target = targetInput.value.trim();
    if (!target) { alert('请先选择文件/目录或输入公开链接'); return; }
    const args = [target];
    if (mode === 'confirm' || mode === 'distill') args.push('--confirm');
    if (mode === 'distill') args.push('--distill');
    if (body.querySelector('#ing-force').checked) args.push('--force');
    if (body.querySelector('#ing-single').checked) args.push('--allow-single-sided');
    const sql = body.querySelector('#ing-sql').value.trim();
    const roleCol = body.querySelector('#ing-role-col').value.trim();
    const textCol = body.querySelector('#ing-text-col').value.trim();
    if (sql || roleCol || textCol) {
      if (!sql || !roleCol || !textCol) { alert('自定义 SQLite 需同时填写 SQL、role 列名与 text 列名'); return; }
      args.push('--sql', sql, '--role-col', roleCol, '--text-col', textCol);
    }
    const hint = body.querySelector('#ing-run-hint');
    const out = body.querySelector('#ing-run-out');
    hint.textContent = '执行中…';
    out.style.display = '';
    out.textContent = '';
    const r = await window.mns.ingestRun(args);
    out.textContent = (r.stdout + '\n' + r.stderr).trim().slice(0, 8000);
    if (r.code === 2) {
      hint.textContent = '检测到未确认的新格式指纹：请核对下方按角色抽样的预览确认归属无误，再点击「2. 确认指纹」或「3. 确认并离线提炼入库」。';
    } else if (r.ok) {
      hint.textContent = mode === 'distill' ? '批量收编与离线提炼完成。' : '验证门通过。';
    } else {
      hint.textContent = `执行失败（exit ${r.code}），请查看下方详细诊断。`;
    }
    if (mode === 'distill') await loadBatches();
  }

  body.querySelector('#btn-ing-preview').addEventListener('click', () => runIngest('preview'));
  body.querySelector('#btn-ing-confirm').addEventListener('click', () => runIngest('confirm'));
  body.querySelector('#btn-ing-distill').addEventListener('click', () => runIngest('distill'));

  await loadCfg();
  await loadBatches();
}

window.pageModules = { initWizardPage, clusterPage, connectPage, ingestPage, harvestPage, browsePage, adoptPage };
