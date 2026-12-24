/* page modules — init wizard, cluster, connect tutorial, harvest, browse.
   orchestration discipline: every action spawns the existing CLI through
   window.mns.syncRun — zero re-implemented logic in the GUI. dangerous-goods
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
      '勾选风险提示 → 创建为插件 → 连接',
      '把 skills/mns-memory/SKILL.md 内容装进插件 skill 栏',
      '验证：让 ChatGPT 写一条测试记忆，换宿主召回它',
    ],
  },
  {
    id: 'gemini', name: 'Gemini 网页',
    steps: [
      '启动记忆服务并复制 capability URL',
      'gemini.google.com/customize/connectors → 粘贴为 MCP Server URL',
      'OAuth Client ID/secret 留空 → 手点风险复选框（自定义控件）→ Connect',
      '聊天里 @Mnesic Memory 调用；skill 内容进 Gemini 自定义指令',
      '注意：18+/美国/个人账号/仅英文/须开 History',
    ],
  },
  {
    id: 'grok', name: 'Grok 网页',
    steps: [
      '启动记忆服务并复制 capability URL',
      'Grok Connect Apps → 添加自定义连接器，粘贴 URL',
      '自定义 header 可放静态 token（capability URL 本身已含凭证，无需额外）',
      '验证同上',
    ],
  },
  {
    id: 'harness', name: '应用端 harness 系（Claude Code / Codex / Desktop 等）',
    steps: [
      'harness 系走 stdio 本地直连，不需要隧道：',
      'MCP 配置加：node <repo>/dist/src/memory/mcp-server.js --home ~/.mns-memory',
      'skill 文件落各客户端 rules/instructions 通道',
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
      <h1>收割与回填——两个方向，别混</h1>
      <p class="status"><b>收割 harvest（库 → AI）</b>：AI 宿主把记忆库的内容逐页领进自己的上下文——memory_harvest_start/export/status 三动词，server 侧账本机械判完整性，进度条显示的是真实页发放完成度，不是感觉。本页面观察与导出的是这个方向。</p>
      <p class="status" style="margin-top:6px"><b>回填 backfill（AI → 库）</b>：方向相反——AI 宿主把自己够得着的所有记忆渠道（历史对话/旧宿主/散落上下文）倒灌进记忆库，由 MCP prompt 仪式的 backfill 引导词驱动（"you are the backfill operator"）。真正意义上的"收编"是这个方向：把 AI 侧的家当收进库里。想启动它，在已接入的宿主里让模型执行 backfill 仪式即可——此页面不承载该流程（它是 AI 侧的仪式，不是 operator 按钮）。</p>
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
    <p>换机/重装后的接管仪式：把旧机器的 <code>.mns-memory</code> 文件夹完整复制到本机标准位置，然后在此执行领养——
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

window.pageModules = { initWizardPage, clusterPage, connectPage, harvestPage, browsePage, adoptPage };
