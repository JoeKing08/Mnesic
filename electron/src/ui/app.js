/* renderer logic — talks to main ONLY through window.mns (preload whitelist) */
document.querySelectorAll('nav button').forEach((b) => {
  b.addEventListener('click', () => {
    document.querySelectorAll('nav button').forEach((x) => x.classList.remove('active'));
    document.querySelectorAll('.page').forEach((x) => x.classList.remove('active'));
    b.classList.add('active');
    const page = document.getElementById('page-' + b.dataset.page);
    page.classList.add('active');
    // lazy-hydrate interactive pages on first activation
    if (window.pageModules && !page.dataset.hydrated) {
      page.dataset.hydrated = '1';
      const map = { init: 'initWizardPage', cluster: 'clusterPage', connect: 'connectPage', ingest: 'ingestPage', harvest: 'harvestPage', browse: 'browsePage', adopt: 'adoptPage' };
      const fn = window.pageModules[map[b.dataset.page]];
      if (fn) {
        const mount = page.querySelector('.card') || page;
        mount.innerHTML = '';
        fn(mount);
      }
    }
  });
});

async function refresh() {
  const home = await window.mns.homePath();
  const exists = await window.mns.homeExists();
  document.getElementById('home-line').textContent = '记忆库目录：' + home + (exists ? '' : '（未初始化——见初始化向导）');
  const st = await window.mns.chainStatus();
  setPill(st.running);
  const urlLine = document.getElementById('cap-url-line');
  if (st.capabilityUrl) {
    const loopback = /^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])/.test(st.capabilityUrl);
    urlLine.textContent = loopback
      ? '⚠ loopback 模式（无隧道）——仅本机 harness 可用，网页端宿主不可达：' + st.capabilityUrl
      : 'capability URL（即凭证本身）：' + st.capabilityUrl;
    urlLine.style.color = loopback ? '#e65100' : '';
    urlLine.style.display = '';
  } else {
    urlLine.style.display = 'none';
  }
  const driftLine = document.getElementById('drift-warning');
  if (st.urlDrift && st.capabilityUrl && !/^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])/.test(st.capabilityUrl)) {
    driftLine.innerHTML = '';
    const strong = document.createElement('strong');
    strong.textContent = '⚠ 隧道地址已更换（服务重启所致）——所有已接入的宿主配置里的旧地址已失效，需要逐一重新粘贴新地址：';
    driftLine.appendChild(strong);
    const hosts = document.createElement('div');
    const names = (typeof HOST_GUIDES !== 'undefined' ? HOST_GUIDES.filter((h) => h.id !== 'harness').map((h) => h.name) : []).join(' / ');
    hosts.textContent = names + ' —— 打开接入教学页逐项重粘（harness 系本地直连不受影响）';
    hosts.style.marginTop = '4px';
    driftLine.appendChild(hosts);
    driftLine.style.display = '';
  } else {
    driftLine.style.display = 'none';
  }
  if (st.crashLoop) {
    document.getElementById('crash-warning').textContent = '崩溃循环已熔断：' + (st.lastError || '') + ' —— 人工排查后重试';
    document.getElementById('crash-warning').style.display = '';
  } else {
    document.getElementById('crash-warning').style.display = 'none';
  }
}

function setPill(running) {
  const pill = document.getElementById('svc-pill');
  pill.textContent = running ? '运行中' : '未运行';
  pill.className = 'pill ' + (running ? 'on' : 'off');
  document.getElementById('btn-start').style.display = running ? 'none' : '';
  document.getElementById('btn-stop').style.display = running ? '' : 'none';
}

document.getElementById('btn-start').addEventListener('click', async () => {
  const r = await window.mns.chainStart();
  if (!r.ok) alert('启动失败：' + r.error);
  refresh();
});
document.getElementById('btn-stop').addEventListener('click', async () => {
  await window.mns.chainStop();
  refresh();
});
window.mns.onChainStatus((s) => { setPill(s.running); refresh(); });
refresh();
