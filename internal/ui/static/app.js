(() => {
  const tokenMeta = document.querySelector('meta[name="pkgdex-token"]');
  const API_TOKEN = tokenMeta ? tokenMeta.getAttribute('content') : '';

  const state = {
    platform: '',
    lastItems: [],
    downloads: new Map(),
    rules: [],
  };

  const $ = (id) => document.getElementById(id);

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function isSafeHref(u) {
    return /^(https?:\/\/|magnet:)/i.test(String(u ?? '').trim());
  }

  function formatBytes(n) {
    if (!n || n <= 0) return '0 B';
    const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
    let v = n;
    let i = 0;
    while (v >= 1024 && i < units.length - 1) {
      v /= 1024;
      i++;
    }
    return `${i === 0 ? v : v.toFixed(1)} ${units[i]}`;
  }

  function toast(msg, isErr = false) {
    const el = document.createElement('div');
    el.className = 'toast' + (isErr ? ' toast-err' : '');
    el.textContent = msg;
    $('toastContainer').appendChild(el);
    setTimeout(() => el.remove(), 3400);
  }

  async function api(url, opts = {}) {
    const headers = Object.assign({ 'X-Pkgdex-Token': API_TOKEN }, opts.headers || {});
    if (opts.body && !headers['Content-Type']) {
      headers['Content-Type'] = 'application/json';
    }
    const res = await fetch(url, Object.assign({}, opts, { headers }));
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  // Navigation
  function switchTab(tab) {
    document.querySelectorAll('.nav-item').forEach((b) => {
      b.classList.toggle('active', b.dataset.tab === tab);
    });
    document.querySelectorAll('.panel').forEach((p) => {
      p.classList.toggle('active', p.id === `tab-${tab}`);
    });
    if (tab === 'watchlist') loadWatchlist();
    if (tab === 'sources' || tab === 'workshop') loadSources();
    if (tab === 'downloads') renderDownloads();
  }

  $('mainNav').addEventListener('click', (e) => {
    const btn = e.target.closest('.nav-item');
    if (btn) switchTab(btn.dataset.tab);
  });

  // Platform chips
  $('platformChips').addEventListener('click', (e) => {
    const chip = e.target.closest('.chip');
    if (!chip) return;
    state.platform = chip.dataset.os || '';
    document.querySelectorAll('#platformChips .chip').forEach((c) => {
      c.classList.toggle('active', c === chip);
    });
  });

  // Info & Badges
  async function loadInfo() {
    try {
      const info = await api('/api/info');
      $('statSummary').textContent = `${info.rules_count} 规则 · ${info.feeds_count} 订阅`;
      $('downloadDirLabel').textContent = info.download_dir || './downloads';
      const uBadge = $('badgeUpdates');
      uBadge.textContent = info.updates_count;
      uBadge.classList.toggle('hidden', !info.updates_count);
    } catch (_) {}
  }

  // Search
  $('searchForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const query = $('searchInput').value.trim();
    if (!query) {
      toast('请输入搜索关键词', true);
      return;
    }
    const btn = $('btnSearch');
    btn.disabled = true;
    btn.textContent = '检索中...';
    $('searchNotices').innerHTML = '';
    try {
      const data = await api('/api/search', {
        method: 'POST',
        body: JSON.stringify({
          query,
          platform: state.platform,
          limit: 40,
          check: $('chkAlive').checked,
          no_breaker: $('chkNoBreaker').checked,
        }),
      });
      const rep = data.report || {};
      state.lastItems = rep.items || [];
      renderSearchResults(rep, data.elapsed_ms || 0);
    } catch (err) {
      toast(`检索失败: ${err.message}`, true);
    } finally {
      btn.disabled = false;
      btn.textContent = '检索';
    }
  });

  function renderSearchResults(rep, elapsedMs) {
    const items = rep.items || [];
    const meta = $('searchMeta');
    meta.classList.remove('hidden');
    let metaText = `找到 ${items.length} 条结果 · 耗时 ${elapsedMs} ms`;
    if (rep.dropped_dead > 0) metaText += ` · 已剔除 ${rep.dropped_dead} 条死链`;
    meta.textContent = metaText;

    const notices = $('searchNotices');
    notices.innerHTML = '';
    (rep.warnings || []).forEach((w) => {
      const div = document.createElement('div');
      div.className = 'notice notice-warn';
      div.textContent = `[告警 · ${w.source_id}] ${w.error}`;
      notices.appendChild(div);
    });
    (rep.errors || []).forEach((er) => {
      const div = document.createElement('div');
      div.className = 'notice notice-err';
      div.textContent = `[失败源 · ${er.source_id}] ${er.error}`;
      notices.appendChild(div);
    });

    const grid = $('resultsGrid');
    if (items.length === 0) {
      grid.innerHTML = `<div class="empty-state glass"><div class="empty-title">未找到匹配结果</div><div class="empty-desc">尝试更换关键词、放宽平台筛选或检查信源健康状态。</div></div>`;
      return;
    }
    grid.innerHTML = items.map((it, idx) => {
      const ver = it.version ? `<span class="pill pill-ver">v${esc(it.version)}</span>` : '';
      const size = it.size_bytes > 0 ? `<span class="pill">${esc(formatBytes(it.size_bytes))}</span>` : (it.size_raw ? `<span class="pill">${esc(it.size_raw)}</span>` : '');
      const date = it.published_at ? `<span class="pill">${esc(it.published_at.slice(0, 10))}</span>` : '';
      const stale = it.stale ? `<span class="pill pill-warn">stale</span>` : '';
      const dlBadge = (it.uris && it.uris.length > 0) ? `<span class="pill pill-ok">${it.uris.length} 直链</span>` : '';
      const srcs = (it.sources && it.sources.length ? it.sources : [it.source_id]).filter(Boolean).join(', ');
      return `
        <article class="item-card glass" data-idx="${idx}">
          <div class="item-head">
            <div class="item-title">${esc(it.title)}</div>
            ${ver}
          </div>
          ${it.description ? `<div class="item-desc">${esc(it.description)}</div>` : ''}
          <div class="pill-row">
            ${dlBadge}${size}${date}${stale}
            <span class="pill">${esc(srcs)}</span>
          </div>
        </article>`;
    }).join('');
  }

  $('resultsGrid').addEventListener('click', (e) => {
    const card = e.target.closest('.item-card');
    if (!card) return;
    const it = state.lastItems[Number(card.dataset.idx)];
    if (it) openDrawer(it);
  });

  // Detail Drawer
  function openDrawer(it) {
    $('drawerTitle').textContent = it.title || '详情';
    const links = [];
    const uriSet = new Set(it.uris || []);
    (it.uris || []).forEach((u) => { if (!links.includes(u)) links.push(u); });
    if (it.page_url && !links.includes(it.page_url)) links.push(it.page_url);

    const httpURIs = (it.uris || []).filter((u) => /^https?:\/\//i.test(u));
    const sizeText = it.size_bytes > 0 ? formatBytes(it.size_bytes) : (it.size_raw || '-');

    $('drawerBody').innerHTML = `
      <div class="pill-row">
        ${it.version ? `<span class="pill pill-ver">v${esc(it.version)}</span>` : ''}
        ${(it.platforms || []).map((p) => `<span class="pill">${esc(p)}</span>`).join('')}
        ${(it.arch || []).map((a) => `<span class="pill">${esc(a)}</span>`).join('')}
        ${it.stale ? `<span class="pill pill-warn">缓存回退</span>` : ''}
      </div>
      ${it.description ? `<div class="kv-box">${esc(it.description)}</div>` : ''}
      <div class="kv-box">
        <div class="kv-label">元信息</div>
        <div>大小: ${esc(sizeText)} · 日期: ${esc(it.published_at ? it.published_at.slice(0, 10) : '-')} · 来源: ${esc((it.sources || [it.source_id]).join(', '))}</div>
      </div>
      ${it.sha256 ? `<div class="kv-box"><div class="kv-label">SHA-256</div><div class="mono">${esc(it.sha256)}</div></div>` : ''}
      <div class="kv-box">
        <div class="kv-label">可用链接 (${links.length})</div>
        ${links.length ? links.map((u) => {
          const isDl = /^https?:\/\//i.test(u) && uriSet.has(u);
          const linkEl = isSafeHref(u)
            ? `<a class="link-url" href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(u)}</a>`
            : `<span class="link-url">${esc(u)}</span>`;
          return `
          <div class="link-row">
            ${linkEl}
            ${isDl ? `<button class="btn btn-primary btn-sm" data-dl-one="${esc(u)}" data-dl-title="${esc(it.title || '')}" data-dl-sha="${esc(it.sha256 || '')}">下载</button>` : ''}
            <button class="btn btn-ghost btn-sm" data-copy="${esc(u)}">复制</button>
          </div>`;
        }).join('') : '<div style="color:var(--text-dim)">无直接链接</div>'}
      </div>`;

    const footer = $('drawerFooter');
    footer.innerHTML = '';
    if (httpURIs.length > 0) {
      const btnDl = document.createElement('button');
      btnDl.className = 'btn btn-primary';
      btnDl.textContent = '多线程下载';
      btnDl.onclick = () => startDownload(it.title, httpURIs, '', it.sha256 || '', '', 4);
      footer.appendChild(btnDl);
    }
    const btnWatch = document.createElement('button');
    btnWatch.className = 'btn btn-accent';
    btnWatch.textContent = '+ 加入版本追更';
    btnWatch.onclick = async () => {
      try {
        await api('/api/watchlist', {
          method: 'POST',
          body: JSON.stringify({
            name: it.title,
            query: $('searchInput').value.trim() || it.title,
            platform: state.platform,
            source_id: it.source_id,
            current_version: it.version || '',
            latest_version: it.version || '',
            latest_title: it.title,
            latest_url: it.page_url || httpURIs[0] || '',
            latest_uris: httpURIs,
            latest_sha256: it.sha256 || '',
            status: 'up_to_date',
          }),
        });
        toast(`已加入追更: ${it.title}`);
        loadInfo();
      } catch (err) {
        toast(err.message, true);
      }
    };
    footer.appendChild(btnWatch);

    $('drawerBackdrop').classList.remove('hidden');
    $('detailDrawer').classList.remove('hidden');
  }

  function closeDrawer() {
    $('drawerBackdrop').classList.add('hidden');
    $('detailDrawer').classList.add('hidden');
  }
  $('btnCloseDrawer').addEventListener('click', closeDrawer);
  $('drawerBackdrop').addEventListener('click', closeDrawer);
  $('drawerBody').addEventListener('click', (e) => {
    const dlBtn = e.target.closest('[data-dl-one]');
    if (dlBtn) {
      startDownload(dlBtn.dataset.dlTitle || '', [dlBtn.dataset.dlOne], '', dlBtn.dataset.dlSha || '', '', 4);
      return;
    }
    const btn = e.target.closest('[data-copy]');
    if (!btn) return;
    navigator.clipboard?.writeText(btn.dataset.copy).then(() => toast('已复制链接')).catch(() => {});
  });

  // Watchlist
  async function loadWatchlist() {
    try {
      const data = await api('/api/watchlist');
      renderWatchlist(data.entries || []);
    } catch (err) {
      toast(err.message, true);
    }
  }

  function renderWatchlist(entries) {
    const el = $('watchlistGrid');
    if (!entries.length) {
      el.innerHTML = `<div class="empty-state glass"><div class="empty-title">暂无追更项</div><div class="empty-desc">在上方添加软件，或在「发现检索」结果详情中一键加入追更。</div></div>`;
      return;
    }
    el.innerHTML = entries.map((e) => {
      let badge = `<span class="pill">未检查</span>`;
      if (e.status === 'update_available') badge = `<span class="pill pill-update">发现新版 v${esc(e.latest_version)}</span>`;
      else if (e.status === 'up_to_date') badge = `<span class="pill pill-ok">已是最新</span>`;
      else if (e.status === 'error') badge = `<span class="pill pill-err">检查失败</span>`;

      const hasDl = (e.latest_uris && e.latest_uris.length > 0);
      return `
        <div class="row-card glass">
          <div class="row-main">
            <div class="pill-row">
              <strong>${esc(e.name)}</strong>
              ${badge}
              ${e.platform ? `<span class="pill">${esc(e.platform)}</span>` : ''}
            </div>
            <div style="font-size:12px;color:var(--text-dim)">
              当前: ${esc(e.current_version || '-')} · 最新: ${esc(e.latest_version || '-')} · 关键词: ${esc(e.query)}
              ${e.last_error ? ` · <span style="color:#fecdd3">${esc(e.last_error)}</span>` : ''}
            </div>
          </div>
          <div class="row-actions">
            ${hasDl ? `<button class="btn btn-primary btn-sm" data-watch-dl="${esc(e.id)}">下载新版</button>` : (isSafeHref(e.latest_url) ? `<a class="btn btn-ghost btn-sm" href="${esc(e.latest_url)}" target="_blank" rel="noopener noreferrer">打开发布页</a>` : '')}
            ${e.status === 'update_available' ? `<button class="btn btn-ghost btn-sm" data-watch-mark="${esc(e.id)}" data-ver="${esc(e.latest_version)}">标记已更新</button>` : ''}
            <button class="btn btn-danger btn-sm" data-watch-del="${esc(e.id)}">移除</button>
          </div>
        </div>`;
    }).join('');

    el.dataset.entries = JSON.stringify(entries);
  }

  $('watchForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const data = await api('/api/watchlist', {
        method: 'POST',
        body: JSON.stringify({
          name: $('watchName').value.trim(),
          query: $('watchQuery').value.trim(),
          current_version: $('watchVer').value.trim(),
          platform: $('watchOS').value,
        }),
      });
      $('watchForm').reset();
      renderWatchlist(data.entries || []);
      loadInfo();
      toast('已添加到追更列表');
    } catch (err) {
      toast(err.message, true);
    }
  });

  $('btnCheckUpdates').addEventListener('click', async () => {
    const btn = $('btnCheckUpdates');
    btn.disabled = true;
    btn.textContent = '检查中...';
    try {
      const data = await api('/api/watchlist/check', { method: 'POST', body: '{}' });
      renderWatchlist(data.entries || []);
      loadInfo();
      toast('版本更新检查完成');
    } catch (err) {
      toast(err.message, true);
    } finally {
      btn.disabled = false;
      btn.textContent = '检查全部更新';
    }
  });

  $('watchlistGrid').addEventListener('click', async (e) => {
    const delBtn = e.target.closest('[data-watch-del]');
    if (delBtn) {
      const data = await api(`/api/watchlist?id=${encodeURIComponent(delBtn.dataset.watchDel)}`, { method: 'DELETE' });
      renderWatchlist(data.entries || []);
      loadInfo();
      toast('已移除');
      return;
    }
    const markBtn = e.target.closest('[data-watch-mark]');
    if (markBtn) {
      const data = await api('/api/watchlist/mark', {
        method: 'POST',
        body: JSON.stringify({ id: markBtn.dataset.watchMark, version: markBtn.dataset.ver }),
      });
      renderWatchlist(data.entries || []);
      loadInfo();
      toast('已标记为最新');
      return;
    }
    const dlBtn = e.target.closest('[data-watch-dl]');
    if (dlBtn) {
      const list = JSON.parse($('watchlistGrid').dataset.entries || '[]');
      const entry = list.find((x) => x.id === dlBtn.dataset.watchDl);
      if (entry && entry.latest_uris?.length) {
        startDownload(entry.name, entry.latest_uris, '', entry.latest_sha256 || '', '', 4);
      }
    }
  });

  // Downloads + SSE
  async function startDownload(title, uris, filename, sha256, checksumUrl, connections) {
    try {
      const task = await api('/api/downloads', {
        method: 'POST',
        body: JSON.stringify({ title, uris, filename, sha256, checksum_url: checksumUrl || '', connections }),
      });
      state.downloads.set(task.id, task);
      renderDownloads();
      closeDrawer();
      switchTab('downloads');
      toast(`已开始下载: ${task.title}`);
    } catch (err) {
      toast(`启动下载失败: ${err.message}`, true);
    }
  }

  $('manualDownloadForm').addEventListener('submit', (e) => {
    e.preventDefault();
    const rawCheck = $('dlSha').value.trim();
    const isUrl = /^https?:\/\//i.test(rawCheck);
    startDownload(
      $('dlName').value.trim(),
      [$('dlUrl').value.trim()],
      $('dlName').value.trim(),
      isUrl ? '' : rawCheck,
      isUrl ? rawCheck : '',
      Number($('dlConns').value) || 4
    );
    $('manualDownloadForm').reset();
  });

  $('btnClearDownloads').addEventListener('click', async () => {
    try {
      const data = await api('/api/downloads', { method: 'DELETE' });
      state.downloads.clear();
      (data.tasks || []).forEach((t) => state.downloads.set(t.id, t));
      renderDownloads();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $('downloadsList').addEventListener('click', async (e) => {
    const cancelBtn = e.target.closest('[data-dl-cancel]');
    if (!cancelBtn) return;
    try { await api('/api/downloads/cancel', { method: 'POST', body: JSON.stringify({ id: cancelBtn.dataset.dlCancel }) }); } catch (err) { toast(err.message, true); }
  });

  function renderDownloads() {
    const tasks = Array.from(state.downloads.values()).sort((a, b) => (b.created_at || '').localeCompare(a.created_at || ''));
    const active = tasks.filter((t) => t.status === 'downloading' || t.status === 'queued').length;
    const badge = $('badgeDownloads');
    badge.textContent = active;
    badge.classList.toggle('hidden', !active);

    const el = $('downloadsList');
    if (!tasks.length) {
      el.innerHTML = `<div class="empty-state glass"><div class="empty-title">暂无下载任务</div><div class="empty-desc">从检索结果或追更列表触发下载，或直接在上方粘贴直链。</div></div>`;
      return;
    }
    el.innerHTML = tasks.map((t) => {
      const pct = t.total > 0 ? Math.min(100, Math.round((t.downloaded / t.total) * 100)) : (t.status === 'completed' ? 100 : 0);
      let stBadge = `<span class="pill pill-ver">下载中 ${pct}%</span>`;
      if (t.status === 'completed') stBadge = `<span class="pill pill-ok">已完成${t.verified ? ' · SHA256 已验真' : ''}</span>`;
      else if (t.status === 'failed') stBadge = `<span class="pill pill-err">失败</span>`;
      else if (t.status === 'canceled') stBadge = `<span class="pill pill-warn">已取消</span>`;

      const speed = t.speed_bps > 0 ? ` · ${formatBytes(t.speed_bps)}/s` : '';
      const sizeInfo = t.total > 0 ? `${formatBytes(t.downloaded)} / ${formatBytes(t.total)}` : formatBytes(t.downloaded);
      return `
        <div class="row-card glass">
          <div class="row-main">
            <div class="pill-row">
              <strong>${esc(t.title)}</strong>
              ${stBadge}
              ${t.chunks > 1 ? `<span class="pill">${t.chunks}x 分片</span>` : ''}
            </div>
            <div style="font-size:12px;color:var(--text-dim)">
              ${esc(sizeInfo)}${esc(speed)} · ${esc(t.output_path)}
              ${t.error ? ` · <span style="color:#fecdd3">${esc(t.error)}</span>` : ''}
            </div>
            ${t.sha256 ? `<div class="mono" style="font-size:11px;color:var(--text-dim)">SHA256: ${esc(t.sha256)}</div>` : ''}
            <div class="progress-track"><div class="progress-fill" style="width:${pct}%"></div></div>
          </div>
          <div class="row-actions">
            ${t.status === 'downloading' ? `<button class="btn btn-danger btn-sm" data-dl-cancel="${esc(t.id)}">取消</button>` : ''}
          </div>
        </div>`;
    }).join('');
  }

  function connectSSE() {
    const es = new EventSource(`/api/events?token=${encodeURIComponent(API_TOKEN)}`);
    es.onerror = () => {
      if (es.readyState === EventSource.CLOSED) {
        setTimeout(connectSSE, 3000);
      }
    };
    es.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === 'downloads_snapshot' && Array.isArray(msg.data)) {
          state.downloads.clear();
          msg.data.forEach((t) => state.downloads.set(t.id, t));
          renderDownloads();
        } else if (msg.type === 'download' && msg.data?.id) {
          state.downloads.set(msg.data.id, msg.data);
          renderDownloads();
        }
      } catch (_) {}
    };
  }

  // Sources & Workshop
  async function loadSources() {
    try {
      const data = await api('/api/sources');
      state.rules = data.rules || [];
      const sel = $('debugRuleSelect');
      const prev = sel.value;
      sel.innerHTML = state.rules.map((r) => `<option value="${esc(r.file)}">${esc(r.id)} (${esc(r.file)})</option>`).join('');
      if (prev && state.rules.some((r) => r.file === prev)) sel.value = prev;
      if (sel.value && !$('ruleEditor').value) loadRuleIntoEditor(sel.value);

      const bList = $('breakerList');
      const breakers = data.breaker || [];
      bList.innerHTML = breakers.length ? breakers.map((b) => `
        <div class="row-card glass">
          <div class="row-main">
            <div class="pill-row">
              <span class="dot ${b.open ? 'dot-err' : 'dot-warn'}"></span>
              <strong>${esc(b.source_id)}</strong>
              <span class="pill ${b.open ? 'pill-err' : 'pill-warn'}">${b.open ? `冷却中 (${b.remaining_sec}s)` : `连续失败 ${b.failures} 次`}</span>
            </div>
          </div>
          <button class="btn btn-ghost btn-sm" data-reset-breaker="${esc(b.source_id)}">恢复</button>
        </div>`).join('') : `<div class="row-card glass"><div class="pill-row"><span class="dot dot-ok"></span><span>所有信源健康，无熔断记录</span></div></div>`;

      $('rulesList').innerHTML = state.rules.length ? state.rules.map((r) => `
        <div class="row-card glass">
          <div class="row-main">
            <div class="pill-row">
              <strong>${esc(r.id)}</strong>
              ${r.valid ? `<span class="pill pill-ver">${esc((r.response_type || '').toUpperCase())}</span><span class="pill">${esc(r.method)}</span>` : `<span class="pill pill-err">语法错误</span>`}
              ${r.has_detail ? `<span class="pill pill-update">二段详情</span>` : ''}
            </div>
            <div style="font-size:12px;color:var(--text-dim)">${r.valid ? `${esc(r.name || r.file)} · ${r.mirrors} 个镜像源 · ${esc(r.file)}` : `<span style="color:#fecdd3">${esc(r.error || '规则解析失败')}</span>`}</div>
          </div>
          <button class="btn btn-ghost btn-sm" data-debug-file="${esc(r.file)}">编辑 / 调试</button>
        </div>`).join('') : `<div class="empty-state glass"><div class="empty-title">暂无 YAML 规则</div></div>`;

      const feeds = data.feeds || [];
      $('feedsList').innerHTML = feeds.length ? feeds.map((f) => `
        <div class="row-card glass">
          <div class="row-main">
            <div class="pill-row">
              <strong>${esc(f.name || f.id)}</strong>
              <span class="pill">TTL ${esc(f.cache_ttl || '6h')}</span>
            </div>
            <div class="mono" style="font-size:12px;color:var(--text-dim)">${esc(f.url)}</div>
          </div>
          <button class="btn btn-danger btn-sm" data-del-feed="${esc(f.url)}">删除</button>
        </div>`).join('') : `<div class="empty-state glass"><div class="empty-title">暂无静态 / RSS 订阅</div><div class="empty-desc">支持 schema v1 JSON、Hydra、F-Droid index-v2、.json.gz 以及 RSS/Atom 发布源。</div></div>`;
    } catch (err) {
      toast(err.message, true);
    }
  }

  $('rulesList').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-debug-file]');
    if (!btn) return;
    $('debugRuleSelect').value = btn.dataset.debugFile;
    switchTab('workshop');
    loadRuleIntoEditor(btn.dataset.debugFile);
  });

  $('feedsList').addEventListener('click', async (e) => {
    const btn = e.target.closest('[data-del-feed]');
    if (!btn) return;
    try {
      await api(`/api/sources/feed?url=${encodeURIComponent(btn.dataset.delFeed)}`, { method: 'DELETE' });
      toast('已删除订阅');
      loadSources();
      loadInfo();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $('breakerList').addEventListener('click', async (e) => {
    const btn = e.target.closest('[data-reset-breaker]');
    if (!btn) return;
    try { await api('/api/sources/breaker/reset', { method: 'POST', body: JSON.stringify({ source_id: btn.dataset.resetBreaker }) }); toast('已重置熔断状态'); loadSources(); } catch (err) { toast(err.message, true); }
  });

  $('btnResetBreakers').addEventListener('click', async () => {
    try { await api('/api/sources/breaker/reset', { method: 'POST', body: '{}' }); toast('已重置全部熔断状态'); loadSources(); } catch (err) { toast(err.message, true); }
  });

  $('addFeedForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/sources/feed', {
        method: 'POST',
        body: JSON.stringify({ name: $('feedName').value.trim(), url: $('feedUrl').value.trim() }),
      });
      $('addFeedForm').reset();
      toast('订阅已添加');
      loadSources();
      loadInfo();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $('syncRuleForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await api('/api/sources/sync', {
        method: 'POST',
        body: JSON.stringify({ url: $('syncUrl').value.trim() }),
      });
      $('syncRuleForm').reset();
      toast(`已同步 ${(res.saved || []).length} 条规则`);
      loadSources();
      loadInfo();
    } catch (err) {
      toast(`同步失败: ${err.message}`, true);
    }
  });

  $('btnValidateAll').addEventListener('click', async () => {
    try {
      const res = await api('/api/validate', { method: 'POST', body: '{}' });
      toast(`全部校验通过: ${res.rules_count} 条规则 · ${res.feeds_count} 个订阅`);
    } catch (err) {
      toast(`校验失败: ${err.message}`, true);
    }
  });

  $('debugForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = $('btnRunDebug');
    btn.disabled = true;
    btn.textContent = '追踪中...';
    try {
      const rep = await api('/api/debug', {
        method: 'POST',
        body: JSON.stringify({
          rule_file: $('debugRuleSelect').value,
          query: $('debugQuery').value.trim(),
          rows: Number($('debugRows').value) || 3,
        }),
      });
      renderDebugReport(rep);
    } catch (err) {
      toast(`调试失败: ${err.message}`, true);
    } finally {
      btn.disabled = false;
      btn.textContent = '运行追踪';
    }
  });

  function renderDebugReport(rep) {
    const out = $('debugOutput');
    const summary = `
      <div class="row-card glass">
        <div class="row-main">
          <div class="pill-row">
            <strong>${esc(rep.rule_id)}</strong>
            <span class="pill pill-ok">HTTP ${rep.status_code}</span>
            <span class="pill">${formatBytes(rep.body_bytes)}</span>
            <span class="pill">总行 ${rep.total_rows} / 截断后 ${rep.matched_rows}</span>
          </div>
          <div class="mono" style="font-size:12px;color:var(--text-dim)">${esc(rep.final_url)}</div>
        </div>
      </div>`;
    const rows = (rep.rows || []).map((row) => `
      <div class="trace-card glass">
        <div class="pill-row">
          <strong>Row #${row.index}</strong>
          ${row.skip_reason ? `<span class="pill pill-err">SKIPPED: ${esc(row.skip_reason)}</span>` : `<span class="pill pill-ok">OK</span>`}
        </div>
        ${(row.fields || []).map((f) => `
          <div class="trace-field">
            <div><strong>${esc(f.name)}</strong>: ${esc(JSON.stringify(f.raw))} → <span style="color:#7dd3fc">${esc(JSON.stringify(f.final))}</span>${f.used_default ? ' [default]' : ''}</div>
            ${(f.steps || []).map((s) => `<div class="trace-step">↳ [${esc(s.filter)}] ${esc(JSON.stringify(s.before))} → ${esc(JSON.stringify(s.after))}</div>`).join('')}
          </div>`).join('')}
      </div>`).join('');
    out.innerHTML = summary + rows;
  }

  // Live YAML Rule Editor
  const RULE_TEMPLATE = `schema: 1
id: custom-rule
name: Custom Rule
links:
  - https://api.example.org

rate_limit:
  delay: 500ms
  timeout: 10s
  max_retries: 2

search:
  method: GET
  path: /search
  params:
    q: "{{.Query}}"
  response_type: json

rows:
  path: "items"
  limit: 20

fields:
  title:
    path: "name"
  version:
    path: "version"
    optional: true
  page_url:
    path: "url"
    optional: true
`;

  async function loadRuleIntoEditor(file) {
    if (!file) return;
    try {
      const data = await api(`/api/rules/content?file=${encodeURIComponent(file)}`);
      $('editorFileName').value = data.file || file;
      $('ruleEditor').value = data.content || '';
    } catch (err) {
      toast(`读取规则失败: ${err.message}`, true);
    }
  }

  $('debugRuleSelect').addEventListener('change', (e) => {
    loadRuleIntoEditor(e.target.value);
  });

  $('btnNewRule').addEventListener('click', () => {
    $('editorFileName').value = 'custom-rule.yaml';
    $('ruleEditor').value = RULE_TEMPLATE;
    $('ruleEditor').focus();
    toast('已载入规则模板');
  });

  $('btnSaveRule').addEventListener('click', async () => {
    const file = $('editorFileName').value.trim();
    const content = $('ruleEditor').value;
    if (!content.trim()) {
      toast('规则内容不能为空', true);
      return;
    }
    try {
      const res = await api('/api/rules/content', {
        method: 'PUT',
        body: JSON.stringify({ file, content }),
      });
      toast(`校验通过并已保存: ${res.file} (id=${res.id})`);
      await loadSources();
      await loadInfo();
      $('debugRuleSelect').value = res.file;
      $('editorFileName').value = res.file;
    } catch (err) {
      toast(`保存失败: ${err.message}`, true);
    }
  });

  $('btnDeleteRule').addEventListener('click', async () => {
    const file = $('editorFileName').value.trim() || $('debugRuleSelect').value;
    if (!file) return;
    if (!confirm(`确定删除规则文件 ${file}？`)) return;
    try {
      await api(`/api/rules/content?file=${encodeURIComponent(file)}`, { method: 'DELETE' });
      $('editorFileName').value = '';
      $('ruleEditor').value = '';
      toast(`已删除规则: ${file}`);
      await loadSources();
      await loadInfo();
    } catch (err) {
      toast(`删除失败: ${err.message}`, true);
    }
  });

  // Watchlist CSV Export
  $('btnExportCSV').addEventListener('click', async () => {
    try {
      const data = await api('/api/watchlist');
      const rows = data.entries || [];
      const header = ['id', 'name', 'query', 'platform', 'current_version', 'latest_version', 'status', 'latest_url'];
      const csvEsc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
      const lines = [header.join(',')].concat(rows.map((r) => header.map((k) => csvEsc(r[k])).join(',')));
      const blob = new Blob(['\ufeff' + lines.join('\n')], { type: 'text/csv;charset=utf-8' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'pkgdex-watchlist.csv';
      a.click();
      URL.revokeObjectURL(a.href);
      toast('已导出 pkgdex-watchlist.csv');
    } catch (err) {
      toast(`导出失败: ${err.message}`, true);
    }
  });

  // Config Backup Export & Import
  $('btnExportBackup').addEventListener('click', async () => {
    try {
      const bundle = await api('/api/backup');
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'pkgdex-backup.json';
      a.click();
      URL.revokeObjectURL(a.href);
      toast('已导出配置文件 pkgdex-backup.json');
    } catch (err) {
      toast(`备份导出失败: ${err.message}`, true);
    }
  });

  $('btnImportBackup').addEventListener('click', () => $('backupFileInput').click());
  $('backupFileInput').addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    try {
      const text = await file.text();
      const res = await api('/api/backup', { method: 'POST', body: text });
      toast(`已恢复 ${res.feeds_count} 个订阅 · ${res.watchlist_count} 条追更`);
      loadSources();
      loadInfo();
    } catch (err) {
      toast(`恢复失败: ${err.message}`, true);
    }
  });

  // Global keyboard shortcuts
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      closeDrawer();
    } else if (e.key === '/' && document.activeElement.tagName !== 'INPUT' && document.activeElement.tagName !== 'TEXTAREA') {
      e.preventDefault();
      switchTab('discover');
      $('searchInput').focus();
    }
  });

  loadInfo();
  loadSources();
  connectSSE();
})();
