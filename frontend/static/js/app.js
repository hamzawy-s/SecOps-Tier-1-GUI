/* SOC Analyst Portal - Frontend App */
const state = {
  reviewQueue: [],
  me: null,
  config: null,
  alerts: [],
  filtered: [],
  page: 1,
  pageSize: 12,
  selectedAlert: null,
  splunkTestOk: false,
  shuffleTestOk: false,
  pendingDecision: null,
};

const $ = (id) => document.getElementById(id);
const qs = (s, el=document) => el.querySelector(s);
const qsa = (s, el=document) => Array.from(el.querySelectorAll(s));

function toast(msg, type='') {
  const wrap = $('toastWrap');
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.textContent = msg;
  wrap.appendChild(el);
  setTimeout(() => { el.remove(); }, 3600);
}

async function apiGet(url) {
  const res = await fetch(url, { headers: { 'Accept': 'application/json' } });
  const json = await res.json().catch(() => ({}));
  if (res.status === 401) { window.location.reload(); throw new Error('Unauthorized'); }
  return { ok: res.ok, status: res.status, json };
}
async function apiPost(url, data) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
    body: JSON.stringify(data || {})
  });
  const json = await res.json().catch(() => ({}));
  if (res.status === 401) { window.location.reload(); throw new Error('Unauthorized'); }
  return { ok: res.ok, status: res.status, json };
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
function fmtTime(v) {
  if (!v) return '—';
  const s = String(v);
  // Splunk epoch?
  if (/^\d{10}(\.\d+)?$/.test(s)) {
    const d = new Date(parseFloat(s) * 1000);
    return d.toLocaleString();
  }
  const d = new Date(s);
  if (!isNaN(d.getTime()) && s.includes('-')) return d.toLocaleString();
  return s;
}
function sevClass(sev) {
  const s = String(sev||'unknown').toLowerCase();
  if (['critical','high','medium','low'].includes(s)) return s;
  return 'unknown';
}
function sevPill(sev) {
  const s = sevClass(sev);
  return `<span class="sev sev-${s}">${esc(s)}</span>`;
}
function statusPill(status) {
  const s = String(status||'').toLowerCase();
  let cls = 'pill-muted';
  if (s.includes('resolv') || s.includes('closed') || s.includes('published to splunk')) cls = 'pill-ok';
  else if (s.includes('escalat') || s.includes('high')) cls = 'pill-warn';
  else if (s.includes('fail') || s.includes('error')) cls = 'pill-danger';
  else if (s.includes('pending') || s.includes('review') || s.includes('needs')) cls = 'pill-info';
  else if (s.includes('publish')) cls = 'pill-ok';
  else if (s.includes('detect')) cls = 'pill-info';
  return `<span class="status-pill ${cls}">${esc(status || 'Unknown')}</span>`;
}

function setConnBadge(id, status) {
  const el = $(id);
  if (!el) return;
  const dot = el.querySelector('.dot');
  dot.className = 'dot ' + (status === 'Connected' ? 'dot-ok' : status === 'Authentication Failed' || status === 'Connection Failed' ? 'dot-danger' : status === 'Not Configured' ? 'dot-muted' : 'dot-warn');
  el.title = status;
}
function setPill(el, status) {
  if (!el) return;
  el.textContent = status;
  el.className = 'status-pill ' + (status === 'Connected' ? 'pill-ok' : status === 'Authentication Failed' || status === 'Connection Failed' ? 'pill-danger' : status === 'Not Configured' ? 'pill-muted' : 'pill-warn');
}

/* Navigation */
function showPage(page) {
  qsa('.nav-item').forEach(n => n.classList.toggle('active', n.dataset.page === page));
  qsa('.page-section').forEach(s => s.style.display = 'none');
  const map = {
    overview: 'page-overview',
    alerts: 'page-alerts',
    review: 'page-review',
    investigations: 'page-investigations',
    escalated: 'page-escalated',
    history: 'page-history',
    settings: 'page-settings',
  };
  const id = map[page] || 'page-overview';
  const el = $(id);
  if (el) el.style.display = 'flex';
  $('pageTitle').textContent = ({
    overview:'Overview', alerts:'Alerts', review:'Tier 1 Review Queue', investigations:'My Investigations', escalated:'Escalated Incidents', history:'Incident History', settings:'Connections & Settings'
  })[page] || 'Overview';
  $('pageEyebrow').textContent = page === 'settings' ? 'Administration' : 'Security Operations';
  if (page === 'settings') mountSettings();
  if (page === 'alerts') renderAlertsTable();
  if (page === 'review') loadReviewQueue();
  if (page === 'investigations') renderInvestigations();
  if (page === 'escalated') renderEscalated();
  if (page === 'history') renderHistory();
  window.location.hash = '#' + page;
}

function showAlertDetailView() {
  qsa('.page-section').forEach(s => s.style.display = 'none');
  $('page-alert-detail').style.display = 'flex';
  $('pageTitle').textContent = 'Alert Investigation';
  $('pageEyebrow').textContent = 'Tier 1 Analysis';
}

/* Config / Setup */
function cfgVal(key) {
  const c = state.config || {};
  const v = c[key];
  if (v && typeof v === 'object' && 'set' in v) return ''; // secret masked
  return v ?? '';
}
function secretIsSet(key) {
  const v = (state.config||{})[key];
  return !!(v && typeof v === 'object' && v.set);
}

function fillSetupForm() {
  const c = state.config || {};
  const set = (id, val) => { const el=$(id); if(el && el.value === '' && val !== undefined && val !== null) el.value = val; };
  // only set if empty (don't overwrite user typing)
  if (!$('splunk_server').dataset.filled) {
    $('splunk_server').value = cfgVal('splunk_server') || '';
    $('splunk_port').value = cfgVal('splunk_port') || '8089';
    $('splunk_scheme').value = cfgVal('splunk_scheme') || 'https';
    $('splunk_auth_method').value = cfgVal('splunk_auth_method') || 'basic';
    $('splunk_username').value = cfgVal('splunk_username') || '';
    $('splunk_search_index').value = cfgVal('splunk_search_index') || '';
    $('splunk_alert_query').value = cfgVal('splunk_alert_query') || '';
    $('splunk_time_earliest').value = cfgVal('splunk_time_earliest') || '-24h';
    $('splunk_verify_tls').value = String(cfgVal('splunk_verify_tls') ?? true);
    $('splunk_hec_url').value = cfgVal('splunk_hec_url') || '';
    const sb = (cfgVal('shuffle_base_url') || '');
    $('shuffle_base_url').value = sb;
    try { if (sb) { const u = new URL(sb); $('shuffle_server').value = u.hostname; $('shuffle_port').value = u.port || (u.protocol==='https:'?'443':'3001'); } else { $('shuffle_server').value=''; $('shuffle_port').value='3001'; } } catch(e) { $('shuffle_server').value=''; $('shuffle_port').value='3001'; }
    $('splunk_server').dataset.filled = '1';
  }
  // placeholders for secrets
  if (secretIsSet('splunk_password')) $('splunk_password').placeholder = '•••••••• (saved, leave blank to keep)';
  if (secretIsSet('splunk_token')) $('splunk_token').placeholder = '•••••••• (saved)';
  if (secretIsSet('splunk_hec_token')) $('splunk_hec_token').placeholder = '•••••••• (saved)';
  if (secretIsSet('shuffle_api_key')) $('shuffle_api_key').placeholder = '•••••••• (saved, leave blank to keep)';
  toggleSplunkAuthFields();
}

function toggleSplunkAuthFields() {
  const m = $('splunk_auth_method').value;
  $('f_splunk_username').style.display = m === 'basic' ? 'flex' : 'none';
  $('f_splunk_password').style.display = m === 'basic' ? 'flex' : 'none';
  $('f_splunk_token').style.display = m === 'bearer' ? 'flex' : 'none';
}

function collectConfigFromForm() {
  const cfg = {
    splunk_server: $('splunk_server').value.trim(),
    splunk_port: $('splunk_port').value.trim(),
    splunk_scheme: $('splunk_scheme').value,
    splunk_auth_method: $('splunk_auth_method').value,
    splunk_username: $('splunk_username').value.trim(),
    splunk_search_index: $('splunk_search_index').value.trim() || 'main',
    splunk_alert_query: $('splunk_alert_query').value.trim(),
    splunk_time_earliest: $('splunk_time_earliest').value.trim() || '-7d',
    splunk_verify_tls: $('splunk_verify_tls').value === 'true',
    splunk_hec_url: $('splunk_hec_url').value.trim(),
    shuffle_base_url: $('shuffle_base_url').value.trim(),
  };
  const pass = $('splunk_password').value;
  const tok = $('splunk_token').value;
  const hec = $('splunk_hec_token').value;
  const sk = $('shuffle_api_key').value;
  cfg.splunk_password = pass ? pass : '__UNCHANGED__';
  cfg.splunk_token = tok ? tok : '__UNCHANGED__';
  cfg.splunk_hec_token = hec ? hec : '__UNCHANGED__';
  cfg.shuffle_api_key = sk ? sk : '__UNCHANGED__';
  return cfg;
}

function syncShuffleUrlFromParts() {
  const host = $('shuffle_server').value.trim() || '';
  const port = $('shuffle_port').value.trim() || '3001';
  if (!$('shuffle_base_url').dataset.manual) {
    $('shuffle_base_url').value = `http://${host}:${port}/api/v1`;
  }
}

async function testConnections(which) {
  const cfg = collectConfigFromForm();
  const btnAll = $('testAllBtn'), btnS=$('testSplunkBtn'), btnSh=$('testShuffleBtn');
  [btnAll,btnS,btnSh].forEach(b=>b.disabled=true);
  $('splunkTestResult').textContent = (which==='splunk'||which==='all') ? 'Testing Splunk connection...' : $('splunkTestResult').textContent;
  $('shuffleTestResult').textContent = (which==='shuffle'||which==='all') ? 'Testing Shuffle connection...' : $('shuffleTestResult').textContent;
  try {
    const { json } = await apiPost('/api/connections/test', { which, config: cfg });
    if (json.splunk) {
      const s = json.splunk;
      state.splunkTestOk = !!s.ok;
      setPill($('wizSplunkStatus'), s.status || (s.ok?'Connected':'Failed'));
      setConnBadge('badgeSplunk', s.status || (s.ok?'Connected':'Failed'));
      let msg = s.ok ? `Connected to Splunk ${s.version||''} (${s.server_name||'server'}).` : (s.error || 'Splunk test failed.');
      if (json.splunk_hec && json.splunk_hec.status !== 'Not Configured') {
        msg += `\nHEC: ${json.splunk_hec.status}${json.splunk_hec.error ? ' - '+json.splunk_hec.error : ''}.`;
      }
      if (json.splunk_saved_searches && json.splunk_saved_searches.ok) {
        const names = (json.splunk_saved_searches.items||[]).slice(0,6).map(i=>i.name).filter(Boolean);
        if (names.length) msg += `\nSaved searches found: ${names.join(', ')}${(json.splunk_saved_searches.items||[]).length>6?'...':''}`;
      }
      if (json.splunk_indexes && json.splunk_indexes.ok) {
        const names = (json.splunk_indexes.items||[]).slice(0,8).map(i=>i.name).filter(Boolean);
        if (names.length) msg += `\nIndexes: ${names.join(', ')}`;
      }
      $('splunkTestResult').textContent = msg;
      $('splunkTestResult').className = 'test-result ' + (s.ok ? 'ok' : 'err');
    }
    if (json.shuffle) {
      const s = json.shuffle;
      state.shuffleTestOk = !!s.ok;
      setPill($('wizShuffleStatus'), s.status || (s.ok?'Connected':'Failed'));
      setConnBadge('badgeShuffle', s.status || (s.ok?'Connected':'Failed'));
      let msg = s.ok ? `Connected to Shuffle (${s.workflows_count ?? '?'} workflows visible).` : (s.error || 'Shuffle test failed.');
      $('shuffleTestResult').textContent = msg;
      $('shuffleTestResult').className = 'test-result ' + (s.ok ? 'ok' : 'err');
      if (json.shuffle_discovery) {
        const d = json.shuffle_discovery;
        const box = $('shuffleDiscovery');
        box.style.display = 'block';
        const lines = [];
        lines.push('<strong>Discovered workflows (verified):</strong>');
        for (const [k,v] of Object.entries(d.workflows||{})) {
          lines.push(`${k}: ${v.found ? 'FOUND' : 'NOT FOUND'} — ${esc(v.name||'')} <code>${esc(v.id||'')}</code>`);
          if (v.triggers && v.triggers.length) {
            for (const t of v.triggers) lines.push(`&nbsp;&nbsp;↳ trigger: ${esc(t.name)} <code>${esc(t.id)}</code> (${esc(t.type)}, ${esc(t.status)})`);
          }
        }
        lines.push(`WF2 decision webhook present: <strong>${d.wf2_decision_webhook_present ? 'YES' : 'NO'}</strong>`);
        lines.push(`WF2 incident webhook present: <strong>${d.wf2_incident_webhook_present ? 'YES' : 'NO'}</strong>`);
        lines.push(`WF3 escalation webhook present: <strong>${d.wf3_escalation_webhook_present ? 'YES' : 'NO'}</strong>`);
        if ((d.warnings||[]).length) lines.push('<span style="color:#B45454">Warnings: '+esc(d.warnings.join('; '))+'</span>');
        box.innerHTML = lines.join('<br/>');
      }
    }
    updateSaveEnabled();
  } catch (e) {
    toast('Connection test failed: ' + e.message, 'err');
  } finally {
    [btnAll,btnS,btnSh].forEach(b=>b.disabled=false);
  }
}

function updateSaveEnabled() {
  const btn = $('saveConfigBtn');
  btn.disabled = !(state.splunkTestOk && state.shuffleTestOk);
  $('setupMessage').textContent = btn.disabled ? 'Test both connections successfully before saving (Splunk + Shuffle are required).' : 'Both connections tested. You can save the configuration and open the dashboard.';
}

async function saveConfig(fromSettings=false) {
  const cfg = collectConfigFromForm();
  // also collect admin settings if on settings page
  const adminUser = $('portal_admin_user')?.value?.trim();
  const adminPass = $('portal_admin_password')?.value;
  if (adminUser) cfg.portal_admin_user = adminUser;
  if (adminPass) cfg.portal_admin_password = adminPass;
  const btn = fromSettings ? $('savePasswordBtn') : $('saveConfigBtn');
  if (btn) { btn.disabled = true; btn.textContent = 'Saving...'; }
  try {
    const { ok, json } = await apiPost('/api/connections/save', { config: cfg });
    if (ok && json.ok) {
      toast('Configuration saved securely on the server.', 'ok');
      state.config = json.config;
      state.me = { ...(state.me||{}), configured: true };
      if (!fromSettings) {
        $('setupWizard').style.display = 'none';
        showPage('overview');
        await loadAlerts();
      } else {
        const r = $('passwordSaveResult');
        if (r) { r.textContent = 'Settings saved.'; r.className='test-result ok'; }
      }
      await refreshStatus();
    } else {
      toast(json.error || 'Failed to save configuration', 'err');
      if (fromSettings) { const r=$('passwordSaveResult'); if(r){ r.textContent=json.error||'Save failed'; r.className='test-result err'; } }
    }
  } catch (e) {
    toast('Save failed: ' + e.message, 'err');
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = fromSettings ? 'Save Access Settings' : 'Save Configuration & Open Dashboard'; updateSaveEnabled(); }
  }
}

async function refreshStatus() {
  try {
    const { json } = await apiGet('/api/connections/status');
    if (json && json.ok) {
      state.config = (json.status && json.status.config) || state.config;
      const spl = (json.status && json.status.splunk && json.status.splunk.status) || (state.config && state.config.configured ? 'Unknown' : 'Not Configured');
      const shf = (json.status && json.status.shuffle && json.status.shuffle.status) || (state.config && state.config.shuffle_api_key && state.config.shuffle_api_key.set ? 'Unknown' : 'Not Configured');
      setConnBadge('badgeSplunk', spl);
      setConnBadge('badgeShuffle', shf);
      const ep = $('envPillText');
      if (ep) {
        const ok = (spl==='Connected' && shf==='Connected');
        ep.textContent = ok ? 'Connected to Splunk & Shuffle' : 'Setup required / check connections';
        const dot = document.querySelector('#envPill .dot');
        if (dot) dot.className = 'dot ' + (ok ? 'dot-ok' : 'dot-warn');
      }
    }
  } catch (e) { /* ignore */ }
}

async function init() {
  try {
    const me = await apiGet('/api/auth/me');
    state.me = me.json;
    const u = $('userName'); if (u) u.textContent = (state.me && state.me.user) || 'Analyst';
    const av = document.querySelector('.user-avatar'); if (av) av.textContent = ((state.me && state.me.user) || 'A')[0].toUpperCase();
    await refreshStatus();
    const configured = !!(state.me && state.me.configured);
    // Backward-compatible: older backend doesn't return admin_initialized
    const adminInitialized = ('admin_initialized' in (state.me || {})) ? !!state.me.admin_initialized : true;
    if (state.me && state.me.authenticated === false) { window.location.href = '/'; return; }
    if (adminInitialized === false) { window.location.href = '/'; return; }
    fillSetupForm();
    if (!configured) {
      $('setupWizard').style.display = 'flex';
      qsa('.page-section').forEach(s => { if (s.id !== 'setupWizard') s.style.display = 'none'; });
      $('pageTitle').textContent = 'Connection Setup';
      $('pageEyebrow').textContent = 'First-time setup';
      $('setupMessage').textContent = 'Enter your Splunk and Shuffle connection details, test both connections, then save.';
    } else {
      $('setupWizard').style.display = 'none';
      const hash = (location.hash||'').replace('#','');
      showPage(hash || 'overview');
      await loadAlerts();
    }
  } catch (e) {
    console.error(e);
  }
}

/* Review Queue (WF1-published incidents, separate from raw detections) */
async function loadReviewQueue() {
  const tbody = $('reviewQueueBody');
  if (tbody) tbody.innerHTML = '<tr><td colspan="10" class="empty-cell">Loading Tier 1 review queue from Splunk...</td></tr>';
  try {
    const { json } = await apiGet('/api/review-queue');
    if (!json.ok) {
      const msg = esc(json.error || 'Failed to load review queue');
      if (tbody) tbody.innerHTML = `<tr><td colspan="10" class="empty-cell">${msg}</td></tr>`;
      return;
    }
    state.reviewQueue = json.alerts || [];
    renderReviewQueue();
  } catch (e) {
    if (tbody) tbody.innerHTML = `<tr><td colspan="10" class="empty-cell">Error loading review queue: ${esc(e.message)}</td></tr>`;
  }
}

function renderReviewQueue() {
  const tbody = $('reviewQueueBody');
  const items = state.reviewQueue || [];
  $('reviewCount').textContent = `${items.length} incident${items.length===1?'':'s'}`;
  if (!items.length) { tbody.innerHTML = '<tr><td colspan="10" class="empty-cell">No WF1-published incidents found in Splunk for the selected range.</td></tr>'; return; }
  tbody.innerHTML = items.map(a => `
    <tr class="row-click" data-alert-id="${esc(a.alert_id || a.incident_id)}">
      <td><span class="link-btn">${esc(a.incident_id || a.alert_id)}</span></td>
      <td>${esc(a.alert_name)}</td>
      <td>${sevPill(a.severity)}</td>
      <td>${esc(a.category)}</td>
      <td>${esc(a.source_ip || '—')}</td>
      <td>${esc(a.destination_ip || '—')}</td>
      <td>${esc(fmtTime(a.detection_time))}</td>
      <td>${a.wf2_intake_execution_id ? `<span class="status-pill pill-ok">Confirmed</span><div class="muted" style="font-size:11px">${esc((a.wf2_intake_execution_id||'').slice(0,8))}</div>` : '<span class="status-pill pill-warn">Not confirmed</span>'}</td>
      <td>${statusPill(a.workflow_status || a.status)}</td>
      <td><button class="btn btn-ghost btn-small open-alert" data-alert-id="${esc(a.alert_id || a.incident_id)}">Open</button></td>
    </tr>`).join('');
  tbody.querySelectorAll('[data-alert-id]').forEach(el => el.addEventListener('click', () => openAlert(el.dataset.alertId)));
}

/* Alerts */
async function loadAlerts() {
  const tbody = $('recentAlertsBody');
  tbody.innerHTML = '<tr><td colspan="9" class="empty-cell">Loading alerts from Splunk...</td></tr>';
  try {
    const { json } = await apiGet('/api/alerts');
    if (!json.ok) {
      const msg = esc(json.error || 'Failed to load alerts');
      tbody.innerHTML = `<tr><td colspan="9" class="empty-cell">${msg}</td></tr>`;
      $('alertsTableBody').innerHTML = `<tr><td colspan="11" class="empty-cell">${msg}</td></tr>`;
      setConnBadge('badgeSplunk', 'Connection Failed');
      renderEmptyStats();
      return;
    }
    state.alerts = json.alerts || [];
    state.filtered = [...state.alerts];
    setConnBadge('badgeSplunk', 'Connected');
    renderStats(json.counts || {});
    renderRecentAlerts();
    applyAlertFilters();
    renderInvestigations();
    renderEscalated();
    renderHistory();
    $('statSourceMeta').textContent = `Live query • ${state.alerts.length} alerts`;
  } catch (e) {
    tbody.innerHTML = `<tr><td colspan="9" class="empty-cell">Error loading alerts: ${esc(e.message)}</td></tr>`;
    renderEmptyStats();
  }
}

function renderEmptyStats() {
  ['statTotal','statCritical','statHigh','statMedLow','statPending','statEscalated','statResolved'].forEach(id=>$(id).textContent='—');
}
function renderStats(c) {
  $('statTotal').textContent = c.total ?? 0;
  $('statCritical').textContent = c.critical ?? 0;
  $('statHigh').textContent = c.high ?? 0;
  $('statMedLow').textContent = ((c.medium||0) + (c.low||0));
  $('statPending').textContent = c.pending ?? 0;
  $('statEscalated').textContent = c.escalated ?? 0;
  $('statResolved').textContent = c.resolved ?? 0;
}

function renderRecentAlerts() {
  const tbody = $('recentAlertsBody');
  const items = state.alerts.slice(0, 8);
  if (!items.length) { tbody.innerHTML = '<tr><td colspan="9" class="empty-cell">No alerts found for the configured Splunk query/time range.</td></tr>'; return; }
  tbody.innerHTML = items.map(a => `
    <tr class="row-click" data-alert-id="${esc(a.alert_id)}">
      <td><span class="link-btn">${esc(a.incident_id || a.alert_id)}</span></td>
      <td>${esc(a.alert_name)}</td>
      <td>${sevPill(a.severity)}</td>
      <td>${esc(a.category)}</td>
      <td>${esc(a.source_ip || '—')}</td>
      <td>${esc(a.destination_ip || '—')}</td>
      <td>${esc(fmtTime(a.detection_time))}</td>
      <td>${statusPill(a.workflow_status || a.status)}</td>
      <td><button class="btn btn-ghost btn-small open-alert" data-alert-id="${esc(a.alert_id)}">Open</button></td>
    </tr>`).join('');
  tbody.querySelectorAll('[data-alert-id]').forEach(el => el.addEventListener('click', (e) => {
    const id = el.dataset.alertId;
    if (id) openAlert(id);
  }));
}

function applyAlertFilters() {
  const q = ($('alertsSearch').value || '').toLowerCase().trim();
  const sev = ($('filterSeverity').value || '').toLowerCase();
  const status = ($('filterStatus').value || '').toLowerCase();
  const from = $('filterFrom').value ? new Date($('filterFrom').value + 'T00:00:00') : null;
  const to = $('filterTo').value ? new Date($('filterTo').value + 'T23:59:59') : null;
  const sort = $('sortBy').value;

  let items = state.alerts.filter(a => {
    const blob = `${a.alert_id} ${a.incident_id} ${a.alert_name} ${a.source_ip} ${a.destination_ip} ${a.category} ${a.status} ${a.workflow_status}`.toLowerCase();
    if (q && !blob.includes(q)) return false;
    if (sev && String(a.severity||'').toLowerCase() !== sev) return false;
    const st = String(a.workflow_status || a.status || '').toLowerCase();
    if (status && !st.includes(status)) return false;
    if (from || to) {
      const t = parseDateMaybe(a.detection_time);
      if (from && t && t < from) return false;
      if (to && t && t > to) return false;
    }
    return true;
  });

  const sevRank = {critical:4, high:3, medium:2, low:1, unknown:0};
  items.sort((a,b) => {
    if (sort === 'time_asc') return (parseDateMaybe(a.detection_time)?.getTime()||0) - (parseDateMaybe(b.detection_time)?.getTime()||0);
    if (sort === 'severity_desc') return (sevRank[sevClass(b.severity)]-sevRank[sevClass(a.severity)]);
    if (sort === 'name_asc') return String(a.alert_name).localeCompare(String(b.alert_name));
    return (parseDateMaybe(b.detection_time)?.getTime()||0) - (parseDateMaybe(a.detection_time)?.getTime()||0);
  });

  state.filtered = items;
  state.page = 1;
  renderAlertsTable();
}

function parseDateMaybe(v) {
  if (!v) return null;
  const s = String(v);
  if (/^\d{10}(\.\d+)?$/.test(s)) return new Date(parseFloat(s)*1000);
  const d = new Date(s);
  return isNaN(d.getTime()) ? null : d;
}

function renderAlertsTable() {
  const tbody = $('alertsTableBody');
  const items = state.filtered;
  const totalPages = Math.max(1, Math.ceil(items.length / state.pageSize));
  if (state.page > totalPages) state.page = totalPages;
  const start = (state.page - 1) * state.pageSize;
  const pageItems = items.slice(start, start + state.pageSize);
  if (!pageItems.length) {
    tbody.innerHTML = '<tr><td colspan="11" class="empty-cell">No alerts match the current filters.</td></tr>';
  } else {
    tbody.innerHTML = pageItems.map(a => `
      <tr class="row-click" data-alert-id="${esc(a.alert_id)}">
        <td><span class="link-btn">${esc(a.incident_id || a.alert_id)}</span></td>
        <td>${esc(a.alert_name)}</td>
        <td>${sevPill(a.severity)}</td>
        <td>${esc(a.category || '—')}</td>
        <td>${esc(a.source_ip || '—')}</td>
        <td>${esc(a.destination_ip || '—')}</td>
        <td>${esc(a.detection_rule || a.alert_name || '—')}</td>
        <td>${esc(fmtTime(a.detection_time))}</td>
        <td>${statusPill(a.workflow_status || a.status)}</td>
        <td>${esc(a.local_last_analyst || '—')}</td>
        <td><button class="btn btn-ghost btn-small open-alert" data-alert-id="${esc(a.alert_id)}">Open</button></td>
      </tr>`).join('');
    tbody.querySelectorAll('[data-alert-id]').forEach(el => el.addEventListener('click', () => openAlert(el.dataset.alertId)));
  }
  $('alertsCount').textContent = `${items.length} alert${items.length===1?'':'s'}`;
  $('pageInfo').textContent = `Page ${state.page} of ${totalPages}`;
}

function renderInvestigations() {
  const tbody = $('myInvestigationsBody');
  const items = state.alerts.filter(a => a.local_last_decision);
  if (!items.length) { tbody.innerHTML = '<tr><td colspan="7" class="empty-cell">No local investigations yet.</td></tr>'; return; }
  tbody.innerHTML = items.map(a => `
    <tr class="row-click" data-alert-id="${esc(a.alert_id)}">
      <td>${esc(a.incident_id||a.alert_id)}</td><td>${esc(a.alert_name)}</td><td>${sevPill(a.severity)}</td>
      <td>${statusPill(a.local_last_decision)}</td><td>${esc(a.local_last_analyst||'—')}</td><td>${esc(fmtTime(a.local_decision_time))}</td>
      <td><button class="btn btn-ghost btn-small" data-alert-id="${esc(a.alert_id)}">Open</button></td>
    </tr>`).join('');
  tbody.querySelectorAll('[data-alert-id]').forEach(el => el.addEventListener('click', ()=>openAlert(el.dataset.alertId)));
}
function renderEscalated() {
  const tbody = $('escalatedBody');
  const items = state.alerts.filter(a => String(a.local_last_decision||'').toUpperCase() === 'ESCALATE');
  if (!items.length) { tbody.innerHTML = '<tr><td colspan="7" class="empty-cell">No escalated incidents recorded locally.</td></tr>'; return; }
  tbody.innerHTML = items.map(a => `
    <tr class="row-click" data-alert-id="${esc(a.alert_id)}">
      <td>${esc(a.incident_id||a.alert_id)}</td><td>${esc(a.alert_name)}</td><td>${sevPill(a.severity)}</td>
      <td>${esc(a.local_last_analyst||'—')}</td><td>${esc(fmtTime(a.local_decision_time))}</td><td>${esc(a.last_execution_id||'See details')}</td>
      <td><button class="btn btn-ghost btn-small" data-alert-id="${esc(a.alert_id)}">Open</button></td>
    </tr>`).join('');
  tbody.querySelectorAll('[data-alert-id]').forEach(el => el.addEventListener('click', ()=>openAlert(el.dataset.alertId)));
}
function renderHistory() {
  const tbody = $('historyBody');
  const items = state.alerts;
  if (!items.length) { tbody.innerHTML = '<tr><td colspan="7" class="empty-cell">No incidents loaded.</td></tr>'; return; }
  tbody.innerHTML = items.slice(0,100).map(a => `
    <tr class="row-click" data-alert-id="${esc(a.alert_id)}">
      <td>${esc(a.incident_id||a.alert_id)}</td><td>${esc(a.alert_name)}</td><td>${sevPill(a.severity)}</td>
      <td>${statusPill(a.workflow_status||a.status)}</td><td>${esc(a.local_last_analyst||'—')}</td><td>${esc(fmtTime(a.detection_time))}</td>
      <td><button class="btn btn-ghost btn-small" data-alert-id="${esc(a.alert_id)}">Open</button></td>
    </tr>`).join('');
  tbody.querySelectorAll('[data-alert-id]').forEach(el => el.addEventListener('click', ()=>openAlert(el.dataset.alertId)));
}

/* Alert detail */
async function openAlert(alertId) {
  showAlertDetailView();
  $('detailTimeline').innerHTML = '<div class="muted">Loading incident details and workflow correlation...</div>';
  $('detailRaw').textContent = 'Loading...';
  $('detailExtracted').textContent = 'Loading...';
  try {
    const { ok, json } = await apiGet(`/api/alerts/${encodeURIComponent(alertId)}`);
    if (!ok || !json.ok) {
      toast(json.error || 'Could not load alert details', 'err');
      $('detailTimeline').innerHTML = `<div class="muted">${esc(json.error || 'Alert not found.')}</div>`;
      return;
    }
    const a = json.alert;
    state.selectedAlert = a;
    renderAlertDetail(a);
    // also load timeline (includes correlation)
    await loadTimeline(a.incident_id || a.alert_id, a);
  } catch (e) {
    toast('Failed to load alert: ' + e.message, 'err');
  }
}

function kv(label, value) {
  const v = (value === undefined || value === null || value === '') ? '—' : String(value);
  return `<div class="kv"><div class="kv-label">${esc(label)}</div><div class="kv-value">${esc(v)}</div></div>`;
}

function renderAlertDetail(a) {
  $('detailStatusPill').className = 'status-pill ' + statusPillClass(a.workflow_status || a.status);
  $('detailStatusPill').textContent = a.workflow_status || a.status || 'Unknown';
  $('decisionIncidentId').value = a.incident_id || a.alert_id || '';
  $('decisionAnalyst').value = $('decisionAnalyst').value || localStorage.getItem('soc_analyst_name') || '';
  // incident info
  $('detailIncidentInfo').innerHTML = [
    kv('Incident ID', a.incident_id || a.alert_id),
    kv('Alert ID', a.alert_id),
    kv('Alert Name', a.alert_name),
    kv('Severity', String(a.severity||'unknown').toUpperCase()),
    kv('Category', a.category),
    kv('Status', a.workflow_status || a.status),
    kv('Detection Rule', a.detection_rule),
    kv('Detection Time', fmtTime(a.detection_time)),
    kv('First Seen', fmtTime(a.first_seen)),
    kv('Last Seen', fmtTime(a.last_seen)),
  ].join('');
  $('detailNetworkInfo').innerHTML = [
    kv('Source IP', a.source_ip),
    kv('Destination IP', a.destination_ip),
    kv('Source Port', a.source_port),
    kv('Destination Port', a.destination_port),
    kv('Protocol', a.protocol),
    kv('Hostname', a.hostname),
    kv('Username', a.username),
    kv('Splunk Index', a.index),
    kv('Source Type', a.sourcetype),
    kv('Source', a.source),
  ].join('');

  const extracted = {
    incident_id: a.incident_id, alert_id: a.alert_id, alert_name: a.alert_name, severity: a.severity,
    category: a.category, source_ip: a.source_ip, destination_ip: a.destination_ip,
    source_port: a.source_port, destination_port: a.destination_port, protocol: a.protocol,
    hostname: a.hostname, username: a.username, detection_rule: a.detection_rule,
    detection_time: a.detection_time, event_count: a.event_count, fingerprint: a.fingerprint,
    sid: a.sid, index: a.index, sourcetype: a.sourcetype, source: a.source,
  };
  $('detailExtracted').textContent = JSON.stringify(extracted, null, 2);
  $('detailRaw').textContent = JSON.stringify(a.raw_event || {}, null, 2);

  renderDecisionHistory(a.local_decisions || []);
  renderTier2Visibility(a, null);
}

function statusPillClass(status) {
  const s = String(status||'').toLowerCase();
  if (s.includes('resolv') || s.includes('closed') || s.includes('published')) return 'pill-ok';
  if (s.includes('escalat') || s.includes('fail')) return 'pill-warn';
  if (s.includes('pending') || s.includes('review') || s.includes('needs')) return 'pill-info';
  return 'pill-muted';
}

function renderDecisionHistory(decisions) {
  const tbody = $('decisionHistoryBody');
  if (!decisions || !decisions.length) {
    tbody.innerHTML = '<tr><td colspan="5" class="empty-cell">No decisions submitted from this portal yet.</td></tr>';
    return;
  }
  tbody.innerHTML = decisions.map(d => `
    <tr>
      <td>${esc(fmtTime(d.created_at))}</td>
      <td>${esc(d.analyst)}</td>
      <td>${statusPill(d.decision)}</td>
      <td style="font-family:ui-monospace,monospace;font-size:12px">${esc(d.execution_id || '—')}</td>
      <td>${d.ok ? '<span class="status-pill pill-ok">Submitted</span>' : '<span class="status-pill pill-danger">Failed</span>'}</td>
    </tr>`).join('');
}

function renderTier2Visibility(alert, correlation) {
  const el = $('tier2Visibility');
  const corr = correlation || alert.workflow_correlation || {};
  const found = (corr.found || {});
  const wf3 = ((found.WF3 || {}).matches || []);
  const wf2 = ((found.WF2 || {}).matches || []);
  const escExec = wf2.find(e => (e.results||[]).some(r => r.label === 'send_escalation_to_wf3' && r.status === 'SUCCESS'));
  const lastDecision = (alert.local_decisions||[])[0];
  const hasEscalation = (lastDecision && lastDecision.decision === 'ESCALATE') || !!escExec || wf3.length > 0;

  if (!hasEscalation) {
    el.innerHTML = kv('Tier 2 Status', 'Not escalated') + kv('Details', 'No Tier 2 escalation evidence found for this incident.');
    return;
  }
  const wf3ex = wf3[0];
  const wf3labels = {};
  if (wf3ex) (wf3ex.results||[]).forEach(r => wf3labels[r.label]=r.status);
  el.innerHTML = [
    kv('Escalation Status', wf3ex ? `WF3 execution ${wf3ex.status}` : (escExec ? 'Escalation sent to WF3 (WF2 evidence)' : 'Escalation submitted (awaiting WF3 correlation)')),
    kv('Escalation Timestamp', fmtTime((lastDecision && lastDecision.created_at) || (escExec||{}).started_at || (wf3ex||{}).started_at)),
    kv('WF2 Escalation Execution', escExec ? escExec.execution_id : '—'),
    kv('WF3 Execution ID', wf3ex ? wf3ex.execution_id : '—'),
    kv('WF3 Status', wf3ex ? wf3ex.status : '—'),
    kv('Tier 2 Analyst', 'Not available from workflow evidence'),
    kv('Tier 2 Notes', 'Not available from workflow evidence'),
    kv('Tier 2 Decision', (wf3labels['send_tier2_decision'] ? `send_tier2_decision: ${wf3labels['send_tier2_decision']}` : '—')),
    kv('Final Status', wf3ex ? (wf3ex.status === 'FINISHED' ? 'WF3 completed (see execution details)' : wf3ex.status) : 'Pending / unknown'),
  ].join('');
}

async function loadTimeline(incidentId, alertObj) {
  try {
    const { ok, json } = await apiGet(`/api/incidents/${encodeURIComponent(incidentId)}/timeline`);
    if (!ok || !json.ok) {
      $('detailTimeline').innerHTML = `<div class="muted">Could not load timeline: ${esc(json.error||'unknown error')}</div>`;
      return;
    }
    renderTimeline(json.timeline || []);
    if (alertObj) renderTier2Visibility(alertObj, json.correlation);
    // update decision history from timeline response too
    if (json.decisions) renderDecisionHistory(json.decisions);
  } catch (e) {
    $('detailTimeline').innerHTML = `<div class="muted">Timeline error: ${esc(e.message)}</div>`;
  }
}

function renderTimeline(stages) {
  const el = $('detailTimeline');
  if (!stages.length) { el.innerHTML = '<div class="muted">No timeline evidence available.</div>'; return; }
  el.innerHTML = stages.map((s, i) => `
    <div class="tl-item">
      <div class="tl-rail">
        <div class="tl-dot ${esc(s.state||'pending')}"></div>
        ${i < stages.length-1 ? '<div class="tl-line"></div>' : ''}
      </div>
      <div class="tl-content">
        <div class="tl-title">${esc(s.name)} <span class="tl-badge ${esc(s.state||'pending')}">${esc(s.state||'pending')}</span></div>
        <div class="tl-meta">${esc(s.detail||'')}${s.timestamp ? ` • ${esc(fmtTime(s.timestamp))}` : ''}${s.source ? ` • ${esc(s.source)}` : ''}</div>
      </div>
    </div>`).join('');
}

/* Decision submission */
function openConfirm(decision) {
  const analyst = $('decisionAnalyst').value.trim();
  const notes = $('decisionNotes').value.trim();
  const incidentId = $('decisionIncidentId').value.trim();
  if (!analyst) { toast('Analyst name is required.', 'err'); $('decisionAnalyst').focus(); return; }
  if (!notes) { toast('Investigation notes are required.', 'err'); $('decisionNotes').focus(); return; }
  if (!incidentId) { toast('Incident ID is missing.', 'err'); return; }

  localStorage.setItem('soc_analyst_name', analyst);
  state.pendingDecision = { incident_id: incidentId, analyst, notes, decision };
  const labels = { ESCALATE: 'Escalate to Tier 2', RESOLVE: 'Resolve Incident', NEEDS_INFO: 'Request More Information' };
  $('confirmTitle').textContent = labels[decision] || decision;
  $('confirmMessage').textContent = `You are about to submit a Tier 1 decision to the existing WF2 decision webhook. This will be recorded and sent to Shuffle.`;
  $('confirmMeta').innerHTML = `
    <div><strong>Incident:</strong> ${esc(incidentId)}</div>
    <div><strong>Decision:</strong> ${esc(decision)}</div>
    <div><strong>Analyst:</strong> ${esc(analyst)}</div>
    <div><strong>Notes:</strong> ${esc(notes.length > 240 ? notes.slice(0,240)+'...' : notes)}</div>
  `;
  $('confirmModal').style.display = 'flex';
}
function closeConfirm() { $('confirmModal').style.display = 'none'; state.pendingDecision = null; }

async function submitDecision() {
  const d = state.pendingDecision;
  if (!d) return;
  const btn = $('confirmOk');
  btn.disabled = true; btn.textContent = 'Submitting...';
  try {
    const idempotency_key = `${d.incident_id}|${d.decision}|${d.analyst}|${Date.now()}|${Math.random().toString(36).slice(2,10)}`;
    const { ok, json, status } = await apiPost(`/api/incidents/${encodeURIComponent(d.incident_id)}/decision`, { ...d, idempotency_key });
    const resBox = $('decisionResult');
    if (ok && json.ok) {
      const r = json.result || {};
      resBox.className = 'test-result ok';
      resBox.textContent = `Decision submitted successfully.\nDecision: ${d.decision}\nExecution ID: ${r.execution_id || 'n/a'}\nWebhook: ${r.webhook || 'WF2 decision webhook'}\nHTTP status: ${r.status_code || status}`;
      toast(`Decision ${d.decision} submitted. Execution: ${r.execution_id || 'n/a'}`, 'ok');
      closeConfirm();
      $('decisionNotes').value = '';
      // refresh detail + alerts
      await openAlert(state.selectedAlert?.alert_id || d.incident_id);
      await loadAlerts();
    } else {
      const msg = json.error || (json.result && json.result.error) || 'Submission failed';
      resBox.className = 'test-result err';
      resBox.textContent = `Submission failed: ${msg}`;
      toast(msg, 'err');
    }
  } catch (e) {
    toast('Submission error: ' + e.message, 'err');
  } finally {
    btn.disabled = false; btn.textContent = 'Confirm & Submit';
  }
}

/* Settings mount */
function mountSettings() {
  const mount = $('settingsMount');
  // Reuse the wizard cards by cloning their inner HTML structure
  mount.innerHTML = `
    <div class="wizard-grid">
      <div class="glass card">
        <div class="card-head">
          <div><h4>Splunk Connection</h4><p class="muted">Management API for alert retrieval. HEC is optional.</p></div>
          <span class="status-pill" id="wizSplunkStatus2">Unknown</span>
        </div>
        <div class="form-grid">
          <label class="field"><span>Server Address</span><input id="s2_splunk_server" /></label>
          <label class="field"><span>Management Port</span><input id="s2_splunk_port" /></label>
          <label class="field"><span>Protocol</span><select id="s2_splunk_scheme"><option value="https">HTTPS</option><option value="http">HTTP</option></select></label>
          <label class="field"><span>Auth Method</span><select id="s2_splunk_auth_method"><option value="basic">Username + Password</option><option value="bearer">Bearer Token</option></select></label>
          <label class="field"><span>Username</span><input id="s2_splunk_username" /></label>
          <label class="field"><span>Password (blank = keep)</span><div class="secret-wrap"><input id="s2_splunk_password" type="password" placeholder="Unchanged if blank"/><button type="button" class="reveal-btn" data-target="s2_splunk_password">Show</button></div></label>
          <label class="field"><span>Bearer Token (blank = keep)</span><div class="secret-wrap"><input id="s2_splunk_token" type="password" placeholder="Unchanged if blank"/><button type="button" class="reveal-btn" data-target="s2_splunk_token">Show</button></div></label>
          <label class="field"><span>Earliest Time</span><input id="s2_splunk_time_earliest" /></label>
          <label class="field field-span2"><span>Default SPL Alert Query</span><textarea id="s2_splunk_alert_query" rows="3"></textarea></label>
          <label class="field"><span>TLS Verification</span><select id="s2_splunk_verify_tls"><option value="false">Allow self-signed (lab)</option><option value="true">Verify TLS</option></select></label>
          <label class="field"><span>HEC URL (optional)</span><input id="s2_splunk_hec_url" /></label>
          <label class="field field-span2"><span>HEC Token (blank = keep)</span><div class="secret-wrap"><input id="s2_splunk_hec_token" type="password" placeholder="Unchanged if blank"/><button type="button" class="reveal-btn" data-target="s2_splunk_hec_token">Show</button></div></label>
        </div>
        <div class="card-actions"><button class="btn btn-secondary" id="s2_testSplunk">Test Splunk</button><div class="test-result" id="s2_splunkResult"></div></div>
      </div>
      <div class="glass card">
        <div class="card-head">
          <div><h4>Shuffle SOAR Connection</h4><p class="muted">Used for workflow discovery, decision submission, and tracking.</p></div>
          <span class="status-pill" id="wizShuffleStatus2">Unknown</span>
        </div>
        <div class="form-grid">
          <label class="field field-span2"><span>Shuffle API Base URL</span><input id="s2_shuffle_base_url" /></label>
          <label class="field field-span2"><span>Shuffle API Key (blank = keep)</span><div class="secret-wrap"><input id="s2_shuffle_api_key" type="password" placeholder="Unchanged if blank"/><button type="button" class="reveal-btn" data-target="s2_shuffle_api_key">Show</button></div></label>
        </div>
        <div class="card-actions"><button class="btn btn-secondary" id="s2_testShuffle">Test Shuffle</button><div class="test-result" id="s2_shuffleResult"></div></div>
        <div class="discovery-box" id="s2_discovery" style="display:none"></div>
      </div>
    </div>
    <div class="glass card" style="margin-top:16px">
      <div class="card-head"><div><h4>Save Connection Settings</h4><p class="muted">Saves to server-side protected config file. Secrets are not exposed to browser.</p></div></div>
      <div class="card-actions"><button class="btn btn-primary" id="s2_save">Save Settings</button><div class="test-result" id="s2_saveResult"></div></div>
    </div>`;
  // fill values
  const c = state.config || {};
  const gv = (k) => { const v=c[k]; return (v && typeof v==='object' && 'set' in v) ? '' : (v ?? ''); };
  $('s2_splunk_server').value = gv('splunk_server');
  $('s2_splunk_port').value = gv('splunk_port');
  $('s2_splunk_scheme').value = gv('splunk_scheme') || 'https';
  $('s2_splunk_auth_method').value = gv('splunk_auth_method') || 'basic';
  $('s2_splunk_username').value = gv('splunk_username');
  $('s2_splunk_time_earliest').value = gv('splunk_time_earliest') || '-7d';
  $('s2_splunk_alert_query').value = gv('splunk_alert_query') || '';
  $('s2_splunk_verify_tls').value = String(gv('splunk_verify_tls'));
  $('s2_splunk_hec_url').value = gv('splunk_hec_url') || '';
  $('s2_shuffle_base_url').value = gv('shuffle_base_url') || '';
  if ($('portal_admin_user')) $('portal_admin_user').value = gv('portal_admin_user') || 'admin';

  // wire settings buttons
  mount.querySelectorAll('.reveal-btn').forEach(b => b.addEventListener('click', () => {
    const t = $(b.dataset.target); if (!t) return; t.type = t.type === 'password' ? 'text' : 'password'; b.textContent = t.type === 'password' ? 'Show' : 'Hide';
  }));
  $('s2_testSplunk').addEventListener('click', () => testFromSettings('splunk'));
  $('s2_testShuffle').addEventListener('click', () => testFromSettings('shuffle'));
  $('s2_save').addEventListener('click', () => saveFromSettings());
}

function collectSettingsConfig() {
  const g = (id) => $(id) ? $(id).value : '';
  const cfg = {
    splunk_server: g('s2_splunk_server').trim(),
    splunk_port: g('s2_splunk_port').trim(),
    splunk_scheme: g('s2_splunk_scheme'),
    splunk_auth_method: g('s2_splunk_auth_method'),
    splunk_username: g('s2_splunk_username').trim(),
    splunk_password: g('s2_splunk_password') || '__UNCHANGED__',
    splunk_token: g('s2_splunk_token') || '__UNCHANGED__',
    splunk_time_earliest: g('s2_splunk_time_earliest').trim(),
    splunk_alert_query: g('s2_splunk_alert_query').trim(),
    splunk_verify_tls: g('s2_splunk_verify_tls') === 'true',
    splunk_hec_url: g('s2_splunk_hec_url').trim(),
    splunk_hec_token: g('s2_splunk_hec_token') || '__UNCHANGED__',
    shuffle_base_url: g('s2_shuffle_base_url').trim(),
    shuffle_api_key: g('s2_shuffle_api_key') || '__UNCHANGED__',
  };
  const au = $('portal_admin_user')?.value?.trim();
  const ap = $('portal_admin_password')?.value;
  if (au) cfg.portal_admin_user = au;
  if (ap) cfg.portal_admin_password = ap;
  return cfg;
}

async function testFromSettings(which) {
  const cfg = collectSettingsConfig();
  const resEl = which==='splunk' ? $('s2_splunkResult') : $('s2_shuffleResult');
  resEl.textContent = 'Testing...'; resEl.className='test-result';
  try {
    const { json } = await apiPost('/api/connections/test', { which, config: cfg });
    if (which==='splunk' && json.splunk) {
      const s=json.splunk; setPill($('wizSplunkStatus2'), s.status);
      resEl.textContent = s.ok ? `Connected (${s.version||''} ${s.server_name||''})` : (s.error||'Failed');
      resEl.className = 'test-result ' + (s.ok?'ok':'err');
      setConnBadge('badgeSplunk', s.status);
    }
    if (which==='shuffle' && json.shuffle) {
      const s=json.shuffle; setPill($('wizShuffleStatus2'), s.status);
      resEl.textContent = s.ok ? `Connected (${s.workflows_count ?? '?'} workflows)` : (s.error||'Failed');
      resEl.className = 'test-result ' + (s.ok?'ok':'err');
      setConnBadge('badgeShuffle', s.status);
      if (json.shuffle_discovery) {
        const d=json.shuffle_discovery; const box=$('s2_discovery'); box.style.display='block';
        box.innerHTML = Object.entries(d.workflows||{}).map(([k,v])=>`${k}: ${v.found?'FOUND':'NOT FOUND'} - ${esc(v.name||'')} <code>${esc(v.id||'')}</code>`).join('<br/>');
      }
    }
  } catch(e) { resEl.textContent = 'Error: '+e.message; resEl.className='test-result err'; }
}

async function saveFromSettings() {
  const cfg = collectSettingsConfig();
  const btn = $('s2_save'); btn.disabled=true; btn.textContent='Saving...';
  try {
    const { ok, json } = await apiPost('/api/connections/save', { config: cfg });
    const r = $('s2_saveResult');
    if (ok && json.ok) { state.config = json.config; r.textContent='Settings saved.'; r.className='test-result ok'; toast('Settings saved.', 'ok'); await refreshStatus(); }
    else { r.textContent=json.error||'Save failed'; r.className='test-result err'; }
  } catch(e) { $('s2_saveResult').textContent=e.message; $('s2_saveResult').className='test-result err'; }
  finally { btn.disabled=false; btn.textContent='Save Settings'; }
}


// Wiring
document.addEventListener('DOMContentLoaded', () => {
  // nav
  qsa('.nav-item').forEach(btn => btn.addEventListener('click', () => {
    const page = btn.dataset.page;
    if (!state.me || !state.me.configured) {
      // allow settings page only after setup? keep wizard
      if (page === 'settings') { showPage('settings'); return; }
      $('setupWizard').style.display = 'flex';
      qsa('.page-section').forEach(s => { if (s.id !== 'setupWizard') s.style.display = 'none'; });
      $('pageTitle').textContent = 'Connection Setup';
      return;
    }
    showPage(page);
  }));

  const byId = (id) => $(id);
  if (byId('refreshBtn')) byId('refreshBtn').addEventListener('click', async () => { await refreshStatus(); if (state.me?.configured) { await loadAlerts(); if (state.reviewQueue) await loadReviewQueue(); } toast('Refreshed.'); });
  if (byId('refreshAlertsBtn')) byId('refreshAlertsBtn').addEventListener('click', loadAlerts);
  if (byId('refreshReviewBtn')) byId('refreshReviewBtn').addEventListener('click', loadReviewQueue);
  if (byId('goAlertsBtn')) byId('goAlertsBtn').addEventListener('click', () => showPage('alerts'));
  if (byId('globalSearch')) byId('globalSearch').addEventListener('input', (e)=>{ if($('alertsSearch')) $('alertsSearch').value=e.target.value; showPage('alerts'); applyAlertFilters(); });
  ['alertsSearch','filterSeverity','filterStatus','filterFrom','filterTo','sortBy'].forEach(id=>{ const el=$(id); if(el) el.addEventListener('input', applyAlertFilters); if(el) el.addEventListener('change', applyAlertFilters); });
  if (byId('prevPageBtn')) byId('prevPageBtn').addEventListener('click', ()=>{ if(state.page>1){state.page--; renderAlertsTable();}});
  if (byId('nextPageBtn')) byId('nextPageBtn').addEventListener('click', ()=>{ const tp=Math.max(1,Math.ceil(state.filtered.length/state.pageSize)); if(state.page<tp){state.page++; renderAlertsTable();}});
  if (byId('backToAlertsBtn')) byId('backToAlertsBtn').addEventListener('click', ()=> showPage('alerts'));

  // setup wizard
  if ($('splunk_auth_method')) $('splunk_auth_method').addEventListener('change', toggleSplunkAuthFields);
  if ($('shuffle_server')) $('shuffle_server').addEventListener('input', syncShuffleUrlFromParts);
  if ($('shuffle_port')) $('shuffle_port').addEventListener('input', syncShuffleUrlFromParts);
  if ($('shuffle_base_url')) $('shuffle_base_url').addEventListener('input', ()=>{$('shuffle_base_url').dataset.manual='1';});
  qsa('.reveal-btn').forEach(b => b.addEventListener('click', () => { const t=$(b.dataset.target); if(!t) return; t.type = t.type==='password'?'text':'password'; b.textContent = t.type==='password'?'Show':'Hide'; }));
  if ($('testSplunkBtn')) $('testSplunkBtn').addEventListener('click', ()=>testConnections('splunk'));
  if ($('testShuffleBtn')) $('testShuffleBtn').addEventListener('click', ()=>testConnections('shuffle'));
  if ($('testAllBtn')) $('testAllBtn').addEventListener('click', ()=>testConnections('all'));
  if ($('saveConfigBtn')) $('saveConfigBtn').addEventListener('click', ()=>saveConfig(false));

  // decision
  qsa('.decision-btn').forEach(btn => btn.addEventListener('click', () => openConfirm(btn.dataset.decision)));
  if ($('confirmCancel')) $('confirmCancel').addEventListener('click', closeConfirm);
  if ($('confirmOk')) $('confirmOk').addEventListener('click', submitDecision);

  // logout
  if ($('logoutBtn')) $('logoutBtn').addEventListener('click', async () => {
    await apiPost('/api/auth/logout', {});
    window.location.reload();
  });

  // password save on settings page
  const sp = $('savePasswordBtn'); if (sp) sp.addEventListener('click', () => saveFromSettings());

  init();
});
