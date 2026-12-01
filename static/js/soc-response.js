/* CHIPI task 2 dashboard module: incidents table (in-place rows), incident drawer,
   severity card (Active now / Last 24 h), firewall page, alert toasts + sound.
   Loaded with `defer` after the inline dashboard script; it uses that script's
   globals (APP, api, esc, tm, risk, badge, toast, changed, refreshAll, navigate). */
'use strict';
const SEVS = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
const SEV_COLOR = {CRITICAL: '#ef4444', HIGH: '#f97316', MEDIUM: '#eab308', LOW: '#38bdf8'};
const INC = {status: 'active', sev: '', type: '', q: '', since: null, until: null, rows: new Map(), primed: false,
  drawerId: null, drawerSig: '', seenSev: null, seenBlocks: null, types: ''};

/* ---------- formatting ---------- */
function fmtLeft(sec) {
  if (!Number.isFinite(sec) || sec <= 0) return '0s';
  sec = Math.round(sec);
  const h = Math.floor(sec / 3600), m = Math.floor(sec % 3600 / 60), s = sec % 60;
  return h ? `${h}h ${String(m).padStart(2, '0')}m` : m ? `${m}m ${String(s).padStart(2, '0')}s` : `${s}s`;
}
function actionLabel(a) {
  const v = String(a || '').toUpperCase();
  return {NOTIFY: 'ALERT', MONITOR: 'ALERT', TEMP_BLOCK: 'TEMP_BLOCK', BLOCK: 'BLOCK', LOG: 'LOG'}[v] || (v || '—');
}
function actionHtml(x) {
  const l = actionLabel(x.policy_action);
  const k = l === 'BLOCK' ? 'block' : l === 'TEMP_BLOCK' ? 'temp' : l === 'ALERT' ? 'alert' : 'log';
  return `<span class="act ${k}">${esc(l)}</span>${x.escalated ? '<span class="esc-tag" title="Escalated after repeated events">ESC</span>' : ''}`;
}
const FW_LABEL = {BLOCKED: 'BLOCKED', DRY_RUN: 'DRY-RUN', ALERT_ONLY: 'ALERT ONLY', FAILED: 'FAILED',
  EXPIRED: 'EXPIRED', UNBLOCKED: 'UNBLOCKED', PENDING: 'PENDING', SKIPPED_PROTECTED: 'PROTECTED',
  CAP_REACHED: 'CAP REACHED', NOT_APPLICABLE: 'ALERT ONLY', NOT_BLOCKED: 'ALERT ONLY'};
const FW_CLASS = {BLOCKED: 'fw-blocked', DRY_RUN: 'fw-dry', ALERT_ONLY: 'fw-alert', FAILED: 'fw-failed',
  EXPIRED: 'fw-muted', UNBLOCKED: 'fw-muted', PENDING: 'fw-pending', SKIPPED_PROTECTED: 'fw-muted',
  CAP_REACHED: 'fw-failed', NOT_APPLICABLE: 'fw-alert', NOT_BLOCKED: 'fw-alert'};
/* fwBadge(status, detail, until, permanent): live blocks show a countdown
   (switches to EXPIRED at zero) or a PERMANENT tag. */
function fwBadge(status, detail, until, permanent) {
  const s = String(status || 'ALERT_ONLY').toUpperCase();
  const active = s === 'BLOCKED' || s === 'DRY_RUN' || s === 'PENDING';
  const live = active && !permanent && Number(until) > Date.now() / 1000;
  const cd = live ? ` <span class="cd" data-until="${Number(until)}">${fmtLeft(Number(until) - Date.now() / 1000)}</span>` : '';
  const perm = active && permanent ? ' <span class="perm-tag">PERMANENT</span>' : '';
  const tip = detail ? ` title="${esc(detail)}"` : '';
  return `<span class="badge ${FW_CLASS[s] || 'fw-muted'}"${tip}>${esc(FW_LABEL[s] || s)}${cd}${perm}</span>`;
}
function fmtDuration(sec, permanent) {
  if (permanent) return 'Permanent';
  const s = Number(sec);
  if (!Number.isFinite(s) || s <= 0) return '—';
  return s >= 3600 ? `${+(s / 3600).toFixed(1)} h` : `${Math.round(s / 60)} min`;
}
/* "blocked 14:02 · 60 min · until 15:02 · reason" for tooltips and toasts */
function blockSummary(b) {
  const at = b.blocked_at ? tmShort(b.blocked_at) : null;
  const dur = b.permanent ? 'PERMANENT'
    : (b.blocked_at && b.expires_at ? fmtDuration(b.expires_at - b.blocked_at) : fmtDuration(b.duration_seconds));
  return [at && `blocked ${at}`, dur, !b.permanent && b.expires_at ? `until ${tmShort(b.expires_at)}` : null,
    b.block_reason || b.reason || null].filter(Boolean).join(' · ');
}
/* remaining_seconds changes on every poll; strip it so render-on-change stays quiet */
function stripVolatile(list) { for (const x of list || []) delete x.remaining_seconds; }
function fwLabel(x) { const s = String(x.firewall_status || x.status || '').toUpperCase(); return FW_LABEL[s] || 'ALERT ONLY'; }

/* ---------- polling hooks (called from the inline poller) ---------- */
function incidentsUrl() {
  const st = APP.view === 'incidents' ? INC.status : 'active';
  return `/api/incidents?status=${st}&limit=500${APP.view === 'incidents' && INC.since ? `&since=${Math.floor(INC.since)}` : ''}`;
}
function needsFirewallStatus(v) { return v === 'firewall' || v === 'incidents' || v === 'dashboard'; }
function socReset() {
  INC.rows.clear(); INC.primed = false; INC.drawerId = null; INC.drawerSig = ''; INC.seenSev = null;
  INC.seenBlocks = null; INC.types = '';
  const tb = document.getElementById('inc-tbody'); if (tb) tb.textContent = '';
  closeDrawer();
}

/* new HIGH/CRITICAL incidents and new blocks -> toast (+ optional sound) */
function socAfterPoll() {
  const inc = APP.incidents || [], blocks = APP.blocks || [];
  stripVolatile(inc); stripVolatile(blocks);
  if (INC.seenSev === null) {
    INC.seenSev = new Map(inc.map(x => [x.incident_id, String(x.severity).toUpperCase()]));
    INC.seenBlocks = new Set(blocks.map(b => b.block_id || `${b.ip}|${b.created_at}`));
    return;
  }
  let alerts = 0;
  const sound = [];
  for (const x of inc) {
    const s = String(x.severity).toUpperCase(), before = INC.seenSev.get(x.incident_id);
    if (before === s) continue;
    INC.seenSev.set(x.incident_id, s);
    if ((s === 'HIGH' || s === 'CRITICAL') && before !== 'CRITICAL') sound.push(`inc:${x.incident_id}`);
    if ((s === 'HIGH' || s === 'CRITICAL') && before !== 'CRITICAL' && alerts < 3) {
      toast(before ? `Incident escalated to ${s}` : `New ${s} incident`, `${x.attack_type || 'Unknown'} from ${x.source_ip} → ${x.protected_ip || x.destination_ip || '—'}`, 'error');
      alerts++;
    }
  }
  for (const b of blocks) {
    const key = b.block_id || `${b.ip}|${b.created_at}`;
    if (INC.seenBlocks.has(key)) continue;
    INC.seenBlocks.add(key);
    const s = String(b.status).toUpperCase();
    if (['BLOCKED', 'DRY_RUN', 'PENDING'].includes(s)) sound.push(`blk:${key}`);
    if (['BLOCKED', 'DRY_RUN', 'PENDING'].includes(s) && alerts < 5) {
      const title = b.permanent ? 'PERMANENT block' : s === 'DRY_RUN' ? 'Would block (dry run)' : 'Firewall block';
      toast(title, `${b.ip} · ${blockSummary(b)}`, 'error');
      alerts++;
    }
  }
  if (INC.seenSev.size > 5000) INC.seenSev.clear();
  if (INC.seenBlocks.size > 5000) INC.seenBlocks.clear();
  playAlert(sound);
}
/* Alert sound (task 4): ONE short chime per new HIGH/CRITICAL incident and per new
   block, never repeated for the same event. Synthesised with Web Audio (no file),
   near peak level with a limiter so it cannot clip. On/off + volume are saved in
   the user's preferences (server side), not in this browser. */
const SOUND = {ctx: null, played: new Set(), log: []};
window.CHIPI_SOUND_LOG = SOUND.log;  // [{at, keys, played}] - read by the E2E test
function soundPrefs() {
  const p = APP.prefs || {}, v = Number(p.sound_volume);
  return {on: p.sound_enabled === true, volume: Number.isFinite(v) ? Math.max(0, Math.min(100, v)) : 80};
}
function audioCtx() {
  const C = window.AudioContext || window.webkitAudioContext; if (!C) return null;
  try { SOUND.ctx = SOUND.ctx || new C(); if (SOUND.ctx.state === 'suspended') SOUND.ctx.resume().catch(() => {}); }
  catch (_) { return null; }
  return SOUND.ctx;
}
function chime(volume) {
  const ctx = audioCtx(); if (!ctx || volume <= 0) return false;
  try {
    const t = ctx.currentTime + 0.01, master = ctx.createGain(), limit = ctx.createDynamicsCompressor();
    master.gain.value = 0.95 * volume / 100;
    limit.threshold.value = -2; limit.knee.value = 0; limit.ratio.value = 20; limit.attack.value = 0.001; limit.release.value = 0.08;
    master.connect(limit); limit.connect(ctx.destination);
    // two bright partials, fast attack, ~0.35 s decay: a "pop" + chime, not a beep train
    [[1318.5, 0.62, 0], [1975.5, 0.38, 0.07]].forEach(([freq, amp, delay]) => {
      const o = ctx.createOscillator(), g = ctx.createGain();
      o.type = 'triangle'; o.frequency.value = freq;
      g.gain.setValueAtTime(0.0001, t + delay);
      g.gain.exponentialRampToValueAtTime(amp, t + delay + 0.006);
      g.gain.exponentialRampToValueAtTime(0.0001, t + delay + 0.36);
      o.connect(g); g.connect(master); o.start(t + delay); o.stop(t + delay + 0.4);
    });
    return true;
  } catch (_) { return false; /* sound is optional */ }
}
/* keys = event ids seen in this poll; each id sounds at most once, a poll with
   several new events (an incident and its block) gives one chime. */
function playAlert(keys) {
  const fresh = keys.filter(k => !SOUND.played.has(k));
  if (!fresh.length) return;
  if (SOUND.played.size > 10000) SOUND.played.clear();
  fresh.forEach(k => SOUND.played.add(k));
  const {on, volume} = soundPrefs();
  SOUND.log.push({at: Date.now(), keys: fresh, played: on && chime(volume)});
  if (SOUND.log.length > 200) SOUND.log.splice(0, SOUND.log.length - 200);
}
async function saveSoundPrefs(body) {
  APP.prefs = Object.assign({}, APP.prefs || {}, body);
  syncSoundButton();
  try { const r = await api('/api/preferences/notifications', {method: 'PUT', body}); APP.prefs = r.preferences || APP.prefs; }
  catch (e) { toast('Sound setting not saved', e.message, 'error'); }
  syncSoundButton(); renderSoundSettings();
}
function toggleSound() {
  const on = !soundPrefs().on;
  if (on) chime(soundPrefs().volume);  // confirms the level; the click also unlocks audio
  saveSoundPrefs({sound_enabled: on});
}
function testSound() {
  const ok = chime(soundPrefs().volume);
  const el = document.getElementById('sound-state');
  if (el) el.textContent = ok ? (soundPrefs().on ? 'Played.' : 'Played (alert sound is off in the top bar).') : 'This browser cannot play sound.';
}
function soundVolumeInput(v) { const el = document.getElementById('sound-volume-value'); if (el) el.textContent = String(v); }
function saveSoundVolume(v) { saveSoundPrefs({sound_volume: Math.round(Number(v))}); }
function renderSoundSettings() {
  const {volume} = soundPrefs(), r = document.getElementById('sound-volume');
  if (r && document.activeElement !== r) r.value = String(volume);
  soundVolumeInput(volume);
}
function syncSoundButton() {
  const b = document.getElementById('sound-toggle'); if (!b) return;
  const on = soundPrefs().on;
  b.setAttribute('aria-pressed', String(on));
  b.textContent = on ? '🔔 Sound on' : '🔕 Sound off';
}

/* ---------- dashboard severity card ---------- */
function severityBarConfig() {
  return {type: 'bar', data: {labels: SEVS, datasets: [
    {label: 'Active now', data: [0, 0, 0, 0], backgroundColor: SEVS.map(k => SEV_COLOR[k]), borderRadius: 4},
    {label: 'Last 24 h', data: [0, 0, 0, 0], backgroundColor: SEVS.map(k => SEV_COLOR[k] + '55'), borderRadius: 4}]},
  options: {responsive: true, maintainAspectRatio: false, animation: false,
    plugins: {legend: {labels: {color: '#cdd9e8', font: {size: 10}, boxWidth: 10}}},
    scales: {x: {ticks: {color: '#8090a6', font: {size: 10}}, grid: {display: false}},
      y: {beginAtZero: true, ticks: {color: '#8090a6', precision: 0, font: {size: 10}}, grid: {color: 'rgba(29,48,72,.45)'}}},
    onClick: (e, els) => { if (els && els[0]) filterIncidents(SEVS[els[0].index], els[0].datasetIndex === 1); }}};
}
function severitySummary() {
  const s = APP.incSummary;
  if (s) return s;
  const a = {CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0};
  (APP.incidents || []).forEach(x => { const k = String(x.severity).toUpperCase(); if (k in a) a[k]++; });
  return {active: a, last_24h: {...a}, active_total: (APP.incidents || []).length};
}
function renderSeverityCard() {
  const s = severitySummary();
  if (!changed('d:sev', s.active, s.last_24h)) return;
  const ch = APP.severityChart;
  if (ch && ch.data && ch.data.datasets) {
    if (ch.data.datasets[0]) ch.data.datasets[0].data = SEVS.map(k => s.active[k] || 0);
    if (ch.data.datasets[1]) ch.data.datasets[1].data = SEVS.map(k => s.last_24h[k] || 0);
    ch.update('none');
  }
  const cell = (k, n, day) => `<button type="button" class="sev-count${n ? '' : ' zero'}" data-sev="${k}" data-day="${day ? 1 : 0}" aria-label="${n} ${k} incidents ${day ? 'in the last 24 hours' : 'active now'}; show them">${n}</button>`;
  document.getElementById('severity-list').innerHTML =
    `<div class="sev-head"><span>Severity</span><span>Active now</span><span>Last 24 h</span></div>` +
    SEVS.map(k => `<div class="sev-line"><span class="sev-name"><i style="background:${SEV_COLOR[k]}"></i>${k}</span>${cell(k, s.active[k] || 0, false)}${cell(k, s.last_24h[k] || 0, true)}</div>`).join('');
}
function filterIncidents(sev, lastDay) {
  INC.sev = sev || ''; INC.status = lastDay ? 'all' : 'active'; INC.since = lastDay ? Date.now() / 1000 - 86400 : null; INC.until = null;
  syncIncidentControls(); navigate('incidents');
}

/* ---------- incidents view ---------- */
const INC_HEAD = ['Time', 'Source', 'Target', 'Attack', 'Classification', 'Severity', 'Risk', 'Action', 'Firewall', 'Status'];
function ensureIncidentSkeleton() {
  const host = document.getElementById('incidents-table');
  if (!host || document.getElementById('inc-table')) return;
  host.innerHTML = `<div class="table-wrap"><table id="inc-table"><caption class="sr-only">Incidents</caption><thead><tr>${INC_HEAD.map(h => `<th scope="col">${h}</th>`).join('')}</tr></thead><tbody id="inc-tbody"></tbody></table></div><div class="empty hidden" id="inc-empty">No incidents match the filters</div>`;
  const tb = document.getElementById('inc-tbody');
  tb.addEventListener('click', e => { const tr = e.target.closest('tr[data-id]'); if (tr) openDrawer(tr.dataset.id); });
  tb.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { const tr = e.target.closest('tr[data-id]'); if (tr) { e.preventDefault(); openDrawer(tr.dataset.id); } } });
}
function syncIncidentControls() {
  const set = (id, v) => { const e = document.getElementById(id); if (e && e.value !== v) e.value = v; };
  set('inc-status', INC.status); set('inc-sev', INC.sev); set('inc-type', INC.type); set('inc-q', INC.q);
  const chip = document.getElementById('inc-since-chip');
  if (chip) {
    chip.classList.toggle('hidden', !INC.since);
    chip.firstChild.textContent = INC.until ? `${tmShort(INC.since)} – ${tmShort(INC.until)} ` : 'Last 24 h ';
  }
}
function onIncidentFilter() {
  const before = INC.status;
  INC.status = document.getElementById('inc-status').value;
  INC.sev = document.getElementById('inc-sev').value;
  INC.type = document.getElementById('inc-type').value;
  INC.q = document.getElementById('inc-q').value.trim();
  if (INC.status !== before) { INC.since = null; INC.until = null; syncIncidentControls(); refreshAll(); }
  renderIncidentsView(true);
}
function clearSince() { INC.since = null; INC.until = null; syncIncidentControls(); refreshAll(); }
function incidentMatches(x) {
  if (INC.sev && String(x.severity).toUpperCase() !== INC.sev) return false;
  if (INC.type && x.attack_type !== INC.type) return false;
  if (INC.until && Number(x.first_seen) > INC.until) return false;  // chart bucket: overlapping incidents
  if (INC.q) { const q = INC.q.toLowerCase(); if (![x.source_ip, x.destination_ip, x.protected_ip, x.incident_id].some(v => String(v || '').toLowerCase().includes(q))) return false; }
  return true;
}
function incidentSig(x) {
  return JSON.stringify([x.status, x.severity, x.risk_score, x.policy_action, x.escalated, x.firewall_status, x.firewall_detail, x.blocked_until, x.last_seen, x.classification, x.attack_type, x.permanent, x.blocked_at, x.block_reason]);
}
function tmShort(v) {
  const d = new Date(Number(v) * 1000);
  if (!Number.isFinite(d.getTime())) return '—';
  return d.toDateString() === new Date().toDateString() ? d.toLocaleTimeString() : d.toLocaleString();
}
const CLASS_SHORT = {RECONNAISSANCE: 'RECON', HIGH_RISK: 'HIGH RISK'};
function incidentRowHtml(x) {
  const cls = x.classification || '—';
  return `<td title="${esc(tm(x.last_seen || x.first_seen))}">${tmShort(x.last_seen || x.first_seen)}</td><td class="mono">${esc(x.source_ip)}</td><td class="mono">${esc(x.protected_ip || x.destination_ip)}${x.destination_port ? `<span class="muted">:${esc(x.destination_port)}</span>` : ''}</td><td>${esc(x.attack_type)}</td><td title="${esc(cls)}">${esc(CLASS_SHORT[cls] || cls)}</td><td>${badge(x.severity)}</td><td>${risk(x.risk_score)}</td><td>${actionHtml(x)}</td><td${x.blocked_at ? ` title="${esc(blockSummary(x))}"` : ''}>${fwBadge(x.firewall_status, x.firewall_detail, x.expires_at ?? x.blocked_until, x.permanent)}</td><td>${badge(x.status || 'ACTIVE', x.status === 'RESOLVED' ? 'unknown' : 'info')}</td>`;
}
function renderIncidentsView(force) {
  ensureIncidentSkeleton();
  const tb = document.getElementById('inc-tbody'); if (!tb) return;
  const all = APP.incidents || [];
  const types = [...new Set(all.map(x => x.attack_type).filter(Boolean))].sort().join('|');
  if (types !== INC.types) {
    INC.types = types;
    const sel = document.getElementById('inc-type');
    if (sel) { sel.innerHTML = `<option value="">All attack types</option>${types ? types.split('|').map(t => `<option>${esc(t)}</option>`).join('') : ''}`; sel.value = INC.type; }
  }
  if (!force && !changed('incidents', all, INC.sev, INC.type, INC.q)) { refreshDrawer(); return; }
  const list = all.filter(incidentMatches);
  const keep = new Set(list.map(x => x.incident_id));
  for (const [id, tr] of INC.rows) if (!keep.has(id)) { tr.remove(); INC.rows.delete(id); }
  let prev = null;
  for (const x of list) {
    let tr = INC.rows.get(x.incident_id);
    const sig = incidentSig(x);
    if (!tr) {
      tr = document.createElement('tr'); tr.dataset.id = x.incident_id; tr.tabIndex = 0;
      tr.innerHTML = incidentRowHtml(x); tr._sig = sig; INC.rows.set(x.incident_id, tr);
      if (INC.primed) flash(tr);
    } else if (tr._sig !== sig) {
      tr.innerHTML = incidentRowHtml(x); tr._sig = sig; flash(tr);
    }
    tr.classList.toggle('selected', x.incident_id === INC.drawerId);
    const want = prev ? prev.nextSibling : tb.firstChild;
    if (want !== tr) tb.insertBefore(tr, want);
    prev = tr;
  }
  INC.primed = true;
  document.getElementById('inc-empty').classList.toggle('hidden', list.length > 0);
  const cnt = document.getElementById('inc-count');
  if (cnt) cnt.textContent = `${list.length} shown · ${(APP.incSummary || {}).active_total ?? '—'} active`;
  refreshDrawer();
}
function flash(tr) { tr.classList.add('flash'); setTimeout(() => tr.classList.remove('flash'), 1700); }

async function archiveResolved() {
  if (!confirm('Archive resolved incidents?\n\nResolved incidents older than 7 days will be permanently deleted. Active incidents are never touched.')) return;
  try { const r = await api('/api/incidents/archive-resolved', {method: 'POST', body: {days: 7}}); toast('Archive complete', `${r.archived} resolved incident(s) deleted`, 'success'); refreshAll(); }
  catch (e) { toast('Archive failed', e.message, 'error'); }
}

/* ---------- incident drawer ---------- */
function findIncident(id) {
  const listed = (APP.incidents || []).find(x => x.incident_id === id);
  const held = INC.drawerData && INC.drawerData.incident_id === id ? INC.drawerData : null;
  return listed || held;
}
function activeBlockFor(ip) { return (APP.blocks || []).find(b => b.ip === ip && b.active); }
function openDrawer(id) {
  INC.drawerId = id; INC.drawerSig = ''; INC.lastFocus = document.activeElement;
  INC.drawerData = findIncident(id);
  document.getElementById('inc-drawer').classList.add('show');
  document.getElementById('inc-drawer-backdrop').classList.add('show');
  for (const [rid, tr] of INC.rows) tr.classList.toggle('selected', rid === id);
  refreshDrawer();
  document.getElementById('drawer-close').focus();
}
function closeDrawer() {
  const d = document.getElementById('inc-drawer'); if (!d) return;
  d.classList.remove('show'); document.getElementById('inc-drawer-backdrop').classList.remove('show');
  for (const tr of INC.rows.values()) tr.classList.remove('selected');
  const back = INC.lastFocus; INC.drawerId = null; INC.lastFocus = null;
  if (back && document.contains(back)) back.focus();
}
/* ③ blocked -> ④ expires | ended, for the drawer timeline */
function blockTimeline(x) {
  if (!x.blocked_at) return [];
  const row = (k, v) => `<li><span class="k">${k}</span><span class="v">${v}</span></li>`;
  const live = ['BLOCKED', 'DRY_RUN', 'PENDING'].includes(String(x.firewall_status).toUpperCase());
  const dur = x.permanent ? '<span class="perm-tag">PERMANENT</span>' : esc(fmtDuration((x.expires_at || x.blocked_until) - x.blocked_at));
  const out = [row('③ Blocked', `${tm(x.blocked_at)} · ${dur}${x.block_reason ? `<div class="muted" style="margin-top:4px">${esc(x.block_reason)}</div>` : ''}`)];
  if (x.permanent && live) out.push(row('④ Expires', 'Never (permanent; unblock to remove)'));
  else if (live) out.push(row('④ Expires', `${tm(x.expires_at || x.blocked_until)} · <span class="mono" data-until="${Number(x.expires_at || x.blocked_until)}">${fmtLeft((x.expires_at || x.blocked_until) - Date.now() / 1000)}</span> left`));
  else out.push(row('④ Ended', `${esc(FW_LABEL[String(x.firewall_status).toUpperCase()] || x.firewall_status || '—')}`));
  return out;
}
function refreshDrawer() {
  if (!INC.drawerId) return;
  const x = findIncident(INC.drawerId); if (!x) return;
  INC.drawerData = x;
  const blk = activeBlockFor(x.source_ip), fw = APP.fw || {};
  const sig = JSON.stringify([x, blk && blk.status, blk && blk.expires_at, fw.mode]);
  if (sig === INC.drawerSig) return;
  INC.drawerSig = sig;
  document.getElementById('drawer-title').textContent = `${x.attack_type || 'Incident'} · ${x.incident_id}`;
  document.getElementById('drawer-sub').textContent = `${x.source_ip} → ${x.protected_ip || x.destination_ip || '—'} · ${x.status}`;
  const row = (k, v) => `<li><span class="k">${k}</span><span class="v">${v}</span></li>`;
  const ai = x.ai_confidence === null || x.ai_confidence === undefined ? '—' : Number(x.ai_confidence).toFixed(2);
  document.getElementById('drawer-body').innerHTML = `<ul class="timeline">${[
    row('① Detected', tm(x.first_seen)), row('Last seen', tm(x.last_seen)),
    row('Packets / flows', `${esc(x.packet_count)} / ${esc(x.flow_count)}`),
    row('Classification', esc(x.classification || '—')), row('Severity', badge(x.severity)),
    row('Risk score', risk(x.risk_score)),
    row('Detection sources', esc((x.detection_methods || []).join(', ') || x.detection_method || '—')),
    row('AI confidence', ai),
    row('② Policy decision', `${actionHtml(x)}${x.policy_reason ? `<div class="muted" style="margin-top:4px">${esc(x.policy_reason)}</div>` : ''}`),
    row('Firewall result', `${fwBadge(x.firewall_status, x.firewall_detail, x.expires_at ?? x.blocked_until, x.permanent)}${x.firewall_detail ? `<div class="muted" style="margin-top:4px">${esc(x.firewall_detail)}</div>` : ''}`),
    ...blockTimeline(x),
    x.previous_incident_id ? row('Continues', `<span class="mono">${esc(x.previous_incident_id)}</span>`) : '',
    x.resolved_at ? row('Resolved', `${tm(x.resolved_at)} (${esc(x.resolution || 'manual')})`) : '',
  ].join('')}</ul>`;
  const act = [];
  act.push(x.status === 'ACTIVE'
    ? `<button class="btn btn-sm" data-act="resolve">Resolve</button>`
    : `<button class="btn btn-sm" data-act="reopen">Reopen</button>`);
  if (blk) act.push(`<button class="btn btn-sm" data-act="unblock">Unblock ${esc(x.source_ip)}</button>`);
  else act.push(`<label class="sr-only" for="drawer-min">Block duration</label><select id="drawer-min"><option value="15">15 min</option><option value="60" selected>60 min</option><option value="240">4 h</option><option value="1440">24 h</option><option value="permanent">Permanent</option></select><button class="btn btn-sm btn-danger" data-act="block">Block ${esc(x.source_ip)}</button>`);
  if (fw.mode === 'dry_run') act.push('<span class="inc-count">Dry-run mode: blocks are recorded only</span>');
  if (fw.mode === 'off') act.push('<span class="inc-count">Firewall mode off: alert only</span>');
  document.getElementById('drawer-actions').innerHTML = act.join('');
}
async function drawerAction(e) {
  const b = e.target.closest('button[data-act]'); if (!b) return;
  const x = findIncident(INC.drawerId); if (!x) return;
  b.disabled = true;
  try {
    if (b.dataset.act === 'resolve' || b.dataset.act === 'reopen') {
      const r = await api(`/api/incidents/${encodeURIComponent(x.incident_id)}/${b.dataset.act}`, {method: 'POST'});
      // The poll may filter this incident out (e.g. Active view): show the server's copy.
      if (r.incident) { INC.drawerData = r.incident; const i = (APP.incidents || []).findIndex(y => y.incident_id === x.incident_id); if (i >= 0) APP.incidents[i] = r.incident; }
      toast(b.dataset.act === 'resolve' ? 'Incident resolved' : 'Incident reopened', x.incident_id, 'success');
    }
    else if (b.dataset.act === 'block') {
      const choice = document.getElementById('drawer-min').value, permanent = choice === 'permanent';
      const r = await api('/api/firewall/block', {method: 'POST', body: {ip: x.source_ip, minutes: permanent ? 60 : Number(choice) || 60, permanent, reason: `from incident ${x.incident_id}`, incident_id: x.incident_id}});
      toast(r.result.status === 'DRY_RUN' ? 'Would block (dry run)' : 'Block requested', `${x.source_ip}: ${r.result.status}`, 'success');
    } else if (b.dataset.act === 'unblock') { const r = await api('/api/firewall/unblock', {method: 'POST', body: {ip: x.source_ip}}); toast('Unblock requested', `${x.source_ip}: ${r.result.status}`, 'success'); }
    INC.drawerSig = ''; refreshAll();
  } catch (err) { toast('Action failed', err.message, 'error'); }
  finally { b.disabled = false; }
}

/* ---------- firewall view ---------- */
const FW = {sortDir: 1};
function renderFirewallView() {
  const fw = APP.fw || {}, blocks = APP.blocks || [];
  const mode = fw.mode || 'unknown';
  const banner = {enforce: ['ENFORCE', 'Windows Firewall rules are created for blocked attackers.'],
    dry_run: ['DRY-RUN', 'Blocks are recorded as "would block"; Windows Firewall is never changed.'],
    off: ['OFF', 'The firewall is never used; detections only alert.']}[mode] || ['UNKNOWN', 'Firewall status unavailable.'];
  document.getElementById('fw-banner').className = `fw-banner ${mode}`;
  document.getElementById('fw-banner').innerHTML = `<div><strong>MODE: ${banner[0]}</strong><p>${banner[1]} Source: <span class="mono">${esc(fw.mode_source || 'unknown')}</span>. Set IDPS_FIREWALL_MODE in .env and restart to change it.</p></div><div class="fw-stats"><span>Active rules <b>${esc(fw.active_rules ?? '—')}</b> / <b>${esc(fw.cap ?? '—')}</b></span><span>Administrator <b>${fw.elevated ? 'yes' : 'no'}</b></span><span>Queue <b>${esc(fw.queue_depth ?? 0)}</b></span><span title="Detections from a source that was already blocked: counted on its incident, but no new incident, alert, e-mail or sound">Suppressed (already blocked) <b id="fw-suppressed">${esc(fw.suppressed_already_blocked ?? 0)}</b></span></div>`;
  const admin = document.getElementById('fw-admin');
  admin.classList.toggle('hidden', !(mode === 'enforce' && fw.elevated === false));
  document.getElementById('fw-note').textContent = `${fw.ddos_note || ''}${(fw.allowlist || []).length ? ` Allowlist: ${fw.allowlist.join(', ')}.` : ''}`;
  const now = Date.now() / 1000;
  const done = blocks.filter(b => !b.active).slice(0, 50);
  // sortable by remaining time; permanent blocks sort as "longest"
  const left = b => (b.permanent ? Infinity : Number(b.expires_at) - now);
  const active = blocks.filter(b => b.active).sort((a, b) => FW.sortDir * (left(a) - left(b) || 0));
  const arrow = FW.sortDir > 0 ? '▲' : '▼';
  document.getElementById('fw-active').innerHTML = active.length ? `<div class="table-wrap"><table id="fw-active-table"><thead><tr><th>IP</th><th>Status</th><th>Blocked at</th><th>Duration</th><th>Expires at</th><th aria-sort="${FW.sortDir > 0 ? 'ascending' : 'descending'}"><button type="button" class="th-sort" data-sort="remaining">Remaining ${arrow}</button></th><th>Reason</th><th title="Detections suppressed while this block is active">Suppressed</th><th>Incident</th><th>Mode</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody>${active.map(b => `<tr><td class="mono">${esc(b.ip)}</td><td>${fwBadge(b.status, b.detail, null, b.permanent)}</td><td>${tmShort(b.blocked_at || b.created_at)}</td><td>${fmtDuration(b.duration_seconds, b.permanent)}</td><td>${b.permanent ? '—' : tmShort(b.expires_at)}</td><td class="mono">${b.permanent ? '<span class="perm-tag">PERMANENT</span>' : `<span data-until="${Number(b.expires_at)}">${fmtLeft(Number(b.expires_at) - now)}</span>`}</td><td style="white-space:normal;max-width:300px">${esc(b.reason)}</td><td class="mono">${esc(b.suppressed ?? 0)}</td><td class="mono">${b.incident_id ? `<a href="#" data-inc="${esc(b.incident_id)}">${esc(b.incident_id)}</a>` : '—'}</td><td>${esc(b.mode)}</td><td><button class="btn btn-sm" data-unblock="${esc(b.ip)}">Unblock</button></td></tr>`).join('')}</tbody></table></div>` : '<div class="empty">No active blocks</div>';
  document.getElementById('fw-history').innerHTML = done.length ? `<div class="table-wrap"><table><thead><tr><th>IP</th><th>Result</th><th>Blocked at</th><th>Duration</th><th>Detail</th><th>Incident</th><th>Updated</th></tr></thead><tbody>${done.map(b => `<tr><td class="mono">${esc(b.ip)}</td><td>${fwBadge(b.status, b.detail)}</td><td>${tmShort(b.blocked_at || b.created_at)}</td><td>${fmtDuration(b.duration_seconds, b.permanent)}</td><td style="white-space:normal;max-width:340px">${esc(b.detail || '—')}</td><td class="mono">${esc(b.incident_id || '—')}</td><td>${tm(b.updated_at || b.created_at)}</td></tr>`).join('')}</tbody></table></div>` : '<div class="empty">No finished blocks yet</div>';
}
async function manualBlock(e) {
  e.preventDefault();
  const ip = document.getElementById('fw-ip').value.trim(), choice = document.getElementById('fw-min').value, reason = document.getElementById('fw-reason').value.trim();
  const permanent = choice === 'permanent', minutes = permanent ? 60 : Number(choice);
  const btn = e.submitter || document.getElementById('fw-submit'); if (btn) btn.disabled = true;
  try {
    const r = await api('/api/firewall/block', {method: 'POST', body: {ip, minutes, permanent, reason: reason || 'manual block'}});
    toast(r.result.status === 'DRY_RUN' ? 'Would block (dry run)' : 'Block requested', `${ip}: ${r.result.status}${r.result.permanent ? ' · PERMANENT' : ''}`, 'success');
    document.getElementById('fw-ip').value = ''; document.getElementById('fw-reason').value = '';
    refreshAll();
  } catch (err) { toast('Block refused', err.message, 'error'); }
  finally { if (btn) btn.disabled = false; }
}
async function firewallClick(e) {
  const sort = e.target.closest('button[data-sort]');
  if (sort) { FW.sortDir = -FW.sortDir; renderFirewallView(); return; }
  const inc = e.target.closest('a[data-inc]');
  if (inc) { e.preventDefault(); INC.status = 'all'; INC.since = null; INC.q = inc.dataset.inc; syncIncidentControls(); navigate('incidents'); setTimeout(() => openDrawer(inc.dataset.inc), 0); return; }
  const b = e.target.closest('button[data-unblock]'); if (!b) return;
  b.disabled = true;
  try { const r = await api('/api/firewall/unblock', {method: 'POST', body: {ip: b.dataset.unblock}}); toast('Unblock requested', `${b.dataset.unblock}: ${r.result.status}`, 'success'); refreshAll(); }
  catch (err) { toast('Unblock failed', err.message, 'error'); b.disabled = false; }
}

/* ---------- countdowns: one 1 s ticker, text only, nothing when hidden ---------- */
setInterval(() => {
  if (document.hidden || !APP.user || !(APP.view === 'incidents' || APP.view === 'firewall' || APP.view === 'dashboard' || INC.drawerId)) return;
  const now = Date.now() / 1000;
  document.querySelectorAll('[data-until]').forEach(el => {
    const left = Number(el.dataset.until) - now, t = left <= 0 ? 'EXPIRED' : fmtLeft(left);
    if (el.textContent !== t) { el.textContent = t; if (left <= 0) el.classList.add('cd-expired'); }
  });
}, 1000);

document.addEventListener('DOMContentLoaded', () => {
  syncSoundButton();
  // browsers start audio suspended until a user gesture: resume it on the first click
  document.addEventListener('pointerdown', () => { if (soundPrefs().on && !(SOUND.ctx && SOUND.ctx.state === 'running')) audioCtx(); }, true);
  document.getElementById('drawer-actions').addEventListener('click', drawerAction);
  document.getElementById('severity-list').addEventListener('click', e => { const b = e.target.closest('button[data-sev]'); if (b) filterIncidents(b.dataset.sev, b.dataset.day === '1'); });
  document.getElementById('view-firewall').addEventListener('click', firewallClick);
  document.addEventListener('keydown', e => { if (e.key === 'Escape' && INC.drawerId) closeDrawer(); });
});

/* Mail server settings (task 4): stored server side; the password is write-only. */
async function loadMailSettings() {
  try { renderMailSettings(await api('/api/settings/mail')); }
  catch (e) { const m = document.getElementById('mail-message'); if (m) { m.textContent = `Mail settings unavailable: ${e.message}`; m.className = 'message error'; } }
}
function renderMailSettings(s) {
  const set = (id, v) => { const el = document.getElementById(id); if (el && document.activeElement !== el) el.value = v ?? ''; };
  set('mail-host', s.host); set('mail-port', s.port || 587); set('mail-from', s.from_addr); set('mail-username', s.username);
  const pw = document.getElementById('mail-password'); if (pw) { pw.value = ''; pw.placeholder = s.password_set ? '•••••• saved (unchanged)' : 'not set'; }
  const src = {settings: 'In use: the server saved here.', env: 'In use: IDPS_SMTP_* from .env (nothing saved here).', none: 'No mail server configured: verification codes and alert e-mails cannot be sent.'}[s.source] || '';
  document.getElementById('mail-source').textContent = `${src}${s.editable ? '' : ' Only the CHIPI administrator can change it.'}`;
  document.querySelectorAll('#mail-form input, #mail-form button').forEach(el => { el.disabled = !s.editable; });
  if (!s.encryption_available) document.getElementById('mail-password').disabled = true;
}
function mailMsg(text, kind) { const m = document.getElementById('mail-message'); m.textContent = text; m.className = `message ${kind || ''}`; }
async function saveMailSettings(e) {
  e.preventDefault();
  const body = {host: document.getElementById('mail-host').value.trim(), port: Number(document.getElementById('mail-port').value),
    from_addr: document.getElementById('mail-from').value.trim(), username: document.getElementById('mail-username').value.trim()};
  const pw = document.getElementById('mail-password').value; if (pw) body.password = pw;
  try { renderMailSettings(await api('/api/settings/mail', {method: 'PUT', body})); mailMsg('Mail server saved.', 'success'); }
  catch (err) { mailMsg(err.message, 'error'); }
}
async function clearMailPassword() {
  try { renderMailSettings(await api('/api/settings/mail', {method: 'PUT', body: {password: ''}})); mailMsg('Saved password removed.', 'success'); }
  catch (err) { mailMsg(err.message, 'error'); }
}
async function testMailSettings() {
  mailMsg('Sending…');
  try { const r = await api('/api/settings/mail/test', {method: 'POST'}); mailMsg(`Test e-mail sent to ${r.to}.`, 'success'); }
  catch (err) { mailMsg(err.message, 'error'); }
}
