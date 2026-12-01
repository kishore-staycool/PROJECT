/* CHIPI task 3: risk score time series (GET /api/risk/timeseries).
   Max + average risk per bucket, threshold bands from the API, firewall block /
   unblock / expiry markers, rich tooltip, click-to-filter incidents, range
   selector, a second chart (risk by attack type | severity), empty / loading
   states and a screen-reader summary. Chart.js 4.4.1 only; charts are updated
   with update('none') and only when the data signature changes. */
'use strict';
const RC = {range: '15m', sig: '', sig2: '', chart: null, chart2: null, mode2: 'types'};
const RC_BANDS = [['LOW', '#22c55e', .06], ['MEDIUM', '#eab308', .07], ['HIGH', '#f97316', .085], ['CRITICAL', '#ef4444', .10]];
const RC_TYPE_COLORS = ['#38bdf8', '#f97316', '#a78bfa', '#22c55e', '#eab308', '#94a3b8'];
const RC_MARK = {block: '#ef4444', unblock: '#94a3b8', expire: '#94a3b8'};

function rcHex(hex, a) { const n = parseInt(hex.slice(1), 16); return `rgba(${n >> 16},${(n >> 8) & 255},${n & 255},${a})`; }
/* Intl formatters are expensive to construct: build them once (labels / ticks call this a lot) */
const RC_FMT = new Intl.DateTimeFormat([], {hour: '2-digit', minute: '2-digit'});
const RC_FMT_S = new Intl.DateTimeFormat([], {hour: '2-digit', minute: '2-digit', second: '2-digit'});
function rcTime(t, withSeconds) { return (withSeconds ? RC_FMT_S : RC_FMT).format(new Date(t * 1000)); }
function rcDuration(m) {
  if (m.permanent) return 'Permanent';
  const s = Number(m.duration_seconds);
  if (!Number.isFinite(s) || s <= 0) return '';
  return s >= 3600 ? `${(s / 3600).toFixed(s % 3600 ? 1 : 0)} h` : `${Math.round(s / 60)} min`;
}
function riskTimeseriesUrl() { return `/api/risk/timeseries?range=${RC.range}`; }

/* threshold bands: drawn behind the datasets, boundaries from the API */
const rcBandsPlugin = {
  id: 'rcBands',
  beforeDatasetsDraw(chart) {
    const th = chart.$thresholds, area = chart.chartArea, y = chart.scales.y;
    if (!th || !area) return;
    const edges = [0, th.medium, th.high, th.critical, 100];
    const ctx = chart.ctx;
    ctx.save();
    RC_BANDS.forEach(([name, color, alpha], i) => {
      const top = y.getPixelForValue(Math.min(100, edges[i + 1])), bottom = y.getPixelForValue(Math.max(0, edges[i]));
      if (bottom <= top) return;
      ctx.fillStyle = rcHex(color, alpha);
      ctx.fillRect(area.left, top, area.right - area.left, bottom - top);
      ctx.fillStyle = rcHex(color, .85);
      ctx.font = '600 10px Inter, system-ui, sans-serif';
      ctx.textAlign = 'right';
      ctx.fillText(name, area.right - 6, top + 12);
    });
    ctx.restore();
  },
};

function rcCreate() {
  if (typeof Chart === 'undefined') return null;
  const canvas = document.getElementById('risk-chart-full');
  const grid = {color: 'rgba(29,48,72,.45)'};
  return new Chart(canvas, {
    type: 'line',
    data: {datasets: [
      {label: 'Max risk', data: [], borderColor: '#38bdf8', backgroundColor: 'rgba(56,189,248,.08)', borderWidth: 2,
        pointRadius: 0, pointHitRadius: 8, spanGaps: false, tension: 0, fill: false},
      {label: 'Average risk', data: [], borderColor: '#c4b5fd', borderWidth: 1.2, borderDash: [4, 3], pointRadius: 0,
        pointHitRadius: 0, spanGaps: false, tension: 0},
      {label: 'Firewall events', type: 'scatter', data: [], pointStyle: 'triangle', pointRadius: 7, pointHoverRadius: 9,
        pointBackgroundColor: ctx => RC_MARK[ctx.raw && ctx.raw.m && ctx.raw.m.kind] || '#ef4444',
        pointBorderColor: '#0d1727', pointBorderWidth: 1},
    ]},
    options: {
      responsive: true, maintainAspectRatio: false, animation: false, parsing: false, normalized: true,
      interaction: {mode: 'nearest', axis: 'x', intersect: false},
      plugins: {
        legend: {display: false},
        tooltip: {
          filter: item => item.datasetIndex !== 1,
          callbacks: {
            title: items => {
              const it = items[0]; if (!it) return '';
              if (it.datasetIndex === 2) return rcTime(it.raw.x, true);
              const ts = APP.ts; return ts ? `${rcTime(it.raw.x)} – ${rcTime(it.raw.x + ts.step)}` : '';
            },
            label: it => {
              if (it.datasetIndex === 2) {
                const m = it.raw.m, what = m.kind === 'block' ? 'BLOCK' : m.kind === 'expire' ? 'EXPIRED' : 'UNBLOCKED';
                return `${what} ${m.ip || ''} · ${m.attack_type || '—'}${m.kind === 'block' ? ' · ' + rcDuration(m) : ''}`;
              }
              const i = it.raw.i, ts = APP.ts;
              return [`Max risk ${ts.max[i] ?? '—'} · avg ${ts.avg[i] ?? '—'}`,
                `${ts.count[i]} detection(s)${ts.top[i] ? ' · top ' + ts.top[i] : ''}`];
            },
            afterLabel: it => (it.datasetIndex === 2 && it.raw.m.reason ? it.raw.m.reason : ''),
          },
        },
      },
      scales: {
        x: {type: 'linear', ticks: {color: '#8fa2ba', font: {size: 10}, maxTicksLimit: 8, callback: v => rcTime(v)}, grid},
        y: {min: 0, max: 100, ticks: {color: '#8fa2ba', font: {size: 10}, stepSize: 25}, grid},
      },
      onClick: (evt, els) => {
        const ts = APP.ts; if (!ts || !els.length) return;
        const raw = els[0].element && els[0].element.$context ? els[0].element.$context.raw : null;
        const t = raw ? raw.x : null; if (t === null) return;
        const start = els[0].datasetIndex === 2 ? Math.floor(t / ts.step) * ts.step : t;
        filterIncidentsWindow(start, start + ts.step);
      },
    },
    plugins: [rcBandsPlugin],
  });
}
function filterIncidentsWindow(from, to) {
  INC.status = 'all'; INC.sev = ''; INC.since = from; INC.until = to;
  syncIncidentControls(); navigate('incidents');
}

function rcCreate2() {
  if (typeof Chart === 'undefined') return null;
  const grid = {color: 'rgba(29,48,72,.45)'};
  return new Chart(document.getElementById('risk-chart-types'), {
    type: 'bar', data: {labels: [], datasets: []},
    options: {responsive: true, maintainAspectRatio: false, animation: false,
      plugins: {legend: {labels: {color: '#cdd9e8', font: {size: 10}, boxWidth: 10}}},
      scales: {x: {stacked: true, ticks: {color: '#8fa2ba', font: {size: 10}, maxTicksLimit: 10, autoSkip: true}, grid: {display: false}},
        y: {stacked: true, beginAtZero: true, ticks: {color: '#8fa2ba', font: {size: 10}, precision: 0}, grid}}},
  });
}

function renderRiskTimeseries() {
  const ts = APP.ts, overlay = document.getElementById('rc-overlay');
  if (!ts) { overlay.textContent = 'Loading…'; overlay.classList.remove('hidden'); return; }
  const sig = JSON.stringify(ts);
  if (sig !== RC.sig) {
    RC.sig = sig;
    if (!RC.chart) RC.chart = rcCreate();
    const c = RC.chart;
    const pts = [], avg = [];
    for (let i = 0; i < ts.n; i++) {
      const x = ts.t0 + i * ts.step;
      pts.push({x, y: ts.max[i], i});
      avg.push({x, y: ts.avg[i], i});
    }
    const marks = ts.markers.map(m => {
      const i = Math.floor((m.t - ts.t0) / ts.step);
      const y = i >= 0 && i < ts.n && ts.max[i] !== null ? Math.min(97, ts.max[i] + 3) : 97;
      return {x: m.t, y, m};
    });
    if (c) {
      c.$thresholds = ts.thresholds;
      c.data.datasets[0].data = pts; c.data.datasets[1].data = avg; c.data.datasets[2].data = marks;
      c.options.scales.x.min = ts.t0; c.options.scales.x.max = ts.t0 + ts.n * ts.step;
      c.update('none');
    }
    const s = ts.summary, empty = !s.detections && !ts.markers.length;
    overlay.textContent = 'No detections in this range';
    overlay.classList.toggle('hidden', !empty);
    const label = {'15m': 'last 15 minutes', '1h': 'last hour', '24h': 'last 24 hours'}[ts.range];
    document.getElementById('rc-stats').innerHTML = empty ? '' :
      `<span>Peak <b>${s.peak ?? '—'}</b>${s.peak_t ? ' at ' + rcTime(s.peak_t) : ''}</span><span><b>${s.detections}</b> detections</span>` +
      `<span>Top <b>${esc(s.top_attack || '—')}</b></span><span><b>${s.blocks}</b> block(s)</span>`;
    document.getElementById('rc-summary').textContent = empty ? `No detections in the ${label}.` :
      `Risk in the ${label}: peak ${s.peak} at ${rcTime(s.peak_t)}, ${s.detections} detections, most frequent attack ${s.top_attack || 'none'}, ${s.blocks} firewall block(s). Bands: medium from ${ts.thresholds.medium}, high from ${ts.thresholds.high}, critical from ${ts.thresholds.critical}.`;
    document.getElementById('rc-legend').innerHTML =
      `<span><i class="sw" style="background:#38bdf8"></i>Max risk</span><span><i class="sw dash"></i>Average risk</span>` +
      `<span><i class="tri" style="border-bottom-color:#ef4444"></i>Block</span><span><i class="tri" style="border-bottom-color:#94a3b8"></i>Unblock / expiry</span>` +
      RC_BANDS.map(([n, col], i) => `<span><i class="sw band" style="background:${rcHex(col, .35)}"></i>${n} ${['< ' + ts.thresholds.medium, ts.thresholds.medium + '–' + ts.thresholds.high, ts.thresholds.high + '–' + ts.thresholds.critical, '≥ ' + ts.thresholds.critical][i]}</span>`).join('');
  }
  renderRiskSecond();
}

function renderRiskSecond() {
  const ts = APP.ts; if (!ts) return;
  const sum = APP.incSummary;
  const sig2 = RC.mode2 + (RC.mode2 === 'types' ? RC.sig : JSON.stringify(sum));
  if (sig2 === RC.sig2) return;
  RC.sig2 = sig2;
  if (!RC.chart2) RC.chart2 = rcCreate2();
  const c = RC.chart2; if (!c) return;
  if (RC.mode2 === 'types') {
    document.getElementById('rc2-sub').textContent = 'Detections per bucket, stacked by attack type';
    const labelsKey = ts.t0 + ':' + ts.step + ':' + ts.n;
    if (RC.labelsKey !== labelsKey) {
      RC.labelsKey = labelsKey;
      c.data.labels = Array.from({length: ts.n}, (_, i) => rcTime(ts.t0 + i * ts.step));
    }
    const entries = Object.entries(ts.by_type), names = entries.map(e => e[0]).join('|');
    if (RC.typeNames === names && c.data.datasets.length === entries.length) {
      entries.forEach(([, data], i) => { c.data.datasets[i].data = data; });  // in place: no element rebuild
    } else {
      RC.typeNames = names;
      c.data.datasets = entries.map(([name, data], i) => ({label: name, data, backgroundColor: RC_TYPE_COLORS[i % RC_TYPE_COLORS.length], stack: 's'}));
    }
  } else {
    RC.typeNames = ''; RC.labelsKey = '';
    document.getElementById('rc2-sub').textContent = 'Incidents by severity: active now vs. last 24 h';
    const s = sum || {active: {}, last_24h: {}};
    c.data.labels = SEVS;
    c.data.datasets = [
      {label: 'Active now', data: SEVS.map(k => s.active[k] || 0), backgroundColor: SEVS.map(k => SEV_COLOR[k]), stack: 'a'},
      {label: 'Last 24 h', data: SEVS.map(k => s.last_24h[k] || 0), backgroundColor: SEVS.map(k => SEV_COLOR[k] + '66'), stack: 'b'}];
  }
  c.update('none');
}

/* the risk view's own table: newest 100 events only (the other views' tables are not rebuilt here) */
function renderRiskHistory() {
  const rows = (APP.risk || []).slice(0, 100).map(x => `<tr><td>${tm(x.timestamp)}</td><td class="mono">${esc(x.source_ip)}</td><td class="mono">${esc(x.destination_ip)}</td><td>${esc(x.attack_type || '—')}</td><td>${risk(x.risk_score)}</td><td>${badge(x.risk_level || 'UNKNOWN')}</td></tr>`);
  document.getElementById('risk-history-table').innerHTML = table(['TIME', 'SOURCE', 'DESTINATION', 'ATTACK', 'RISK', 'LEVEL'], rows, 'No risk data available');
}

function setRiskRange(range) {
  if (range === RC.range) return;
  RC.range = range; APP.ts = null; RC.sig = ''; RC.sig2 = '';
  document.querySelectorAll('#rc-ranges button').forEach(b => { const on = b.dataset.range === range; b.classList.toggle('on', on); b.setAttribute('aria-pressed', String(on)); });
  renderRiskTimeseries(); refreshAll();
}
function setRiskSecond(mode) {
  RC.mode2 = mode; RC.sig2 = '';
  document.querySelectorAll('#rc2-modes button').forEach(b => { const on = b.dataset.mode === mode; b.classList.toggle('on', on); b.setAttribute('aria-pressed', String(on)); });
  renderRiskSecond();
}
document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('rc-ranges').addEventListener('click', e => { const b = e.target.closest('button[data-range]'); if (b) setRiskRange(b.dataset.range); });
  document.getElementById('rc2-modes').addEventListener('click', e => { const b = e.target.closest('button[data-mode]'); if (b) setRiskSecond(b.dataset.mode); });
});
