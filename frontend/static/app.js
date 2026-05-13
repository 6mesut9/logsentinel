'use strict';

const API = '';
let timelineChart = null;
let severityChart = null;

// ── Utility ─────────────────────────────────────────────────────────────────

async function apiFetch(path, opts = {}) {
  const res = await fetch(API + path, opts);
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return res.json();
}

function sev(s) {
  return `<span class="badge badge-${s}">${s}</span>`;
}

function fmt(iso) {
  if (!iso) return '—';
  return iso.slice(0, 19).replace('T', ' ');
}

// ── Stats ────────────────────────────────────────────────────────────────────

async function loadStats() {
  const s = await apiFetch('/api/stats');
  document.getElementById('s-total-logs').textContent = s.total_logs_ingested.toLocaleString();
  document.getElementById('s-active-alerts').textContent = s.active_alerts.toLocaleString();
  document.getElementById('s-critical').textContent = s.critical_alerts.toLocaleString();
  document.getElementById('s-24h').textContent = s.alerts_last_24h.toLocaleString();
  document.getElementById('s-ml').textContent = s.ml_alerts.toLocaleString();

  // Top Attackers table
  const tbody = document.querySelector('#tbl-attackers tbody');
  tbody.innerHTML = '';
  s.top_attackers.forEach((a, i) => {
    tbody.insertAdjacentHTML('beforeend',
      `<tr>
        <td style="color:var(--text-muted)">${i + 1}</td>
        <td class="ip-cell" style="font-family:monospace;color:var(--accent)">${a.ip}</td>
        <td><span style="color:var(--critical);font-weight:700">${a.count}</span></td>
      </tr>`
    );
  });
  if (!s.top_attackers.length) {
    tbody.insertAdjacentHTML('beforeend', '<tr><td colspan="3" style="color:var(--text-muted);text-align:center;padding:16px">No data</td></tr>');
  }

  // Rule distribution table
  const rtbody = document.querySelector('#tbl-rules tbody');
  rtbody.innerHTML = '';
  s.rule_distribution.forEach(r => {
    rtbody.insertAdjacentHTML('beforeend',
      `<tr>
        <td style="max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${r.rule}</td>
        <td><span style="color:var(--medium);font-weight:600">${r.count}</span></td>
      </tr>`
    );
  });

  // Severity doughnut
  const sevOrder = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
  const sevColors = ['#f85149', '#e3a14f', '#d29922', '#3fb950'];
  const sevCounts = sevOrder.map(k => s.severity_distribution[k] || 0);

  if (severityChart) {
    severityChart.data.datasets[0].data = sevCounts;
    severityChart.update();
  } else {
    const ctx = document.getElementById('chart-severity').getContext('2d');
    severityChart = new Chart(ctx, {
      type: 'doughnut',
      data: {
        labels: sevOrder,
        datasets: [{ data: sevCounts, backgroundColor: sevColors, borderColor: '#161b22', borderWidth: 3 }]
      },
      options: {
        responsive: true,
        plugins: {
          legend: { position: 'bottom', labels: { color: '#8b949e', font: { size: 11 } } }
        },
        cutout: '65%',
      }
    });
  }
}

// ── Timeline ─────────────────────────────────────────────────────────────────

async function loadTimeline() {
  const data = await apiFetch('/api/timeline?hours=24');
  const labels = data.timeline.map(b => b.timestamp.slice(11, 16));
  const critical = data.timeline.map(b => b.CRITICAL);
  const high     = data.timeline.map(b => b.HIGH);
  const medium   = data.timeline.map(b => b.MEDIUM);
  const low      = data.timeline.map(b => b.LOW);

  const commonLine = (color) => ({
    type: 'line', fill: true, tension: 0.3,
    borderWidth: 2, pointRadius: 3, pointHoverRadius: 5,
    borderColor: color,
    backgroundColor: color + '22',
  });

  if (timelineChart) {
    timelineChart.data.labels = labels;
    timelineChart.data.datasets[0].data = critical;
    timelineChart.data.datasets[1].data = high;
    timelineChart.data.datasets[2].data = medium;
    timelineChart.data.datasets[3].data = low;
    timelineChart.update();
  } else {
    const ctx = document.getElementById('chart-timeline').getContext('2d');
    timelineChart = new Chart(ctx, {
      data: {
        labels,
        datasets: [
          { ...commonLine('#f85149'), label: 'Critical', data: critical },
          { ...commonLine('#e3a14f'), label: 'High',     data: high },
          { ...commonLine('#d29922'), label: 'Medium',   data: medium },
          { ...commonLine('#3fb950'), label: 'Low',      data: low },
        ]
      },
      options: {
        responsive: true,
        interaction: { mode: 'index', intersect: false },
        scales: {
          x: { ticks: { color: '#8b949e', font: { size: 10 } }, grid: { color: '#21262d' } },
          y: { ticks: { color: '#8b949e', precision: 0 },       grid: { color: '#21262d' }, beginAtZero: true },
        },
        plugins: {
          legend: { labels: { color: '#8b949e', font: { size: 11 } } }
        }
      }
    });
  }
}

// ── Alerts ────────────────────────────────────────────────────────────────────

async function loadAlerts() {
  const severity = document.getElementById('filter-severity').value;
  const mlOnly   = document.getElementById('filter-ml').checked;

  let url = '/api/alerts?limit=100&dismissed=false';
  if (severity) url += `&severity=${severity}`;
  if (mlOnly)   url += `&is_ml=true`;

  const data = await apiFetch(url);
  const tbody = document.querySelector('#tbl-alerts tbody');
  const empty = document.getElementById('alerts-empty');
  tbody.innerHTML = '';

  if (!data.alerts.length) {
    empty.classList.remove('hidden');
    return;
  }
  empty.classList.add('hidden');

  data.alerts.forEach(a => {
    const mlBadge = a.is_ml_alert ? '<span class="badge badge-ml">ML</span>' : '';
    const mitre = a.mitre_technique
      ? `<a href="https://attack.mitre.org/techniques/${a.mitre_technique.replace('.','/')}/"
            class="mitre-tag" target="_blank" rel="noopener">${a.mitre_technique}</a>`
      : '<span class="mitre-tag">—</span>';

    tbody.insertAdjacentHTML('beforeend',
      `<tr data-id="${a.id}">
        <td>${sev(a.severity)}</td>
        <td class="ip-cell" style="font-family:monospace;color:var(--accent)">${a.source_ip || 'N/A'}</td>
        <td class="rule-name" title="${a.description}">${a.rule_name}${mlBadge}</td>
        <td>${mitre}</td>
        <td>${fmt(a.created_at)}</td>
        <td>
          <button class="btn btn-sm btn-dismiss" onclick="dismissAlert(${a.id})">Dismiss</button>
          <button class="btn btn-sm btn-escalate" onclick="escalateAlert(${a.id})" style="margin-left:4px">Escalate</button>
        </td>
      </tr>`
    );
  });
}

async function dismissAlert(id) {
  await apiFetch(`/api/alerts/${id}`, { method: 'DELETE' });
  refresh();
}

async function escalateAlert(id) {
  await apiFetch(`/api/alerts/${id}/escalate`, { method: 'POST' });
  refresh();
}

// ── Upload Modal ──────────────────────────────────────────────────────────────

const overlay = document.getElementById('modal-overlay');
document.getElementById('btn-upload').addEventListener('click', () => overlay.classList.remove('hidden'));
document.getElementById('modal-close').addEventListener('click', () => overlay.classList.add('hidden'));
overlay.addEventListener('click', e => { if (e.target === overlay) overlay.classList.add('hidden'); });

const dropZone  = document.getElementById('drop-zone');
const fileInput = document.getElementById('file-input');
const resultBox = document.getElementById('upload-result');

dropZone.addEventListener('dragover', e => { e.preventDefault(); dropZone.classList.add('active'); });
dropZone.addEventListener('dragleave', () => dropZone.classList.remove('active'));
dropZone.addEventListener('drop', e => {
  e.preventDefault();
  dropZone.classList.remove('active');
  const file = e.dataTransfer.files[0];
  if (file) uploadFile(file);
});
fileInput.addEventListener('change', () => {
  if (fileInput.files[0]) uploadFile(fileInput.files[0]);
});

async function uploadFile(file) {
  resultBox.className = 'upload-result';
  resultBox.classList.remove('hidden');
  resultBox.innerHTML = '<div style="color:var(--text-muted)">Uploading and analyzing…</div>';

  const fd = new FormData();
  fd.append('file', file);

  try {
    const r = await fetch('/api/ingest', { method: 'POST', body: fd });
    const data = await r.json();

    if (!r.ok) {
      resultBox.classList.add('error');
      resultBox.innerHTML = `<strong>Error:</strong> ${data.detail || r.statusText}`;
      return;
    }

    resultBox.classList.add('success');
    resultBox.innerHTML = `
      <div class="result-row"><span class="result-key">Lines processed</span><span class="result-val">${data.lines_total.toLocaleString()}</span></div>
      <div class="result-row"><span class="result-key">Parsed</span><span class="result-val">${data.lines_parsed.toLocaleString()}</span></div>
      <div class="result-row"><span class="result-key" style="color:var(--high)">Rule alerts</span><span class="result-val" style="color:var(--high)">${data.rule_alerts}</span></div>
      <div class="result-row"><span class="result-key" style="color:var(--ml)">ML anomalies</span><span class="result-val" style="color:var(--ml)">${data.ml_anomalies}</span></div>
    `;
    setTimeout(refresh, 800);
  } catch (err) {
    resultBox.classList.add('error');
    resultBox.innerHTML = `<strong>Network error:</strong> ${err.message}`;
  }
}

// ── Filters ───────────────────────────────────────────────────────────────────

document.getElementById('filter-severity').addEventListener('change', loadAlerts);
document.getElementById('filter-ml').addEventListener('change', loadAlerts);

// ── Refresh ───────────────────────────────────────────────────────────────────

async function refresh() {
  const status = document.getElementById('refresh-status');
  try {
    await Promise.all([loadStats(), loadTimeline(), loadAlerts()]);
    status.textContent = 'Live';
    status.classList.remove('stale');
  } catch (e) {
    status.textContent = 'Offline';
    status.classList.add('stale');
    console.error('Refresh failed', e);
  }
}

refresh();
setInterval(refresh, 30_000);
