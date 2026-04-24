// XSS Context Analyzer — popup.js
// Crafted by Chandan Kumar

document.addEventListener('DOMContentLoaded', async () => {

  // Tab switching
  document.querySelectorAll('.tab').forEach(t => {
    t.addEventListener('click', () => {
      document.querySelectorAll('.tab').forEach(x => x.classList.remove('active'));
      document.querySelectorAll('.pane').forEach(x => x.classList.remove('active'));
      t.classList.add('active');
      document.getElementById('pane-' + t.dataset.tab).classList.add('active');
    });
  });

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab) return;
  document.getElementById('urlbar').textContent = tab.url || '—';

  await load(tab);

  document.getElementById('btn-rescan').onclick = async () => {
    setStatus('Scanning…', 's-scan');
    try {
      const host = new URL(tab.url).hostname || 'local';
      await chrome.storage.local.remove('xss_' + host);
      await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        files: ['src/content/analyzer.js']
      });
    } catch(_) {}
    setTimeout(() => load(tab), 2000);
  };

  document.getElementById('btn-export').onclick = async () => {
    const host = new URL(tab.url).hostname || 'local';
    const r = await chrome.storage.local.get('xss_' + host);
    const d = r['xss_' + host];
    if (d) exportReport(d, tab.url);
    else alert('No data yet — click Rescan first.');
  };
});

// ── LOAD DATA ─────────────────────────────────────────────────────────────────
async function load(tab) {
  let host;
  try { host = new URL(tab.url).hostname || 'local'; } catch(_) { host = 'local'; }
  const r = await chrome.storage.local.get('xss_' + host);
  const d = r['xss_' + host];
  if (!d) { setStatus('Waiting…', 's-none'); setTimeout(() => load(tab), 1500); return; }
  setStatus('Done ✓', 's-done');
  renderReflections(d.reflections || []);
  renderInputs(d.inputFields || []);
  renderParams(d.urlParams || []);
}

// ── HELPERS ───────────────────────────────────────────────────────────────────
function e(s) {
  return String(s || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}
function setStatus(t, c) {
  const el = document.getElementById('status');
  el.textContent = t; el.className = 'status ' + c;
}
function setBadge(id, n, cls) {
  const el = document.getElementById(id);
  el.textContent = n; el.className = 'badge ' + cls;
}

// ── REFLECTIONS TAB ───────────────────────────────────────────────────────────
function renderReflections(refs) {
  const pane  = document.getElementById('pane-reflections');
  const crit  = refs.filter(r => r.tagInfo?.risk === 'CRITICAL').length;
  const high  = refs.filter(r => r.tagInfo?.risk === 'HIGH').length;

  setBadge('tb0', refs.length,
    crit > 0 ? 'bc' : high > 0 ? 'bh' : refs.length > 0 ? 'bh' : 'bo');

  if (refs.length === 0) {
    pane.innerHTML = `
<div class="empty">
  <div class="empty-icon">✅</div>
  <div>No reflections found on this page</div>
  <div class="empty-sub">
    Try submitting a form or adding a value in the URL like:<br>
    <code style="color:#ff6b35">?search=testxss123</code><br>
    then click Rescan to detect where it reflects.
  </div>
</div>`;
    return;
  }

  // Sort: CRITICAL > HIGH > MEDIUM > LOW
  const order = { CRITICAL:0, HIGH:1, MEDIUM:2, LOW:3, UNKNOWN:4 };
  const sorted = [...refs].sort((a,b) =>
    (order[a.tagInfo?.risk]??9) - (order[b.tagInfo?.risk]??9));

  pane.innerHTML = sorted.map(ref => {
    const ti   = ref.tagInfo || {};
    const ctx  = ref.context || {};
    const risk = ti.risk || 'UNKNOWN';

    // Build context display
    const ctxHtml = `
<div class="ctx-label">HTML context around reflection <span>↓</span></div>
<div class="ctx-block">
  ${ctx.before ? `<div class="ctx-before">${e(ctx.before)}</div>` : ''}
  <div class="ctx-arrow">→ &lt;${e(ref.tag)}&gt; ← reflected here</div>
  <div class="ctx-match">${e(ctx.match || ref.value)}</div>
  ${ctx.after ? `<div class="ctx-after">${e(ctx.after)}</div>` : ''}
</div>`;

    // Build attribute list
    const attrHtml = ti.attributes?.length > 0
      ? `<div class="attr-list">${ti.attributes.map(a =>
          `<span class="attr-pill">${e(a)}</span>`).join('')}</div>`
      : '<span style="font-size:10px;color:#444">none specific</span>';

    return `
<div class="rcard">
  <div class="rcard-head">
    <span class="risk-pill ${risk}">${risk}</span>
    <span class="rcard-tag">&lt;${e(ref.tag)}&gt;</span>
    <span class="rcard-title">${e(ti.context || 'Reflection')} — ${e(ref.location)}</span>
  </div>
  <div class="rcard-body">

    <!-- Param + value info -->
    <div class="pv-row">
      <div class="pv-item">
        <div class="pv-label">Parameter</div>
        <div class="pv-val orange">${e(ref.param)}</div>
      </div>
      <div class="pv-item">
        <div class="pv-label">Reflected Value</div>
        <div class="pv-val">${e(ref.value)}</div>
      </div>
      <div class="pv-item">
        <div class="pv-label">Source</div>
        <div class="pv-val green">${e(ref.source)}</div>
      </div>
    </div>

    <!-- Location in DOM -->
    <div class="loc-row">📍 DOM Path: ${e(ref.fullPath || ref.tag)}
      ${ref.attribute ? ` → attribute: <span style="color:#ffd54f">${e(ref.attribute)}</span>` : ''}
    </div>

    <!-- Context block (4 lines before / match / 4 lines after) -->
    ${ctxHtml}

    <!-- Tag risk info -->
    <div class="tag-info">
      <div class="ti-row">
        <div class="ti-icon">⚠</div>
        <div class="ti-text orange">${e(ti.reason || '')}</div>
      </div>
      ${ti.note ? `<div class="ti-row">
        <div class="ti-icon">💡</div>
        <div class="ti-text blue">${e(ti.note)}</div>
      </div>` : ''}
      ${ti.canExploit ? `<div class="ti-row">
        <div class="ti-icon">🔴</div>
        <div class="ti-text red">This tag CAN lead to XSS exploitation in this context</div>
      </div>` : `<div class="ti-row">
        <div class="ti-icon">🟡</div>
        <div class="ti-text">Risk depends on insertion method (innerHTML vs textContent)</div>
      </div>`}
      <div class="ti-row">
        <div class="ti-icon">🛡</div>
        <div class="ti-text green">${e(ti.defense || '')}</div>
      </div>
      ${ti.attributes?.length > 0 ? `<div class="ti-row">
        <div class="ti-icon">🏷</div>
        <div class="ti-text" style="flex:1">Risky attributes on this tag: ${attrHtml}</div>
      </div>` : ''}
    </div>

  </div>
</div>`;
  }).join('');
}

// ── INPUTS TAB ────────────────────────────────────────────────────────────────
function renderInputs(fields) {
  const pane = document.getElementById('pane-inputs');
  setBadge('tb1', fields.length, fields.length > 0 ? 'bh' : 'bo');

  if (fields.length === 0) {
    pane.innerHTML = `<div class="empty"><div class="empty-icon">📝</div>No input fields found on this page</div>`;
    return;
  }

  pane.innerHTML = fields.map(f => `
<div class="icard">
  <div class="icard-head">
    <span class="icard-tag">&lt;${e(f.tag.toLowerCase())}&gt;</span>
    <span class="icard-name">${e(f.name)}</span>
    <span class="icard-type">${e(f.type)}</span>
  </div>
  <div class="icard-body">
    ${f.placeholder ? `placeholder: "${e(f.placeholder)}"<br>` : ''}
    form action: <span style="color:#5c6bc0;font-family:monospace">${e(f.formAction)}</span>
    <div class="icard-path">DOM: ${e(f.path)}</div>
  </div>
</div>`).join('');
}

// ── URL PARAMS TAB ────────────────────────────────────────────────────────────
function renderParams(params) {
  const pane = document.getElementById('pane-params');
  setBadge('tb2', params.length, params.length > 0 ? 'bh' : 'bo');

  if (params.length === 0) {
    pane.innerHTML = `
<div class="empty">
  <div class="empty-icon">🔗</div>
  <div>No URL parameters found</div>
  <div class="empty-sub">
    Add a test value to your URL like:<br>
    <code style="color:#ff6b35">?name=testvalue&id=123</code><br>
    then Rescan to see them here.
  </div>
</div>`;
    return;
  }

  pane.innerHTML = params.map(p => `
<div class="param-row">
  <div class="param-key">${e(p.key)}</div>
  <div class="param-val">${e(p.value)}</div>
  <div class="param-src">${e(p.source)}</div>
</div>`).join('');
}

// ── EXPORT REPORT ─────────────────────────────────────────────────────────────
function exportReport(d, url) {
  const refs   = d.reflections || [];
  const inputs = d.inputFields || [];
  const params = d.urlParams   || [];
  const order  = { CRITICAL:0, HIGH:1, MEDIUM:2, LOW:3, UNKNOWN:4 };
  const sorted = [...refs].sort((a,b) => (order[a.tagInfo?.risk]??9) - (order[b.tagInfo?.risk]??9));

  const html = `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<title>XSS Context Report — ${e(url)}</title>
<style>
body{font-family:Arial,sans-serif;max-width:1000px;margin:40px auto;padding:0 24px;color:#222;line-height:1.6;background:#fafafa}
h1{color:#e65100}h2{color:#333;border-bottom:2px solid #eee;padding-bottom:6px;margin-top:32px}
table{width:100%;border-collapse:collapse;font-size:13px;margin:12px 0}
th,td{padding:9px 12px;border:1px solid #ddd;text-align:left}th{background:#f5f5f5;font-weight:700}
.CRITICAL{color:#c62828;font-weight:700}.HIGH{color:#e65100;font-weight:700}.MEDIUM{color:#f57f17;font-weight:700}.LOW{color:#2e7d32;font-weight:700}
.block{border-left:4px solid #ddd;padding:12px 16px;margin:10px 0;background:#fff;border-radius:0 6px 6px 0;border:1px solid #eee}
.block.CRITICAL{border-left-color:#c62828}.block.HIGH{border-left-color:#e65100}.block.MEDIUM{border-left-color:#f57f17}.block.LOW{border-left-color:#2e7d32}
code{background:#f0f0f0;padding:2px 6px;border-radius:3px;font-size:12px;word-break:break-all}
pre{background:#1a1a2e;color:#a5d6a7;padding:12px;border-radius:6px;font-size:11px;overflow-x:auto;line-height:1.7;margin:6px 0;white-space:pre-wrap;word-break:break-all}
.ctx-wrap{background:#0d0d20;border-radius:5px;padding:10px 14px;font-family:monospace;font-size:11px;line-height:1.8;margin:6px 0}
.ctx-before{color:#444}.ctx-match{color:#ffd54f;font-weight:bold;background:rgba(255,213,79,0.1);padding:1px 3px;border-radius:2px}.ctx-after{color:#444}
.pill{display:inline-block;font-size:10px;padding:2px 8px;border-radius:4px;font-weight:700;margin-right:4px}
footer{font-size:11px;color:#999;margin-top:48px;border-top:1px solid #eee;padding-top:12px}
</style></head><body>
<h1>🎯 XSS Context Analyzer — Report</h1>
<p><strong>Target:</strong> ${e(url)}<br>
<strong>Date:</strong> ${new Date().toLocaleString()}<br>
<strong>Reflections Found:</strong> ${refs.length}<br>
<strong>Crafted by:</strong> Chandan Kumar</p>

<h2>Summary</h2>
<table>
<tr><th>Risk Level</th><th>Count</th></tr>
<tr><td class="CRITICAL">Critical</td><td>${refs.filter(r=>r.tagInfo?.risk==='CRITICAL').length}</td></tr>
<tr><td class="HIGH">High</td><td>${refs.filter(r=>r.tagInfo?.risk==='HIGH').length}</td></tr>
<tr><td class="MEDIUM">Medium</td><td>${refs.filter(r=>r.tagInfo?.risk==='MEDIUM').length}</td></tr>
<tr><td class="LOW">Low</td><td>${refs.filter(r=>r.tagInfo?.risk==='LOW').length}</td></tr>
<tr><td>Input Fields on Page</td><td>${inputs.length}</td></tr>
<tr><td>URL Parameters Tested</td><td>${params.length}</td></tr>
</table>

${sorted.length > 0 ? `<h2>Reflection Details (${sorted.length})</h2>
${sorted.map((ref,i) => {
  const ti  = ref.tagInfo || {};
  const ctx = ref.context || {};
  return `<div class="block ${ti.risk||''}">
<p><strong>#${i+1} [<span class="${ti.risk}">${ti.risk}</span>] &lt;${e(ref.tag)}&gt; — ${e(ti.context||'Reflection')}</strong></p>
<p><strong>Parameter:</strong> <code>${e(ref.param)}</code> &nbsp;|&nbsp; <strong>Value:</strong> <code>${e(ref.value)}</code> &nbsp;|&nbsp; <strong>Source:</strong> ${e(ref.source)}</p>
<p><strong>Location:</strong> ${e(ref.location)} &nbsp;|&nbsp; <strong>DOM Path:</strong> <code>${e(ref.fullPath||ref.tag)}</code></p>
${ref.attribute ? `<p><strong>Reflected in attribute:</strong> <code>${e(ref.attribute)}</code></p>` : ''}
<p><strong>HTML Context (4 lines before / match / 4 lines after):</strong></p>
<div class="ctx-wrap">
  <div class="ctx-before">${e(ctx.before||'')}</div>
  <div class="ctx-match">${e(ctx.match||ref.value)}</div>
  <div class="ctx-after">${e(ctx.after||'')}</div>
</div>
<p><strong>Why risky:</strong> ${e(ti.reason||'')}</p>
<p><strong>Exploitation note:</strong> ${e(ti.note||'')}</p>
<p><strong>Can exploit directly:</strong> ${ti.canExploit ? '✅ Yes' : '⚠ Depends on insertion method'}</p>
<p><strong>Defense:</strong> ${e(ti.defense||'')}</p>
${ti.attributes?.length > 0 ? `<p><strong>Risky attributes:</strong> ${ti.attributes.map(a=>`<code>${e(a)}</code>`).join(' ')}</p>` : ''}
</div>`;
}).join('')}` : ''}

${inputs.length > 0 ? `<h2>Input Fields on Page (${inputs.length})</h2>
<table>
<tr><th>Tag</th><th>Name/ID</th><th>Type</th><th>Form Action</th></tr>
${inputs.map(f=>`<tr><td><code>&lt;${e(f.tag.toLowerCase())}&gt;</code></td><td>${e(f.name)}</td><td>${e(f.type)}</td><td><code>${e(f.formAction)}</code></td></tr>`).join('')}
</table>` : ''}

${params.length > 0 ? `<h2>URL Parameters Tested (${params.length})</h2>
<table>
<tr><th>Parameter</th><th>Value</th><th>Source</th></tr>
${params.map(p=>`<tr><td><code>${e(p.key)}</code></td><td><code>${e(p.value)}</code></td><td>${e(p.source)}</td></tr>`).join('')}
</table>` : ''}

<footer>
<strong>Crafted by Chandan Kumar</strong> — XSS Context Analyzer v1.0<br>
For authorized security testing of your own websites only.
</footer>
</body></html>`;

  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([html], { type:'text/html' }));
  a.download = 'xss-context-' + (d.host||'report') + '-' + new Date().toISOString().split('T')[0] + '.html';
  a.click();
}
