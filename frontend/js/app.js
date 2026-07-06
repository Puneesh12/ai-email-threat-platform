// ─────────────────────────────────────────────────────────────
//  EmailShield AI — Frontend Application
//  Talks to FastAPI backend at /api/v1
// ─────────────────────────────────────────────────────────────

const API = '/api/v1';

// ── State ──────────────────────────────────────────────────
const state = {
  queue: [],       // list of analysis results
  active: null,    // currently displayed result
  counts: { total: 0, threats: 0, authfail: 0, flags: 0 }
};

// ── DOM refs ───────────────────────────────────────────────
const $ = id => document.getElementById(id);

// ── Engine health check ────────────────────────────────────
async function checkHealth() {
  const dot   = document.querySelector('.engine-dot');
  const label = $('engineStatus');
  try {
    const res = await fetch(`${API}/health`);
    if (res.ok) {
      dot.className = 'engine-dot online';
      label.textContent = 'engine online';
    } else {
      throw new Error();
    }
  } catch {
    dot.className = 'engine-dot error';
    label.textContent = 'engine offline';
  }
}

// ── Navigation ─────────────────────────────────────────────
function navigate(page) {
  document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));

  const pageEl = $(`page-${page}`);
  if (pageEl) pageEl.classList.add('active');

  const navEl = document.querySelector(`[data-page="${page}"]`);
  if (navEl) navEl.classList.add('active');

  const titles = {
    dashboard: 'threat_investigation_dashboard',
    analyze:   'analyze_email',
    ioc:       'ioc_lookup',
    campaigns: 'campaign_tracking',
    reports:   'investigation_reports'
  };
  $('pageTitle').textContent = titles[page] || page;
}

document.querySelectorAll('.nav-item').forEach(item => {
  item.addEventListener('click', () => navigate(item.dataset.page));
});

// ── File upload handling ───────────────────────────────────
function setupUpload(zoneId, inputId, btnId) {
  const zone  = $(zoneId);
  const input = $(inputId);
  const btn   = $(btnId);
  if (!zone || !input || !btn) return;

  btn.addEventListener('click', () => input.click());
  zone.addEventListener('click', e => { if (e.target !== btn) input.click(); });

  // Drag and drop
  zone.addEventListener('dragover', e => {
    e.preventDefault();
    zone.classList.add('drag-over');
  });
  zone.addEventListener('dragleave', () => zone.classList.remove('drag-over'));
  zone.addEventListener('drop', e => {
    e.preventDefault();
    zone.classList.remove('drag-over');
    const file = e.dataTransfer.files[0];
    if (file) handleFile(file);
  });

  input.addEventListener('change', () => {
    if (input.files[0]) handleFile(input.files[0]);
  });
}

setupUpload('uploadZone', 'fileInput', 'uploadBtn');
setupUpload('uploadZone2', 'fileInput2', 'uploadBtn2');

// ── File → API ─────────────────────────────────────────────
async function handleFile(file) {
  if (!file.name.endsWith('.eml')) {
    showError('Only .eml files are supported.');
    return;
  }

  // Show progress
  const progress = $('uploadProgress');
  const fill     = $('progressFill');
  const label    = $('progressLabel');

  progress.classList.remove('hidden');
  fill.style.width = '20%';
  label.textContent = 'Reading file...';

  // Animate progress (fake — real progress needs streaming)
  const steps = [
    [40,  'Parsing headers...'],
    [60,  'Extracting Received chain...'],
    [80,  'Running flag detection...'],
    [95,  'Building analysis result...'],
  ];

  let i = 0;
  const tick = setInterval(() => {
    if (i < steps.length) {
      fill.style.width = steps[i][0] + '%';
      label.textContent = steps[i][1];
      i++;
    }
  }, 350);

  try {
    const formData = new FormData();
    formData.append('file', file);

    const res = await fetch(`${API}/analyze`, {
      method: 'POST',
      body: formData
    });

    clearInterval(tick);

    if (!res.ok) {
      const err = await res.json();
      throw new Error(err.detail || 'Analysis failed');
    }

    const result = await res.json();

    fill.style.width = '100%';
    label.textContent = 'Analysis complete.';

    setTimeout(() => {
      progress.classList.add('hidden');
      fill.style.width = '0%';
    }, 1200);

    // Store + display
    result._timestamp = new Date().toLocaleTimeString();
    state.queue.unshift(result);
    state.active = result;

    updateMetrics(result);
    renderQueue();
    renderResults(result);

    // If on analyze page, switch to dashboard to see results
    navigate('dashboard');

  } catch (err) {
    clearInterval(tick);
    progress.classList.add('hidden');
    fill.style.width = '0%';
    showError(err.message);
  }
}

// ── Update metric counters ─────────────────────────────────
function updateMetrics(result) {
  state.counts.total++;

  const isThreat = result.flags.some(f =>
    ['from_return_path_mismatch','reply_to_hijack','spf_fail','dmarc_fail'].includes(f)
  );
  if (isThreat) state.counts.threats++;

  const hasAuthFail = result.flags.some(f =>
    ['spf_fail','dkim_fail_or_missing','dmarc_fail'].includes(f)
  );
  if (hasAuthFail) state.counts.authfail++;

  state.counts.flags += result.flags.length;

  $('m-total').textContent   = state.counts.total;
  $('m-threats').textContent = state.counts.threats;
  $('m-authfail').textContent = state.counts.authfail;
  $('m-flags').textContent   = state.counts.flags;
}

// ── Render queue list ──────────────────────────────────────
function renderQueue() {
  const queueEl = $('queue');
  queueEl.innerHTML = '';

  state.queue.forEach((result, idx) => {
    const flags = result.flags;
    const isPhishing = flags.some(f => ['from_return_path_mismatch','spf_fail','dmarc_fail'].includes(f));
    const isBEC      = flags.includes('reply_to_hijack');

    const tag      = isPhishing ? 'tag-phishing' : isBEC ? 'tag-bec' : 'tag-clean';
    const tagLabel = isPhishing ? 'Phishing' : isBEC ? 'BEC Risk' : 'Clean';
    const sevClass = isPhishing || isBEC ? 'sev-high' : flags.length > 0 ? 'sev-med' : 'sev-low';

    const from    = result.headers.from_header || 'Unknown sender';
    const subject = result.headers.subject || '(no subject)';

    const item = document.createElement('div');
    item.className = `queue-item${idx === 0 ? ' active-item' : ''}`;
    item.innerHTML = `
      <div class="sev-dot ${sevClass}"></div>
      <div>
        <div class="q-sender">${escHtml(from)}</div>
        <div class="q-subject">${escHtml(subject)}</div>
      </div>
      <span class="q-tag ${tag}">${tagLabel}</span>
      <span class="q-time">${result._timestamp}</span>
    `;
    item.addEventListener('click', () => {
      document.querySelectorAll('.queue-item').forEach(i => i.classList.remove('active-item'));
      item.classList.add('active-item');
      renderResults(result);
    });
    queueEl.appendChild(item);
  });
}

// ── Render full results panel ──────────────────────────────
function renderResults(result) {
  const panel = $('resultsPanel');
  const h = result.headers;
  const flags = result.flags;

  // Determine verdict
  const isPhishing = flags.some(f => ['from_return_path_mismatch','spf_fail','dmarc_fail'].includes(f));
  const isBEC      = flags.includes('reply_to_hijack');
  const verdictClass = isPhishing ? 'phishing' : isBEC ? 'bec' : 'clean';
  const verdictText  = isPhishing ? 'PHISHING' : isBEC ? 'BEC RISK' : 'CLEAN';
  const score        = isPhishing ? Math.floor(70 + flags.length * 4) : isBEC ? 65 : 12;
  const clampedScore = Math.min(score, 98);

  // Auth results
  const authRaw = (h.authentication_results || '').toLowerCase();
  const spf  = authRaw.includes('spf=pass') ? 'pass' : authRaw.includes('spf=fail') ? 'fail' : 'none';
  const dkim = authRaw.includes('dkim=pass') ? 'pass' : authRaw.includes('dkim=fail') ? 'fail' : 'none';
  const dmarc= authRaw.includes('dmarc=pass')? 'pass' : authRaw.includes('dmarc=fail')? 'fail' : 'none';

  const spfLabel  = spf  === 'pass' ? 'PASS' : spf  === 'fail' ? 'FAIL' : 'NONE';
  const dkimLabel = dkim === 'pass' ? 'PASS' : dkim === 'fail' ? 'FAIL' : 'NONE';
  const dmarcLabel= dmarc=== 'pass' ? 'PASS' : dmarc=== 'fail' ? 'FAIL' : 'NONE';

  // Flag definitions
  const FLAG_META = {
    from_return_path_mismatch:  { sev: 'high', label: 'FROM / RETURN-PATH MISMATCH', desc: 'Visible sender domain differs from envelope sender — spoofing indicator.' },
    reply_to_hijack:            { sev: 'high', label: 'REPLY-TO HIJACK', desc: 'Replies will be redirected to a different address — classic BEC pattern.' },
    spf_fail:                   { sev: 'high', label: 'SPF FAIL', desc: 'Sending IP is not authorized to send on behalf of this domain.' },
    dmarc_fail:                 { sev: 'high', label: 'DMARC FAIL', desc: 'Email failed DMARC policy — domain owner did not authorize this send.' },
    dkim_fail_or_missing:       { sev: 'med',  label: 'DKIM MISSING / FAIL', desc: 'No valid DKIM signature — message integrity cannot be verified.' },
    x_originating_ip_mismatch:  { sev: 'med',  label: 'X-ORIGINATING-IP MISMATCH', desc: 'Declared originating IP differs from actual first-hop IP in Received chain.' },
    no_received_headers:        { sev: 'med',  label: 'NO RECEIVED HEADERS', desc: 'Email has no Received headers — may have been hand-crafted.' },
    missing_message_id:         { sev: 'med',  label: 'MISSING MESSAGE-ID', desc: 'Legitimate MTAs always add a Message-ID. Absence suggests direct injection.' },
  };

  // Received chain
  const chainHTML = h.received_chain.length === 0
    ? '<div class="hop-host" style="color:var(--red)">No Received headers found</div>'
    : h.received_chain.map((hop, i) => `
        <div class="hop">
          <div class="hop-num">HOP ${i + 1}</div>
          <div>
            <div class="hop-ip">
              ${escHtml(hop.from_ip || 'unknown')}
              ${i === 0 ? '<span class="hop-origin-badge">⚠ ORIGIN</span>' : ''}
            </div>
            <div class="hop-host">${escHtml(hop.from_host || '')} → ${escHtml(hop.by_host || '')}</div>
            ${hop.timestamp ? `<div class="hop-host" style="margin-top:2px;font-size:10px">${escHtml(hop.timestamp)}</div>` : ''}
          </div>
        </div>
        ${i < h.received_chain.length - 1 ? '<div class="hop-arrow">↓</div>' : ''}
      `).join('');

  // Flags HTML
  const flagsHTML = flags.length === 0
    ? '<div style="font-size:12px;color:var(--green);font-family:var(--mono)">No flags detected</div>'
    : flags.map(f => {
        const meta = FLAG_META[f] || { sev: 'med', label: f.toUpperCase().replace(/_/g, ' '), desc: '' };
        return `
          <div class="flag-item severity-${meta.sev}">
            <div class="flag-name">${meta.label}</div>
            ${meta.desc ? `<div class="flag-desc">${meta.desc}</div>` : ''}
          </div>`;
      }).join('');

  panel.innerHTML = `
    <div class="results-loaded">

      <!-- Verdict -->
      <div class="card verdict-box">
        <div class="verdict-stamp ${verdictClass}">${verdictText}</div>
        <div class="verdict-score-label">Threat confidence</div>
        <div class="verdict-score" style="color:var(--${verdictClass === 'clean' ? 'green' : verdictClass === 'bec' ? 'amber' : 'red'})">${clampedScore}%</div>
        <div class="verdict-mitre">${isPhishing ? 'T1566.001 · Spearphishing Attachment' : isBEC ? 'T1534 · Internal Spearphishing' : 'No MITRE techniques mapped'}</div>
      </div>

      <!-- Header fields -->
      <div class="card">
        <div class="card-title"><i class="ti ti-mail"></i> Email Headers</div>
        <div class="header-table">
          ${headerRow('From', h.from_header, flags.includes('from_return_path_mismatch') ? 'suspicious' : '')}
          ${headerRow('Return-Path', h.return_path, flags.includes('from_return_path_mismatch') ? 'suspicious' : '')}
          ${headerRow('Reply-To', h.reply_to, flags.includes('reply_to_hijack') ? 'warning' : '')}
          ${headerRow('Subject', h.subject, '')}
          ${headerRow('Date', h.date, '')}
          ${headerRow('Message-ID', h.message_id, '')}
        </div>
      </div>

      <!-- Flags -->
      <div class="card">
        <div class="card-title"><i class="ti ti-alert-triangle"></i> Red Flags (${flags.length})</div>
        <div class="flags-list">${flagsHTML}</div>
      </div>

      <!-- Auth -->
      <div class="card">
        <div class="card-title"><i class="ti ti-shield-check"></i> Authentication Results</div>
        <div class="auth-grid">
          <div class="auth-card ${spf}">
            <div class="auth-proto">SPF</div>
            <div class="auth-result">${spfLabel}</div>
          </div>
          <div class="auth-card ${dkim}">
            <div class="auth-proto">DKIM</div>
            <div class="auth-result">${dkimLabel}</div>
          </div>
          <div class="auth-card ${dmarc}">
            <div class="auth-proto">DMARC</div>
            <div class="auth-result">${dmarcLabel}</div>
          </div>
        </div>
      </div>

      <!-- Received chain -->
      <div class="card">
        <div class="card-title"><i class="ti ti-route"></i> Received Chain — Origin Trace</div>
        <div class="chain">${chainHTML}</div>
      </div>

    </div>
  `;
}

// ── Helpers ────────────────────────────────────────────────
function headerRow(key, value, cls) {
  if (!value) return '';
  return `
    <div class="header-row">
      <div class="header-key">${key}</div>
      <div class="header-val ${cls}">${escHtml(value)}</div>
    </div>`;
}

function escHtml(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function showError(msg) {
  const panel = $('resultsPanel');
  panel.innerHTML = `
    <div class="card" style="border-color:var(--red)">
      <div class="card-title" style="color:var(--red)"><i class="ti ti-alert-circle"></i> Error</div>
      <div style="font-family:var(--mono);font-size:12px;color:var(--muted)">${escHtml(msg)}</div>
    </div>`;
}

// ── Init ───────────────────────────────────────────────────
checkHealth();
setInterval(checkHealth, 30000); // re-check every 30s
