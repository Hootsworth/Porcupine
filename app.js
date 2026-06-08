const $ = (id) => document.getElementById(id);

function esc(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function listValue(value) {
  if (Array.isArray(value)) return value.length ? value.map(v => esc(v)).join('<br>') : '<span style="color:var(--quiet)">none</span>';
  if (value && typeof value === 'object') return `<pre>${esc(JSON.stringify(value, null, 2))}</pre>`;
  return esc(value || 'none');
}

async function runScan() {
  const input = $('targetInput').value.trim();
  if (!input) {
    alert('Enter a target URL.');
    return;
  }

  $('scanBtn').disabled = true;
  $('progress').classList.add('visible');
  $('results').innerHTML = '';

  try {
    const res = await fetch('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: input })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    renderResults(data);
  } catch (err) {
    $('results').innerHTML = `<article class="finding high"><h3>Scan failed</h3><p>${esc(err.message)}</p></article>`;
  } finally {
    $('scanBtn').disabled = false;
    $('progress').classList.remove('visible');
  }
}

function renderResults(data) {
  const sections = data.sections || {};
  const findings = data.findings || [];
  let html = `
    <div class="summary">
      <div class="card"><div class="big" style="color:var(--accent)">${esc(data.grade)}</div><div class="label">Grade</div></div>
      <div class="card"><div class="big" style="color:var(--blue)">${esc(data.score)}</div><div class="label">Score</div></div>
      <div class="card"><div class="big" style="color:var(--warn)">${findings.length}</div><div class="label">Findings</div></div>
      <div class="card"><div class="big" style="color:var(--good)">${esc(data.requestProfile?.httpRequestsToTarget || 0)}</div><div class="label">Target HTTP Requests</div></div>
    </div>
  `;

  html += renderSection('Headers', {
    Status: sections.headers?.status,
    Server: sections.headers?.headers?.server,
    CSP: sections.headers?.headers?.['content-security-policy'],
    HSTS: sections.headers?.headers?.['strict-transport-security'],
    'X-Frame-Options': sections.headers?.headers?.['x-frame-options'],
    ReferrerPolicy: sections.headers?.headers?.['referrer-policy']
  });

  html += renderSection('TLS', {
    Protocol: sections.tls?.protocol,
    Cipher: sections.tls?.cipher,
    Authorized: sections.tls?.authorized,
    'Certificate Subject': sections.tls?.certificate?.subject,
    'Certificate Issuer': sections.tls?.certificate?.issuer,
    'Valid To': sections.tls?.certificate?.validTo
  });

  html += renderSection('DNS', sections.dns?.records || {});
  html += renderSection('Email Security', {
    MX: sections.email?.mx,
    SPF: sections.email?.spf ? sections.email.spfRecord : 'missing',
    DMARC: sections.email?.dmarc ? sections.email.dmarcRecord : 'missing',
    DKIM: sections.email?.dkim ? sections.email.dkimRecords.map(r => r.selector) : 'not detected'
  });

  html += renderSection('Technology', {
    Detected: (sections.tech?.technologies || []).map(t => `${t.name}${t.version ? ` ${t.version}` : ''} (${t.category})`)
  });

  html += renderSection('CVE Matching', {
    Matches: (sections.cves?.matches || []).map(m => `${m.technology} ${m.version}: ${m.id} ${m.affected ? '(affected)' : '(not matched)'}`)
  });

  html += renderSection('JavaScript Analysis', {
    Secrets: (sections.js?.secrets || []).map(s => `${s.type}: ${s.value}`),
    'Internal URLs': sections.js?.internalUrls || [],
    Endpoints: sections.js?.endpoints || []
  });

  html += `<section class="section"><h2>Findings</h2>`;
  if (!findings.length) {
    html += `<div class="data"><div class="value">No issues found in the free scanners.</div></div>`;
  } else {
    html += findings.map(f => `
      <article class="finding ${esc(String(f.severity || 'info').toLowerCase())}">
        <h3>[${esc(f.severity)}] ${esc(f.title)}</h3>
        <p><strong>${esc(f.category)}</strong></p>
        <p>${esc(f.evidence)}</p>
        <p>${esc(f.recommendation)}</p>
      </article>
    `).join('');
  }
  html += `</section>`;

  $('results').innerHTML = html;
}

function renderSection(title, rows) {
  return `
    <section class="section">
      <h2>${esc(title)}</h2>
      <div class="data-grid">
        ${Object.entries(rows || {}).map(([key, value]) => `
          <div class="data">
            <div class="key">${esc(key)}</div>
            <div class="value">${listValue(value)}</div>
          </div>
        `).join('')}
      </div>
    </section>
  `;
}
