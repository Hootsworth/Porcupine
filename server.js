const express = require('express');
const cors = require('cors');
const path = require('path');

const { scanHttpHeaders } = require('./scanners/headerScanner');
const { scanTls } = require('./scanners/tlsScanner');
const { scanDns } = require('./scanners/dnsScanner');
const { scanEmailSecurity } = require('./scanners/emailScanner');
const { detectTech } = require('./scanners/techDetector');
const { matchCves } = require('./scanners/cveMatcher');
const { analyzeJavaScript } = require('./scanners/jsAnalyzer');

const app = express();
const PORT = process.env.PORCUPINE_PORT || process.env.PORT || 3010;

app.use(cors());
app.use(express.json({ limit: '1mb' }));
app.use(express.static(__dirname));

function normalizeTarget(input) {
  let target = String(input || '').trim();
  if (!target) throw new Error('Target URL is required.');
  if (!/^https?:\/\//i.test(target)) target = `https://${target}`;
  return new URL(target).href;
}

function summarizeFindings(sections) {
  const findings = [];
  Object.values(sections).forEach(section => {
    (section.findings || []).forEach(f => findings.push(f));
  });
  const score = Math.max(20, 100 - findings.reduce((sum, f) => {
    const sev = String(f.severity || 'INFO').toUpperCase();
    return sum + ({ CRITICAL: 20, HIGH: 12, MEDIUM: 6, LOW: 2, INFO: 0 }[sev] || 0);
  }, 0));
  const grade = score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
  return { findings, score, grade };
}

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.post('/api/scan', async (req, res) => {
  try {
    const target = normalizeTarget(req.body?.url);
    const { hostname } = new URL(target);

    const [headers, tls, dns] = await Promise.all([
      scanHttpHeaders(target),
      scanTls(hostname),
      scanDns(hostname)
    ]);

    const email = await scanEmailSecurity(hostname, dns);
    const tech = detectTech(headers.body || '', headers.headers || {});
    const cves = matchCves(tech.technologies);
    const js = analyzeJavaScript(headers.body || '');
    const summary = summarizeFindings({ headers, tls, dns, email, tech, cves, js });

    res.json({
      app: 'Porcupine',
      mode: 'free-no-auth',
      target,
      hostname,
      scannedAt: new Date().toISOString(),
      requestProfile: {
        httpRequestsToTarget: headers.attempts,
        tlsHandshakesToTarget: tls.attempted ? 1 : 0,
        dnsLookups: dns.lookupCount + email.lookupCount,
        activeDiscovery: false,
        authRequired: false
      },
      score: summary.score,
      grade: summary.grade,
      findings: summary.findings,
      sections: { headers, tls, dns, email, tech, cves, js }
    });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.listen(PORT, () => {
  console.log(`Porcupine running at http://localhost:${PORT}`);
});
