const { finding } = require('./finding');

function analyzeJavaScript(html) {
  const secrets = [];
  const internalUrls = [];
  const endpoints = [];
  const findings = [];

  const secretPatterns = [
    ['AWS Access Key ID', /(?:AKIA|ASIA)[A-Z0-9]{16}/g],
    ['Google API Key', /AIza[A-Za-z0-9_-]{35}/g],
    ['GitHub Token', /(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,255}/g],
    ['JWT Token', /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g],
    ['Private Key', /-----BEGIN (?:RSA |DSA |EC )?PRIVATE KEY-----/g],
    ['Hardcoded Credential', /(?:api[_-]?key|secret|password|token)\s*[:=]\s*["']([^"'\s]{12,})["']/gi]
  ];

  for (const [label, rx] of secretPatterns) {
    for (const match of String(html || '').matchAll(rx)) {
      const value = match[1] || match[0];
      if (/example|placeholder|dummy|test/i.test(value)) continue;
      secrets.push({ type: label, value: value.length > 24 ? `${value.slice(0, 8)}...${value.slice(-4)}` : value });
    }
  }

  const internalRx = /https?:\/\/(?:localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+|[a-z0-9-]+\.(?:internal|local|corp|intranet))[^\s"'<>]*/gi;
  for (const match of String(html || '').matchAll(internalRx)) internalUrls.push(match[0]);

  const endpointRx = /["'`](\/(?:api|graphql|rest|auth|oauth|debug|health|metrics)[a-zA-Z0-9/_\-:.]*)["'`]/g;
  for (const match of String(html || '').matchAll(endpointRx)) endpoints.push(match[1]);

  const uniqueSecrets = [...new Map(secrets.map(s => [`${s.type}:${s.value}`, s])).values()].slice(0, 20);
  const uniqueInternalUrls = [...new Set(internalUrls)].slice(0, 20);
  const uniqueEndpoints = [...new Set(endpoints)].slice(0, 40);

  if (uniqueSecrets.length) {
    findings.push(finding(
      'JS-SECRETS',
      `Potential Secrets in Page JavaScript (${uniqueSecrets.length})`,
      'HIGH',
      'JS Analysis',
      uniqueSecrets.map(s => `${s.type}: ${s.value}`).join('\n'),
      'Remove secrets from client-side code and rotate exposed credentials.'
    ));
  }
  if (uniqueInternalUrls.length) {
    findings.push(finding(
      'JS-INTERNAL-URLS',
      `Internal URLs Exposed in JavaScript (${uniqueInternalUrls.length})`,
      'MEDIUM',
      'JS Analysis',
      uniqueInternalUrls.join('\n'),
      'Remove internal network references from public client bundles.'
    ));
  }

  return { name: 'JSAnalysis', secrets: uniqueSecrets, internalUrls: uniqueInternalUrls, endpoints: uniqueEndpoints, findings };
}

module.exports = { analyzeJavaScript };
